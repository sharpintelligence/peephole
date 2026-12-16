package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	lockWindow       = 10 * time.Minute
	retryDelay       = 30 * time.Minute
	recordTimeout    = 10 * time.Second
	maxAttempts      = 6
	sentRetention    = 366 * 24 * time.Hour
	webhookTimeout   = 30 * time.Second
	maxWebhookAnswer = 4 << 10
	claimPrefix      = "report:"
	lockSuffix       = ":lock"
	startedSuffix    = ":started"
	doneSuffix       = ":done"
	backoffSuffix    = ":backoff"
	attemptSuffix    = ":attempt-"
	issueTarget      = "issue"
	webhookTarget    = "webhook"
)

// Claims is the part of the database that makes a week publish once. A claim
// is a lease: Acquire takes it unless another owner holds it, and Held says
// whether anyone does.
type Claims interface {
	Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error)
	Release(ctx context.Context, lease store.Lease) error
	Held(ctx context.Context, name string) (bool, error)
}

// Issues creates and finds the issue of a week.
type Issues interface {
	CreateIssue(ctx context.Context, repository, title, body string) (github.Issue, error)
	FindIssue(ctx context.Context, repository, title, marker string, since time.Time) (github.Issue, bool, error)
}

// Webhook is where a short summary goes: a JSON POST with the token as a bearer.
type Webhook struct {
	URL       string
	TokenFile string
	Client    *http.Client
}

// Publisher sends the report of a week to its outputs, each at most once. An
// output is configured by its fields: IssueRepository, with Issues to publish
// it, and Webhook. Without Issues and Webhook transports it can still say
// what is missing.
type Publisher struct {
	Claims          Claims
	Issues          Issues
	IssueRepository string
	Webhook         *Webhook
	Owner           string
	Logger          *slog.Logger
}

type step int

const (
	stepSent step = iota
	stepAlready
	stepBusy
	stepFailed
)

func (p *Publisher) issueConfigured() bool {
	return p.IssueRepository != ""
}

// Missing names the outputs of a week that have not received their report.
func (p *Publisher) Missing(ctx context.Context, period Period) ([]string, error) {
	var missing []string
	for _, target := range p.targets() {
		done, err := p.Claims.Held(ctx, p.name(period, target, doneSuffix))
		if err != nil {
			return nil, err
		}
		if !done {
			missing = append(missing, target)
		}
	}
	return missing, nil
}

func (p *Publisher) targets() []string {
	var targets []string
	if p.issueConfigured() {
		targets = append(targets, issueTarget)
	}
	if p.Webhook != nil {
		targets = append(targets, webhookTarget)
	}
	return targets
}

// Publish builds the report lazily, only when an output still lacks it, and
// sends it. The issue goes first and the summary links to it. While another
// replica or a retry delay holds the issue back, the summary waits; once the
// issue has failed for good, the summary says so. A failing output does not
// stop the other one.
func (p *Publisher) Publish(ctx context.Context, period Period, build func(context.Context) (Report, error)) error {
	var built *Report
	report := func() (Report, error) {
		if built == nil {
			made, err := build(ctx)
			if err != nil {
				return Report{}, err
			}
			built = &made
		}
		return *built, nil
	}
	var failures []error
	var note IssueNote
	issueReady := true
	if p.issueConfigured() {
		url, result, err := p.publishIssue(ctx, period, report)
		note.URL = url
		switch result {
		case stepBusy:
			issueReady = false
		case stepFailed:
			note.Failed = true
		case stepSent, stepAlready:
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("issue: %w", err))
		}
	}
	if p.Webhook != nil && issueReady {
		if err := p.publishWebhook(ctx, period, note, report); err != nil {
			failures = append(failures, fmt.Errorf("webhook: %w", err))
		}
	}
	return errors.Join(failures...)
}

func (p *Publisher) name(period Period, target, suffix string) string {
	scope := target
	if target == issueTarget {
		scope += ":" + p.IssueRepository
	}
	return claimPrefix + period.Key() + ":" + scope + suffix
}

func (p *Publisher) publishIssue(ctx context.Context, period Period, report func() (Report, error)) (string, step, error) {
	return p.once(ctx, period, issueTarget, func(started bool) (string, error) {
		made, err := report()
		if err != nil {
			return "", err
		}
		if started {
			found, exists, err := p.Issues.FindIssue(ctx, p.IssueRepository, made.Title(), made.Marker(), period.End)
			if err != nil {
				return "", err
			}
			if exists {
				return found.URL, nil
			}
		}
		created, err := p.Issues.CreateIssue(ctx, p.IssueRepository, made.Title(), made.Markdown(IssueRendering))
		if err != nil {
			return "", err
		}
		return created.URL, nil
	})
}

func (p *Publisher) publishWebhook(ctx context.Context, period Period, note IssueNote, report func() (Report, error)) error {
	_, _, err := p.once(ctx, period, webhookTarget, func(bool) (string, error) {
		made, err := report()
		if err != nil {
			return "", err
		}
		if note.URL == "" && !note.Failed && p.issueConfigured() {
			found, exists, err := p.Issues.FindIssue(ctx, p.IssueRepository, made.Title(), made.Marker(), period.End)
			if err != nil {
				return "", err
			}
			if exists {
				note.URL = found.URL
			}
		}
		return "", p.Webhook.Send(ctx, made, note)
	})
	return err
}

func (p *Publisher) once(ctx context.Context, period Period, target string, send func(started bool) (string, error)) (string, step, error) {
	done := p.name(period, target, doneSuffix)
	if finished, err := p.Claims.Held(ctx, done); err != nil || finished {
		return "", stepAlready, err
	}
	lock, locked, err := p.Claims.Acquire(ctx, p.name(period, target, lockSuffix), p.Owner, lockWindow)
	if err != nil {
		return "", stepBusy, err
	}
	if !locked {
		return "", stepBusy, nil
	}
	defer func() {
		if err := p.Claims.Release(context.WithoutCancel(ctx), lock); err != nil {
			p.Logger.WarnContext(ctx, "report lock not released", "week", period.Key(), "error", err)
		}
	}()
	if finished, err := p.Claims.Held(ctx, done); err != nil || finished {
		return "", stepAlready, err
	}
	if waiting, err := p.Claims.Held(ctx, p.name(period, target, backoffSuffix)); err != nil || waiting {
		return "", stepBusy, err
	}
	attempt, err := p.claimAttempt(ctx, period, target)
	if err != nil {
		return "", stepBusy, err
	}
	if attempt == 0 {
		return "", stepFailed, nil
	}
	started, err := p.Claims.Held(ctx, p.name(period, target, startedSuffix))
	if err != nil {
		return "", stepBusy, err
	}
	if _, _, err := p.Claims.Acquire(ctx, p.name(period, target, startedSuffix), p.Owner, sentRetention); err != nil {
		return "", stepBusy, err
	}
	url, err := send(started)
	if err != nil {
		p.holdBack(ctx, period, target)
		return "", stepBusy, err
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if _, _, err := p.Claims.Acquire(recordCtx, done, p.Owner, sentRetention); err != nil {
		return url, stepSent, err
	}
	p.Logger.InfoContext(ctx, "report published", "week", period.Key(), "target", target, "attempt", attempt)
	return url, stepSent, nil
}

func (p *Publisher) claimAttempt(ctx context.Context, period Period, target string) (int, error) {
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		name := p.name(period, target, attemptSuffix+strconv.Itoa(attempt))
		used, err := p.Claims.Held(ctx, name)
		if err != nil {
			return 0, err
		}
		if used {
			continue
		}
		if _, _, err := p.Claims.Acquire(ctx, name, p.Owner, sentRetention); err != nil {
			return 0, err
		}
		return attempt, nil
	}
	p.Logger.ErrorContext(ctx, "report given up on", "week", period.Key(), "target", target, "attempts", maxAttempts)
	return 0, nil
}

func (p *Publisher) holdBack(ctx context.Context, period Period, target string) {
	if _, _, err := p.Claims.Acquire(context.WithoutCancel(ctx), p.name(period, target, backoffSuffix), p.Owner, retryDelay); err != nil {
		p.Logger.WarnContext(ctx, "report retry delay not recorded", "week", period.Key(), "target", target, "error", err)
	}
}

type webhookPayload struct {
	Text   string `json:"text"`
	Week   string `json:"week"`
	Health string `json:"health"`
	URL    string `json:"url,omitempty"`
}

// Send posts the summary of a report. Redirects are not followed, so the
// token goes only where it was configured to go.
func (w *Webhook) Send(ctx context.Context, report Report, note IssueNote) error {
	payload, err := json.Marshal(webhookPayload{Text: report.Summary(note), Week: report.Period.Key(), Health: string(report.Health.Status), URL: note.URL})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(payload))
	if err != nil {
		return errors.New("the webhook URL is invalid")
	}
	request.Header.Set("Content-Type", "application/json")
	if w.TokenFile != "" {
		content, err := os.ReadFile(filepath.Clean(w.TokenFile))
		if err != nil {
			return fmt.Errorf("read the webhook token: %w", err)
		}
		token := strings.TrimSpace(string(content))
		if token == "" {
			return errors.New("the webhook token file is empty")
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := http.Client{}
	if w.Client != nil {
		client = *w.Client
	}
	client.Timeout = webhookTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return errors.New("the webhook could not be reached")
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxWebhookAnswer))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("the webhook answered %d", response.StatusCode)
	}
	return nil
}
