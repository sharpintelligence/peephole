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
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	lockWindow       = 10 * time.Minute
	sentRetention    = 366 * 24 * time.Hour
	webhookTimeout   = 30 * time.Second
	maxWebhookAnswer = 4 << 10
	claimPrefix      = "report:"
	lockSuffix       = ":lock"
	startedSuffix    = ":started"
	doneSuffix       = ":done"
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

// Publisher sends the report of a week to its outputs, each at most once.
type Publisher struct {
	Claims          Claims
	Issues          Issues
	IssueRepository string
	Webhook         *Webhook
	Owner           string
	Logger          *slog.Logger
}

// Publish builds the report lazily, only when an output still lacks it, and
// sends it. An output that is not configured is skipped. A failing output
// does not stop the other one, and is tried again at the next call.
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
	issueURL := ""
	if p.Issues != nil && p.IssueRepository != "" {
		url, err := p.publishIssue(ctx, period, report)
		issueURL = url
		if err != nil {
			failures = append(failures, fmt.Errorf("issue: %w", err))
		}
	}
	if p.Webhook != nil {
		if err := p.publishWebhook(ctx, period, issueURL, report); err != nil {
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

func (p *Publisher) publishIssue(ctx context.Context, period Period, report func() (Report, error)) (string, error) {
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
		created, err := p.Issues.CreateIssue(ctx, p.IssueRepository, made.Title(), made.Markdown())
		if err != nil {
			return "", err
		}
		return created.URL, nil
	})
}

func (p *Publisher) publishWebhook(ctx context.Context, period Period, issueURL string, report func() (Report, error)) error {
	_, err := p.once(ctx, period, webhookTarget, func(bool) (string, error) {
		made, err := report()
		if err != nil {
			return "", err
		}
		return "", p.Webhook.Send(ctx, made, issueURL)
	})
	return err
}

func (p *Publisher) once(ctx context.Context, period Period, target string, send func(started bool) (string, error)) (string, error) {
	done := p.name(period, target, doneSuffix)
	if finished, err := p.Claims.Held(ctx, done); err != nil || finished {
		return "", err
	}
	lock, locked, err := p.Claims.Acquire(ctx, p.name(period, target, lockSuffix), p.Owner, lockWindow)
	if err != nil || !locked {
		return "", err
	}
	defer func() {
		if err := p.Claims.Release(context.WithoutCancel(ctx), lock); err != nil {
			p.Logger.WarnContext(ctx, "report lock not released", "week", period.Key(), "error", err)
		}
	}()
	if finished, err := p.Claims.Held(ctx, done); err != nil || finished {
		return "", err
	}
	started, err := p.Claims.Held(ctx, p.name(period, target, startedSuffix))
	if err != nil {
		return "", err
	}
	if _, _, err := p.Claims.Acquire(ctx, p.name(period, target, startedSuffix), p.Owner, sentRetention); err != nil {
		return "", err
	}
	url, err := send(started)
	if err != nil {
		return "", err
	}
	if _, _, err := p.Claims.Acquire(ctx, done, p.Owner, sentRetention); err != nil {
		return url, err
	}
	p.Logger.InfoContext(ctx, "report published", "week", period.Key(), "target", target)
	return url, nil
}

type webhookPayload struct {
	Text    string `json:"text"`
	Week    string `json:"week"`
	Healthy bool   `json:"healthy"`
	URL     string `json:"url,omitempty"`
}

// Send posts the summary of a report. Redirects are not followed, so the
// token goes only where it was configured to go.
func (w *Webhook) Send(ctx context.Context, report Report, issueURL string) error {
	payload, err := json.Marshal(webhookPayload{Text: report.Summary(issueURL), Week: report.Period.Key(), Healthy: report.Healthy(), URL: issueURL})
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
