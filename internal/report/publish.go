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
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	lockWindow         = 10 * time.Minute
	issueRetryDelay    = time.Hour
	webhookRetryDelay  = 30 * time.Minute
	failuresBeforeNote = 6
	recordTimeout      = 10 * time.Second
	maxWebhookAttempts = 6
	sentRetention      = 366 * 24 * time.Hour
	webhookTimeout     = 30 * time.Second
	maxWebhookAnswer   = 4 << 10
	claimPrefix        = "report:"
	lockSuffix         = ":lock"
	startedSuffix      = ":started"
	doneSuffix         = ":done"
	backoffSuffix      = ":backoff"
	attemptSuffix      = ":attempt-"
	failureSuffix      = ":failure-"
	issueTarget        = "issue"
	webhookTarget      = "webhook"
	markerPrefix       = "<!-- peephole-report:"
	markerSuffix       = " -->"
)

// StandingTitle is the title of the one issue that a Publisher with
// IssueInPlace rewrites every week. The title of a weekly issue adds the week.
const StandingTitle = "peephole weekly report"

var (
	webhookTransport = privatehttp.NewTransport()
	clusterTransport = privatehttp.NewClusterTransport()
)

// Claims is the part of the database that makes a week publish once. A claim
// is a lease: Acquire takes it unless another owner holds it, and Held says
// whether anyone does.
type Claims interface {
	Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error)
	Release(ctx context.Context, lease store.Lease) error
	Held(ctx context.Context, name string) (bool, error)
}

// Issues creates, finds and rewrites the issue of the report.
type Issues interface {
	CreateIssue(ctx context.Context, repository, title, body string) (github.Issue, error)
	FindIssue(ctx context.Context, repository, title, marker string, since time.Time) (github.Issue, bool, error)
	FindOpenIssue(ctx context.Context, repository, title, prefix string) (github.Issue, bool, error)
	UpdateIssue(ctx context.Context, repository string, number int, title, body string) (github.Issue, error)
}

// Webhook is where a short summary goes: a JSON POST with the token as a
// bearer. URL is https, or plain http to a privatehttp.ClusterService host,
// which is then reached without a proxy and only on a cluster address.
type Webhook struct {
	URL       string
	TokenFile string
	Client    *http.Client
}

// Publisher sends the report of a week to its outputs, each at most once. An
// output is configured by its fields: IssueRepository, with Issues to publish
// it, and Webhook. Without Issues and Webhook transports it can still say
// what is missing. With IssueInPlace there is one open issue, titled
// StandingTitle, whose body each week replaces, instead of an issue per week.
type Publisher struct {
	Claims          Claims
	Issues          Issues
	IssueRepository string
	IssueInPlace    bool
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
// sends it. The issue goes first and the summary links to it. Creating the
// issue is safe to repeat, because an earlier one is found by its title and
// marker, so it is retried with a delay for as long as the caller asks for the
// week. The summary waits for the issue until the issue has really failed
// several times, and then says so. A failing output does not stop the other.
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
		if err != nil {
			failures = append(failures, fmt.Errorf("issue: %w", err))
		}
		if result == stepBusy {
			note.Failed = p.issueGaveUp(ctx, period)
			issueReady = note.Failed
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

func (p *Publisher) lockName(period Period, target string) string {
	if target == issueTarget && p.IssueInPlace {
		return claimPrefix + issueTarget + ":" + p.IssueRepository + lockSuffix
	}
	return p.name(period, target, lockSuffix)
}

func (p *Publisher) issueGaveUp(ctx context.Context, period Period) bool {
	gaveUp, err := p.Claims.Held(ctx, p.name(period, issueTarget, failureSuffix+strconv.Itoa(failuresBeforeNote)))
	return err == nil && gaveUp
}

func (p *Publisher) publishIssue(ctx context.Context, period Period, report func() (Report, error)) (string, step, error) {
	return p.once(ctx, period, issueTarget, func(started bool, begin func() error) (string, error) {
		made, err := report()
		if err != nil {
			return "", err
		}
		if err := begin(); err != nil {
			return "", err
		}
		if p.IssueInPlace {
			return p.rewriteIssue(ctx, made)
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
	_, _, err := p.once(ctx, period, webhookTarget, func(_ bool, begin func() error) (string, error) {
		made, err := report()
		if err != nil {
			return "", err
		}
		if note.URL == "" && !note.Failed && p.issueConfigured() {
			url, err := p.issueOfWeek(ctx, made)
			if err != nil {
				return "", err
			}
			note.URL = url
		}
		if err := begin(); err != nil {
			return "", err
		}
		return "", p.Webhook.Send(ctx, made, note)
	})
	return err
}

func (p *Publisher) issueOfWeek(ctx context.Context, made Report) (string, error) {
	if p.IssueInPlace {
		found, exists, err := p.Issues.FindOpenIssue(ctx, p.IssueRepository, StandingTitle, markerPrefix)
		if err != nil || !exists || !showsAtLeast(found.Body, made) {
			return "", err
		}
		return found.URL, nil
	}
	found, exists, err := p.Issues.FindIssue(ctx, p.IssueRepository, made.Title(), made.Marker(), made.Period.End)
	if err != nil || !exists {
		return "", err
	}
	return found.URL, nil
}

func (p *Publisher) rewriteIssue(ctx context.Context, made Report) (string, error) {
	body := made.Markdown(IssueRendering)
	found, exists, err := p.Issues.FindOpenIssue(ctx, p.IssueRepository, StandingTitle, markerPrefix)
	if err != nil {
		return "", err
	}
	if !exists {
		created, err := p.Issues.CreateIssue(ctx, p.IssueRepository, StandingTitle, body)
		if err != nil {
			return "", err
		}
		return created.URL, nil
	}
	if showsNewer(found.Body, made) {
		return found.URL, nil
	}
	updated, err := p.Issues.UpdateIssue(ctx, p.IssueRepository, found.Number, StandingTitle, body)
	if err != nil {
		return "", err
	}
	return updated.URL, nil
}

func markedWeek(body string, made Report) (Period, bool) {
	rest, _ := strings.CutPrefix(body, markerPrefix)
	key, _, closed := strings.Cut(rest, markerSuffix)
	if !closed {
		return Period{}, false
	}
	week, err := ParseWeek(key)
	if err != nil || !week.End.Before(WeekContaining(made.GeneratedAt).End) {
		return Period{}, false
	}
	return week, true
}

func showsNewer(body string, made Report) bool {
	week, known := markedWeek(body, made)
	return known && week.Start.After(made.Period.Start)
}

func showsAtLeast(body string, made Report) bool {
	week, known := markedWeek(body, made)
	return known && !week.Start.Before(made.Period.Start)
}

var errGivenUp = errors.New("the output was given up on")

func (p *Publisher) once(ctx context.Context, period Period, target string, send func(started bool, begin func() error) (string, error)) (string, step, error) {
	done := p.name(period, target, doneSuffix)
	if finished, err := p.Claims.Held(ctx, done); err != nil || finished {
		return "", doneOrUnknown(err), err
	}
	lock, locked, err := p.Claims.Acquire(ctx, p.lockName(period, target), p.Owner, lockWindow)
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
		return "", doneOrUnknown(err), err
	}
	if waiting, err := p.Claims.Held(ctx, p.name(period, target, backoffSuffix)); err != nil || waiting {
		return "", stepBusy, err
	}
	started, err := p.Claims.Held(ctx, p.name(period, target, startedSuffix))
	if err != nil {
		return "", stepBusy, err
	}
	if _, _, err := p.Claims.Acquire(ctx, p.name(period, target, startedSuffix), p.Owner, sentRetention); err != nil {
		return "", stepBusy, err
	}
	reached := false
	var attempt int
	begin := func() error {
		reached = true
		if target != webhookTarget {
			return nil
		}
		number, err := p.claimNext(ctx, period, target, attemptSuffix, maxWebhookAttempts)
		if err != nil {
			return err
		}
		if number == 0 {
			return errGivenUp
		}
		attempt = number
		return nil
	}
	url, err := send(started, begin)
	if errors.Is(err, errGivenUp) {
		p.Logger.ErrorContext(ctx, "report given up on", "week", period.Key(), "target", target, "attempts", maxWebhookAttempts)
		return "", stepFailed, nil
	}
	if err != nil {
		if reached && (target != webhookTarget || attempt > 0) && ctx.Err() == nil {
			attrs := []any{"week", period.Key(), "target", target, "error", err}
			if attempt > 0 {
				attrs = append(attrs, "attempt", attempt)
			}
			p.Logger.WarnContext(ctx, "report attempt failed", attrs...)
		}
		if ctx.Err() == nil {
			p.failed(ctx, period, target, reached)
		}
		return "", stepBusy, err
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if _, _, err := p.Claims.Acquire(recordCtx, done, p.Owner, sentRetention); err != nil {
		return url, stepSent, err
	}
	p.Logger.InfoContext(ctx, "report published", "week", period.Key(), "target", target)
	return url, stepSent, nil
}

func doneOrUnknown(err error) step {
	if err != nil {
		return stepBusy
	}
	return stepAlready
}

func (p *Publisher) claimNext(ctx context.Context, period Period, target, suffix string, limit int) (int, error) {
	for number := 1; number <= limit; number++ {
		name := p.name(period, target, suffix+strconv.Itoa(number))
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
		return number, nil
	}
	return 0, nil
}

func (p *Publisher) failed(ctx context.Context, period Period, target string, reached bool) {
	record := context.WithoutCancel(ctx)
	delay := webhookRetryDelay
	if target == issueTarget {
		delay = issueRetryDelay
		if reached {
			if _, err := p.claimNext(record, period, target, failureSuffix, failuresBeforeNote); err != nil {
				p.Logger.WarnContext(ctx, "report failure not recorded", "week", period.Key(), "error", err)
			}
		}
	}
	if _, _, err := p.Claims.Acquire(record, p.name(period, target, backoffSuffix), p.Owner, delay); err != nil {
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
	plain := request.URL.Scheme == "http"
	if !plain && request.URL.Scheme != "https" || plain && !privatehttp.ClusterService(request.URL.Hostname()) {
		return errors.New("the webhook URL must be https, or http to a cluster Service")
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
	client := http.Client{Transport: webhookTransport}
	if plain {
		client.Transport = clusterTransport
	}
	if w.Client != nil {
		client = *w.Client
	}
	client.Timeout = webhookTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		var failure *neturl.Error
		if errors.As(err, &failure) {
			err = failure.Err
		}
		return fmt.Errorf("the webhook could not be reached: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxWebhookAnswer))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("the webhook answered %d", response.StatusCode)
	}
	return nil
}
