// Package jobs asks a job service to run agents in sandboxes. The service
// queues a job, runs it, checks the form of its result and keeps both.
package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	// ModelOnly is the access of a job that reaches a model and nothing else.
	ModelOnly = "model-only"
	// Repository is the access of a job that also reaches the internet and one
	// repository, in which it can push one branch of its own: see Job.Branch.
	Repository = "repo"
	// MaxTaskBytes is the longest task the service takes.
	MaxTaskBytes = 100 << 10

	timeout        = 30 * time.Second
	maxAnswerBytes = 16 << 20
	maxReason      = 300
	path           = "/v1/jobs"
)

// ErrBusy means that the service takes no more jobs at the moment.
var ErrBusy = errors.New("the job service is busy")

// State is how far a job is.
type State string

// States in which a job has ended. Every other one means that it waits or runs.
const (
	Succeeded State = "succeeded"
	Failed    State = "failed"
	Cancelled State = "cancelled"
)

// Ended reports whether nothing more will happen to a job.
func (s State) Ended() bool { return s == Succeeded || s == Failed || s == Cancelled }

// Request describes a job. The service starts one job for each Key, however
// often it is asked. A job with a Repository starts at its Commit, which it needs.
type Request struct {
	Key              string          `json:"key"`
	Title            string          `json:"title"`
	Access           string          `json:"access"`
	Repository       string          `json:"repository,omitempty"`
	Commit           string          `json:"commit,omitempty"`
	Agent            string          `json:"agent"`
	Task             string          `json:"task"`
	TimeLimitSeconds int             `json:"time_limit_seconds"`
	ResultSchema     json.RawMessage `json:"result_schema,omitempty"`
}

// Job is what the service says about a job. Lists leave out the Result, which
// an agent wrote and nobody has judged.
type Job struct {
	ID     string          `json:"id"`
	Key    string          `json:"key"`
	State  State           `json:"state"`
	Error  string          `json:"error"`
	Result json.RawMessage `json:"result"`
}

// Branch is the one branch that a job with a repository can push.
func (j Job) Branch() string { return "agent/jobs/" + j.ID }

// Client calls the service.
type Client struct {
	base      string
	tokenFile string
	http      *http.Client
}

// NewClient returns a Client for the address of the service. The token is read
// again for every request, and no redirect is followed with it. Plain HTTP
// reaches only a Service of the cluster.
func NewClient(address, tokenFile string) *Client {
	transport := privatehttp.NewTransport()
	if strings.HasPrefix(strings.ToLower(address), "http:") {
		transport = privatehttp.NewClusterTransport()
	}
	return newClient(address, tokenFile, transport)
}

func newClient(address, tokenFile string, transport http.RoundTripper) *Client {
	return &Client{
		base: strings.TrimSuffix(address, "/") + path, tokenFile: tokenFile,
		http: &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// List returns every job of peephole that the service still knows.
func (c *Client) List(ctx context.Context) ([]Job, error) {
	var answer struct {
		Jobs []Job `json:"jobs"`
	}
	err := c.call(ctx, http.MethodGet, "", nil, &answer)
	return answer.Jobs, err
}

// Get returns one job with its result.
func (c *Client) Get(ctx context.Context, id string) (Job, error) {
	var job Job
	err := c.call(ctx, http.MethodGet, "/"+url.PathEscape(id), nil, &job)
	return job, err
}

// Start queues a job. The error is ErrBusy if the queue is full.
func (c *Client) Start(ctx context.Context, request Request) (Job, error) {
	var job Job
	err := c.call(ctx, http.MethodPost, "", request, &job)
	return job, err
}

// Cancel ends a job.
func (c *Client) Cancel(ctx context.Context, id string) error {
	return c.call(ctx, http.MethodPost, "/"+url.PathEscape(id)+"/cancel", nil, &Job{})
}

func (c *Client) call(ctx context.Context, method, below string, body, answer any) error {
	token, err := os.ReadFile(filepath.Clean(c.tokenFile))
	if err != nil {
		return fmt.Errorf("read the token for the job service: %w", err)
	}
	var payload bytes.Buffer
	if body != nil {
		encoder := json.NewEncoder(&payload)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(body); err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+below, &payload)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("ask the job service: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	content, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes))
	switch {
	case err != nil:
		return fmt.Errorf("read the answer of the job service: %w", err)
	case response.StatusCode == http.StatusTooManyRequests:
		return ErrBusy
	case response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated:
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(content, &refusal)
		return fmt.Errorf("the job service answered with status %d: %s", response.StatusCode, safetext.Line(refusal.Error, maxReason))
	}
	if err := json.Unmarshal(content, answer); err != nil {
		return fmt.Errorf("read the answer of the job service: %w", err)
	}
	return nil
}
