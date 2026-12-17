// Package runner is the reference runner: it claims reviews, runs a command
// for each and submits what the command concluded.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
)

const (
	clientTimeout  = 2 * time.Minute
	maxAnswerBytes = 32 << 20
	userAgent      = "peephole-runner"
)

// ErrAddress means the address of peephole is not usable.
var ErrAddress = errors.New("the address of peephole must be an http or https URL without a query")

var errNoReceipt = errors.New("the answer is not a receipt for this review")

// Client calls the runner API.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// NewClient returns a Client. It follows no redirect, so that a token never
// reaches another address.
func NewClient(address, token string) (*Client, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, ErrAddress
	}
	return &Client{
		base: strings.TrimSuffix(address, "/") + runnerapi.Prefix, token: token,
		http: &http.Client{Timeout: clientTimeout, Transport: privatehttp.NewTransport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// Offers lists the reviews that can be claimed.
func (c *Client) Offers(ctx context.Context) ([]review.Offer, error) {
	var list runnerapi.OfferList
	err := c.call(ctx, http.MethodGet, "reviews", c.token, nil, &list)
	return list.Reviews, err
}

// Claim takes a review.
func (c *Client) Claim(ctx context.Context, id int64) (review.Assignment, error) {
	var assignment review.Assignment
	err := c.call(ctx, http.MethodPost, reviewPath(id, "claim"), c.token, nil, &assignment)
	return assignment, err
}

// Submit delivers a verdict with the one-time token of its claim.
func (c *Client) Submit(ctx context.Context, assignment review.Assignment, document []byte) (review.Receipt, error) {
	var receipt review.Receipt
	err := c.call(ctx, http.MethodPost, reviewPath(assignment.ReviewID, "verdict"), assignment.VerdictToken, document, &receipt)
	if err == nil && receipt.ReviewID != assignment.ReviewID {
		err = &temporaryError{cause: errNoReceipt}
	}
	return receipt, err
}

func reviewPath(id int64, action string) string {
	return "reviews/" + strconv.FormatInt(id, 10) + "/" + action
}

// call returns a temporaryError unless peephole itself refused the request for
// good. Anything else can come from a proxy without a peephole behind it.
func (c *Client) call(ctx context.Context, method, path, token string, payload []byte, out any) error {
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", userAgent)
	response, err := c.http.Do(request)
	if err != nil {
		return &temporaryError{cause: err}
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes))
	if err != nil {
		return &temporaryError{cause: err}
	}
	if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusCreated {
		if err := json.Unmarshal(body, out); err != nil {
			return &temporaryError{cause: fmt.Errorf("read the answer: %w", err)}
		}
		return nil
	}
	seconds, _ := strconv.Atoi(response.Header.Get("Retry-After"))
	after := time.Duration(min(seconds, int(longestPause/time.Second))) * time.Second
	var problem runnerapi.Problem
	switch {
	case json.Unmarshal(body, &problem) != nil || problem.Error == nil:
		return &temporaryError{cause: fmt.Errorf("peephole answered %d", response.StatusCode), after: after}
	case !runnerapi.Final(problem.Error.Code):
		return &temporaryError{cause: problem.Error, after: after}
	default:
		return problem.Error
	}
}
