// Package merger asks doorstep to merge a pull request and sorts its answers.
package merger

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
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	// AnswerTimeout is longer than doorstep needs for its checks and the merge.
	AnswerTimeout = 2 * time.Minute

	maxAnswerBytes = 64 << 10
	messageLimit   = 300
	userAgent      = "peephole"
)

// State is what is known about a request after an answer.
type State string

// States. Unanswered means that it is not known whether anything was merged,
// so the same request has to be repeated. Misplaced means that the pull request
// was merged, but not onto what was approved.
const (
	Unanswered State = "unanswered"
	Merged     State = "merged"
	Refused    State = "refused"
	Misplaced  State = "misplaced"
)

// Codes of doorstep that peephole treats in a way of their own. ClosedWithoutMerge
// is also what peephole records when it finds that out itself.
const (
	BaseMoved          = "base_moved"
	MergedOntoMoved    = "merged_onto_moved_base"
	MergedIntoWrong    = "merged_into_wrong_base"
	ClosedWithoutMerge = "pull_request_closed"
)

// passing lists the refusals whose cause can go away by itself or is about
// peephole's own access. Every other one, known or not, is for a person.
var passing = []string{
	BaseMoved, "head_moved", "pull_request_draft", ClosedWithoutMerge, "checks_pending", "checks_failed", "not_mergeable", "migration_not_tracked",
	"unauthorized", "forbidden", "not_found",
}

// answersTo lists the codes doorstep gives with a status other than 409.
var answersTo = map[int][]string{
	http.StatusBadRequest:   {"invalid_request"},
	http.StatusUnauthorized: {"unauthorized"},
	http.StatusForbidden:    {"forbidden"},
	http.StatusNotFound:     {"not_found"},
}

var (
	codePattern   = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

	errNotDoorstep = errors.New("the answer is not one that doorstep gives")
	errNoToken     = errors.New("the file is empty")
)

// Request names one change to merge and what it was approved against.
type Request struct {
	Repository    string
	Number        int
	HeadSHA       string
	BaseSHA       string
	Reason        string
	PolicyVersion string
	EvidenceURL   string
	Migration     bool
}

// Answer is what came of a request. Message can be shown to people.
// AlreadyMerged means that this request merged nothing, and BySomebodyElse that
// doorstep did not merge it at all, which only the merge commit shows. Status is
// 0 for what did not come from doorstep.
type Answer struct {
	State          State
	Status         int
	Code           string
	Message        string
	MergeCommit    string
	MergedOnto     string
	AlreadyMerged  bool
	BySomebodyElse bool
	Migration      bool
}

// Passing returns the codes of refusals that can end without a person.
func Passing() []string { return slices.Clone(passing) }

// Passes reports whether a refusal with this code can end without a person.
func Passes(code string) bool { return slices.Contains(passing, code) }

// Client calls doorstep.
type Client struct {
	base      string
	tokenFile string
	http      *http.Client
}

// NewClient returns a Client for the address of doorstep. The token is read
// again for every request, and no redirect is followed with it.
func NewClient(address, tokenFile string) *Client {
	return &Client{
		base: strings.TrimSuffix(address, "/"), tokenFile: tokenFile,
		http: &http.Client{Timeout: AnswerTimeout, Transport: privatehttp.NewTransport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

type requestBody struct {
	HeadSHA       string `json:"head_sha"`
	BaseSHA       string `json:"base_sha"`
	Reason        string `json:"reason"`
	PolicyVersion string `json:"policy_version"`
	EvidenceURL   string `json:"evidence_url"`
	Migration     bool   `json:"migration"`
}

type mergedBody struct {
	Repository    string `json:"repository"`
	PullRequest   int    `json:"pull_request"`
	HeadSHA       string `json:"head_sha"`
	MergeCommit   string `json:"merge_commit_sha"`
	MergedOnto    string `json:"merged_onto_sha"`
	AlreadyMerged bool   `json:"already_merged"`
	Migration     bool   `json:"migration"`
}

// Ask sends a request once. The answer always has a state. The error is for
// the operator's log, because it can name the address of doorstep.
func (c *Client) Ask(ctx context.Context, request Request) (Answer, error) {
	token, err := os.ReadFile(filepath.Clean(c.tokenFile))
	secret := strings.TrimSpace(string(token))
	if err == nil && secret == "" {
		err = errNoToken
	}
	if err != nil {
		return Answer{State: Unanswered, Message: "peephole has no token for doorstep"}, fmt.Errorf("read the token for doorstep: %w", err)
	}
	status, body, err := c.send(ctx, request, secret)
	if err != nil {
		return Answer{State: Unanswered, Status: status, Message: "doorstep did not answer"}, errors.New(withoutToken(err.Error(), secret))
	}
	if status == http.StatusOK {
		return readMerge(request, status, body)
	}
	answer := readRefusal(status, body, secret)
	switch {
	case status == http.StatusUnauthorized:
		answer.Code, answer.Message = "unauthorized", "doorstep does not accept the token of peephole"
	case answer.Code == MergedOntoMoved || answer.Code == MergedIntoWrong:
		answer.State = Misplaced
	case status >= http.StatusInternalServerError && codePattern.MatchString(answer.Code):
		answer.State = Unanswered
	case status == http.StatusConflict && codePattern.MatchString(answer.Code), slices.Contains(answersTo[status], answer.Code):
	default:
		return unknown(status)
	}
	return answer, nil
}

// readRefusal reads both forms doorstep has: that of its API, and a flat one
// from what stands in front of it.
func readRefusal(status int, body []byte, secret string) Answer {
	answer := Answer{State: Refused, Status: status}
	var refusal struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var flat struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &refusal) == nil {
		answer.Code, answer.Message = refusal.Error.Code, withoutToken(refusal.Error.Message, secret)
	} else if json.Unmarshal(body, &flat) == nil {
		answer.Code = flat.Error
	}
	return answer
}

// withoutToken makes text from an answer fit to be shown and kept. The token
// is taken out of the printable text, so that nothing invisible can hide it,
// also if it is broken by spaces or lines, and before the text is cut, so that
// no part of it stays.
func withoutToken(text, secret string) string {
	var letters []string
	for _, letter := range secret {
		letters = append(letters, regexp.QuoteMeta(string(letter)))
	}
	broken := regexp.MustCompile(strings.Join(letters, `\s*`))
	return safetext.Line(broken.ReplaceAllLiteralString(safetext.Line(text, maxAnswerBytes), "(token)"), messageLimit)
}

func unknown(status int) (Answer, error) {
	return Answer{State: Unanswered, Status: status, Message: "something other than doorstep answered"}, fmt.Errorf("%w: status %d", errNotDoorstep, status)
}

// readMerge believes a success only if it is about this request. A merge by
// doorstep onto another commit is never a success, even if it says so.
func readMerge(request Request, status int, body []byte) (Answer, error) {
	var merged mergedBody
	err := json.Unmarshal(body, &merged)
	if err != nil || !strings.EqualFold(merged.Repository, request.Repository) || merged.PullRequest != request.Number || merged.HeadSHA != request.HeadSHA ||
		!commitPattern.MatchString(merged.MergeCommit) || !commitPattern.MatchString(merged.MergedOnto) {
		return unknown(status)
	}
	answer := Answer{
		State: Merged, Status: status, MergeCommit: merged.MergeCommit, MergedOnto: merged.MergedOnto, AlreadyMerged: merged.AlreadyMerged, Migration: merged.Migration,
	}
	if !merged.AlreadyMerged && merged.MergedOnto != request.BaseSHA {
		answer.State, answer.Code, answer.Message = Misplaced, MergedOntoMoved, "it was merged as "+merged.MergeCommit+" onto "+merged.MergedOnto+", which is not what was approved"
	}
	return answer, nil
}

func (c *Client) send(ctx context.Context, request Request, secret string) (int, []byte, error) {
	payload, err := json.Marshal(requestBody{
		HeadSHA: request.HeadSHA, BaseSHA: request.BaseSHA, Reason: request.Reason, PolicyVersion: request.PolicyVersion, EvidenceURL: request.EvidenceURL, Migration: request.Migration,
	})
	if err != nil {
		return 0, nil, err
	}
	owner, name, _ := strings.Cut(request.Repository, "/")
	address := fmt.Sprintf("%s/api/v1/repos/%s/%s/pulls/%d/merge", c.base, url.PathEscape(owner), url.PathEscape(name), request.Number)
	sent, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	sent.Header.Set("Authorization", "Bearer "+secret)
	sent.Header.Set("Content-Type", "application/json")
	sent.Header.Set("User-Agent", userAgent)
	response, err := c.http.Do(sent)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes))
	return response.StatusCode, body, err
}
