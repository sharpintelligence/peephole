// Package mergertest stands in for doorstep in tests. It follows the contract
// in doorstep's docs/api.md, "Delegated merge".
package mergertest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"unicode"
)

// Token is the approver's token.
const Token = "doorstep_test_token"

const (
	maxReason   = 500
	maxEvidence = 500
	maxPolicy   = 100
	fileMode    = 0o600
)

var (
	commit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	policy = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/+-]*$`)
	closes = regexp.MustCompile(`(?i)close|fix|resolve`)
	issue  = regexp.MustCompile(`(?i)#[0-9]|gh-[0-9]`)
	links  = regexp.MustCompile(`(?i)://|/issues/|/pull/`)
	route  = regexp.MustCompile(`^/api/v1/repos/([^/]+/[^/]+)/pulls/([0-9]+)/merge$`)
)

// Pull is a pull request as doorstep sees it.
type Pull struct {
	Head          string
	Base          string
	MergeCommit   string
	MergedOnto    string
	ByDoorstep    bool
	Migration     bool
	NotMigratable bool
}

// Asked is one request that reached doorstep.
type Asked struct {
	Path          string
	HeadSHA       string `json:"head_sha"`
	BaseSHA       string `json:"base_sha"`
	Reason        string `json:"reason"`
	PolicyVersion string `json:"policy_version"`
	EvidenceURL   string `json:"evidence_url"`
	Migration     bool   `json:"migration"`
}

// Doorstep is the stand-in. Pulls are named owner/name#number. Before runs
// before a request is judged and returns whether it has answered already.
// During runs when a merge is under way, after the last check.
type Doorstep struct {
	URL    string
	Before func(http.ResponseWriter) (answered bool)
	During func(*Pull)

	mutex   sync.Mutex
	revoked bool
	losing  bool
	pulls   map[string]*Pull
	asked   []Asked
}

// New starts a stand-in that ends with the test.
func New(tb testing.TB) *Doorstep {
	tb.Helper()
	d := &Doorstep{pulls: map[string]*Pull{}}
	server := httptest.NewServer(d)
	tb.Cleanup(server.Close)
	d.URL = server.URL
	return d
}

// TokenFile returns a file with the approver's token.
func TokenFile(tb testing.TB) string {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "token")
	if err := os.WriteFile(path, []byte(Token+"\n"), fileMode); err != nil {
		tb.Fatal(err)
	}
	return path
}

// Open adds a pull request or changes it.
func (d *Doorstep) Open(name string, pull Pull) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.pulls[name] = &pull
}

// Pull returns what became of a pull request.
func (d *Doorstep) Pull(name string) Pull {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return *d.pulls[name]
}

// Asked returns every request so far.
func (d *Doorstep) Asked() []Asked {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return append([]Asked(nil), d.asked...)
}

// Revoke ends the token.
func (d *Doorstep) Revoke() {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.revoked = true
}

// LoseAnswers ends connections after the work is done and before the answer.
func (d *Doorstep) LoseAnswers(lose bool) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.losing = lose
}

// Refuse answers as doorstep does when it refuses.
func Refuse(writer http.ResponseWriter, status int, code, message string) {
	writer.Header().Set("Content-Type", "application/json")
	if status == http.StatusServiceUnavailable {
		writer.Header().Set("Retry-After", "5")
	}
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

// RefuseFlat answers as doorstep does in front of its API.
func RefuseFlat(writer http.ResponseWriter, status int, word string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]string{"error": word})
}

// ServeHTTP implements http.Handler.
func (d *Doorstep) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	var asked Asked
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	readable := decoder.Decode(&asked)
	asked.Path = request.URL.Path
	d.asked = append(d.asked, asked)
	if d.Before != nil && d.Before(writer) {
		return
	}
	named := route.FindStringSubmatch(request.URL.Path)
	switch {
	case request.Method != http.MethodPost || named == nil:
		Refuse(writer, http.StatusNotFound, "not_found", "there is no such path")
		return
	case d.revoked || request.Header.Get("Authorization") != "Bearer "+Token:
		RefuseFlat(writer, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if problem := asked.problem(); readable != nil || problem != "" {
		Refuse(writer, http.StatusBadRequest, "invalid_request", fmt.Sprint(problem, readable))
		return
	}
	pull := d.pulls[named[1]+"#"+named[2]]
	if pull == nil {
		Refuse(writer, http.StatusNotFound, "not_found", "there is no such pull request")
		return
	}
	code, message := d.judge(pull, asked)
	if d.losing {
		panic(http.ErrAbortHandler)
	}
	if code != "" {
		Refuse(writer, http.StatusConflict, code, message)
		return
	}
	var number int
	_, _ = fmt.Sscan(named[2], &number)
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(map[string]any{
		"repository": named[1], "pull_request": number, "head_sha": pull.Head, "merge_commit_sha": pull.MergeCommit, "merged_onto_sha": pull.MergedOnto,
		"already_merged": message == "already", "migration": pull.Migration,
	})
}

func (d *Doorstep) judge(pull *Pull, asked Asked) (code, message string) {
	movedOnto := func() (string, string) {
		if pull.ByDoorstep && pull.MergedOnto != asked.BaseSHA {
			return "merged_onto_moved_base", "the pull request was merged as " + pull.MergeCommit + ", but onto " + pull.MergedOnto
		}
		return "", "already"
	}
	switch {
	case pull.Head != asked.HeadSHA:
		return "head_moved", "the pull request's head is another commit"
	case pull.MergeCommit != "":
		return movedOnto()
	case pull.Base != asked.BaseSHA:
		return "base_moved", "the base branch is at another commit"
	case asked.Migration && pull.NotMigratable:
		return "migration_not_tracked", "an app it changes does not read the migration trailer"
	}
	if d.During != nil {
		d.During(pull)
	}
	if pull.MergeCommit == "" {
		pull.ByDoorstep, pull.MergedOnto, pull.Migration = true, pull.Base, asked.Migration
		pull.MergeCommit = strings.Repeat("e", len(asked.HeadSHA))
		pull.Base = pull.MergeCommit
		if code, message := movedOnto(); code != "" {
			return code, message
		}
		return "", ""
	}
	return movedOnto()
}

func (a Asked) problem() string {
	oneLine := func(text string, limit int) bool {
		return text != "" && len(text) <= limit && strings.TrimSpace(text) == text && !strings.ContainsFunc(text, func(letter rune) bool { return !unicode.IsPrint(letter) }) && !strings.ContainsAny(text, "[]")
	}
	evidence, err := url.Parse(a.EvidenceURL)
	switch {
	case !commit.MatchString(a.HeadSHA), !commit.MatchString(a.BaseSHA):
		return "head_sha and base_sha must be 40 lowercase hex characters"
	case !oneLine(a.Reason, maxReason), closes.MatchString(a.Reason) && (issue.MatchString(a.Reason) || links.MatchString(a.Reason)):
		return "reason breaks its rule"
	case len(a.PolicyVersion) > maxPolicy, !policy.MatchString(a.PolicyVersion):
		return "policy_version breaks its rule"
	case err != nil, !oneLine(a.EvidenceURL, maxEvidence), evidence.Scheme != "https", evidence.Host == "", evidence.User != nil:
		return "evidence_url breaks its rule"
	}
	return ""
}
