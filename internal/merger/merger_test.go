package merger_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/merger/mergertest"
)

const (
	head  = "1111111111111111111111111111111111111111"
	base  = "2222222222222222222222222222222222222222"
	other = "3333333333333333333333333333333333333333"
	name  = "acme/shop#7"
)

func request() merger.Request {
	return merger.Request{
		Repository: "acme/shop", Number: 7, HeadSHA: head, BaseSHA: base, Reason: "every check of peephole passed, and review 3 supports the merge",
		PolicyVersion: "sha256:" + strings.Repeat("a", 64), EvidenceURL: "https://github.example/acme/shop/pull/7#issuecomment-12", Migration: true,
	}
}

func answered(body string, status int) func(http.ResponseWriter) bool {
	return func(writer http.ResponseWriter) bool {
		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, body)
		return true
	}
}

func refused(status int, code string) func(http.ResponseWriter) bool {
	return func(writer http.ResponseWriter) bool {
		mergertest.Refuse(writer, status, code, "no")
		return true
	}
}

func TestAnswers(t *testing.T) {
	t.Parallel()

	const success = `{"repository":"acme/shop","pull_request":7,"head_sha":"` + head + `","merge_commit_sha":"` + other + `","merged_onto_sha":"` + base + `","already_merged":false}`
	for title, test := range map[string]struct {
		pull   mergertest.Pull
		before func(http.ResponseWriter) bool
		during func(*mergertest.Pull)
		state  merger.State
		code   string
		failed bool
	}{
		"merged":                       {state: merger.Merged},
		"merged by a person elsewhere": {pull: mergertest.Pull{MergeCommit: other, MergedOnto: other}, state: merger.Merged},
		"the base moved":               {pull: mergertest.Pull{Base: other}, state: merger.Refused, code: "base_moved"},
		"the base moved at the end":    {during: func(p *mergertest.Pull) { p.Base = other }, state: merger.Misplaced, code: "merged_onto_moved_base"},
		"the head moved":               {pull: mergertest.Pull{Head: other}, state: merger.Refused, code: "head_moved"},
		"no migrations there":          {pull: mergertest.Pull{NotMigratable: true}, state: merger.Refused, code: "migration_not_tracked"},
		"another branch":               {before: refused(http.StatusConflict, "merged_into_wrong_base"), state: merger.Misplaced, code: "merged_into_wrong_base"},
		"a code nobody knows":          {before: refused(http.StatusConflict, "brand_new"), state: merger.Refused, code: "brand_new"},
		"forbidden":                    {before: refused(http.StatusForbidden, "forbidden"), state: merger.Refused, code: "forbidden"},
		"revoked": {before: func(w http.ResponseWriter) bool {
			mergertest.RefuseFlat(w, http.StatusUnauthorized, "unauthenticated")
			return true
		}, state: merger.Refused, code: "unauthorized"},
		"a page that asks to log in": {before: answered("<html>", http.StatusUnauthorized), state: merger.Refused, code: "unauthorized"},
		"forbidden in front": {before: func(w http.ResponseWriter) bool {
			mergertest.RefuseFlat(w, http.StatusForbidden, "forbidden")
			return true
		}, state: merger.Refused, code: "forbidden"},
		"no database in front": {before: func(w http.ResponseWriter) bool {
			mergertest.RefuseFlat(w, http.StatusServiceUnavailable, "unavailable")
			return true
		}, state: merger.Unanswered, code: "unavailable"},
		"invalid":                         {before: refused(http.StatusBadRequest, "invalid_request"), state: merger.Refused, code: "invalid_request"},
		"try again":                       {before: refused(http.StatusServiceUnavailable, "unavailable"), state: merger.Unanswered, code: "unavailable"},
		"an error in doorstep":            {before: refused(http.StatusInternalServerError, "internal"), state: merger.Unanswered, code: "internal"},
		"a gateway without doorstep":      {before: answered("<html>", http.StatusBadGateway), state: merger.Unanswered, failed: true},
		"a gateway with codes":            {before: answered(`{"error":{"code":"no_route","message":"x"}}`, http.StatusNotFound), state: merger.Unanswered, failed: true},
		"a conflict of something else":    {before: answered(`{"error":{"message":"x"}}`, http.StatusConflict), state: merger.Unanswered, failed: true},
		"a page instead of an answer":     {before: answered("<html>", http.StatusOK), state: merger.Unanswered, failed: true},
		"success for something else":      {before: answered(strings.Replace(success, `"pull_request":7`, `"pull_request":8`, 1), http.StatusOK), state: merger.Unanswered, failed: true},
		"success for another head":        {before: answered(strings.Replace(success, head, other, 1), http.StatusOK), state: merger.Unanswered, failed: true},
		"success elsewhere":               {before: answered(strings.Replace(success, "acme/shop", "acme/other", 1), http.StatusOK), state: merger.Unanswered, failed: true},
		"success without a base":          {before: answered(strings.Replace(success, base, "", 1), http.StatusOK), state: merger.Unanswered, failed: true},
		"success as documented":           {before: answered(success, http.StatusOK), state: merger.Merged},
		"success that names another base": {before: answered(strings.Replace(success, base, other, 1), http.StatusOK), state: merger.Misplaced, code: "merged_onto_moved_base"},
		"redirected": {before: func(w http.ResponseWriter) bool {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return true
		}, state: merger.Unanswered, failed: true},
		"hung up": {before: func(http.ResponseWriter) bool { panic(http.ErrAbortHandler) }, state: merger.Unanswered, failed: true},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			doorstep := mergertest.New(t)
			pull := test.pull
			if pull.Head == "" {
				pull.Head = head
			}
			if pull.Base == "" {
				pull.Base = base
			}
			doorstep.Open(name, pull)
			doorstep.Before, doorstep.During = test.before, test.during
			answer, err := merger.NewClient(doorstep.URL+"/", mergertest.TokenFile(t)).Ask(t.Context(), request())
			if answer.State != test.state || answer.Code != test.code || (err != nil) != test.failed {
				t.Errorf("answer = %+v, %v", answer, err)
			}
			if strings.Contains(answer.Message, "127.0.0.1") || err != nil && strings.Contains(err.Error(), mergertest.Token) {
				t.Errorf("the answer says too much: %+v, %v", answer, err)
			}
			if asked := doorstep.Asked(); len(asked) != 1 || asked[0] != (mergertest.Asked{
				Path: "/api/v1/repos/acme/shop/pulls/7/merge", HeadSHA: head, BaseSHA: base, Reason: request().Reason, PolicyVersion: request().PolicyVersion, EvidenceURL: request().EvidenceURL, Migration: true,
			}) {
				t.Errorf("asked %+v", asked)
			}
		})
	}
}

func TestAnAnswerThatWasLostIsFoundAgain(t *testing.T) {
	t.Parallel()

	doorstep := mergertest.New(t)
	doorstep.Open(name, mergertest.Pull{Head: head, Base: base})
	client := merger.NewClient(doorstep.URL, mergertest.TokenFile(t))
	doorstep.LoseAnswers(true)
	if answer, err := client.Ask(t.Context(), request()); err == nil || answer.State != merger.Unanswered {
		t.Fatalf("answer = %+v, %v", answer, err)
	}
	doorstep.LoseAnswers(false)
	if answer, err := client.Ask(t.Context(), request()); err != nil || answer.State != merger.Merged || !answer.AlreadyMerged || answer.MergedOnto != base || !answer.Migration {
		t.Errorf("answer = %+v, %v", answer, err)
	}
}

func TestTheTokenIsReadForEveryRequest(t *testing.T) {
	t.Parallel()

	doorstep := mergertest.New(t)
	doorstep.Open(name, mergertest.Pull{Head: head, Base: base})
	path := filepath.Join(t.TempDir(), "token")
	client := merger.NewClient(doorstep.URL, path)
	if answer, err := client.Ask(t.Context(), request()); err == nil || answer.State != merger.Unanswered || len(doorstep.Asked()) != 0 {
		t.Errorf("without a token: %+v, %v", answer, err)
	}
	for token, state := range map[string]merger.State{"wrong": merger.Refused} {
		if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if answer, _ := client.Ask(t.Context(), request()); answer.State != state || answer.Code != "unauthorized" {
			t.Errorf("%s: %+v", token, answer)
		}
	}
	if err := os.WriteFile(path, []byte(mergertest.Token), 0o600); err != nil {
		t.Fatal(err)
	}
	if answer, _ := client.Ask(t.Context(), request()); answer.State != merger.Merged {
		t.Errorf("after the rotation: %+v", answer)
	}
}

func TestAskEndsWithItsContext(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		<-request.Context().Done()
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if answer, err := merger.NewClient(server.URL, mergertest.TokenFile(t)).Ask(ctx, request()); err == nil || answer.State != merger.Unanswered {
		t.Errorf("answer = %+v, %v", answer, err)
	}
	if answer, err := merger.NewClient("http://[::1", mergertest.TokenFile(t)).Ask(t.Context(), request()); err == nil || answer.State != merger.Unanswered {
		t.Errorf("an address that is none: %+v, %v", answer, err)
	}
}

func TestWhatPassesByItself(t *testing.T) {
	t.Parallel()

	for code, passes := range map[string]bool{
		"base_moved": true, "checks_pending": true, "migration_not_tracked": true, "forbidden": true,
		"author_not_allowed": false, "path_protected": false, "merge_rejected": false, "merged_into_wrong_base": false, "brand_new": false, "": false,
	} {
		if merger.Passes(code) != passes {
			t.Errorf("%q passes = %t", code, !passes)
		}
	}
}

func TestNoAnswerGivesTheTokenAway(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 290) + mergertest.Token
	for name, text := range map[string]string{"plain": "unknown credentials Bearer " + mergertest.Token, "at the limit": long, "with a break": "Bearer " + mergertest.Token[:9] + "\u200b" + mergertest.Token[9:], "over two lines": "Bearer " + mergertest.Token[:9] + "\r\n  " + mergertest.Token[9:]} {
		doorstep := mergertest.New(t)
		doorstep.Before = func(writer http.ResponseWriter) bool {
			mergertest.Refuse(writer, http.StatusConflict, "merge_rejected", text)
			return true
		}
		answer, err := merger.NewClient(doorstep.URL, mergertest.TokenFile(t)).Ask(t.Context(), request())
		if err != nil || strings.Contains(answer.Message, mergertest.Token[:15]) || strings.Contains(answer.Message, mergertest.Token[9:]) || len([]rune(answer.Message)) > 301 {
			t.Errorf("%s: %+v, %v", name, answer, err)
		}
	}
}

// TestAnAnswerThatIsNoHTTPGivesNothingAway has an error of the HTTP client that quotes what it received.
func TestAnAnswerThatIsNoHTTPGivesNothingAway(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = connection.Read(make([]byte, 1024))
		_, _ = io.WriteString(connection, "Bearer "+mergertest.Token+"\r\n\r\n")
		_ = connection.Close()
	}()
	answer, err := merger.NewClient("http://"+listener.Addr().String(), mergertest.TokenFile(t)).Ask(t.Context(), request())
	if err == nil || answer.State != merger.Unanswered || !strings.Contains(err.Error(), "(token)") || strings.Contains(err.Error(), mergertest.Token) {
		t.Errorf("answer = %+v, %v", answer, err)
	}
}

func TestAnEmptyTokenIsNotSent(t *testing.T) {
	t.Parallel()

	doorstep := mergertest.New(t)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if answer, err := merger.NewClient(doorstep.URL, path).Ask(t.Context(), request()); err == nil || answer.State != merger.Unanswered || len(doorstep.Asked()) != 0 {
		t.Errorf("answer = %+v, %v, asked %d times", answer, err, len(doorstep.Asked()))
	}
}
