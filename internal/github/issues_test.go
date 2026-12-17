package github_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

const reportMarker = "<!-- peephole-report:2026-W51 -->"

func TestCreateIssue(t *testing.T) {
	t.Parallel()

	var sent struct{ Title, Body string }
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/repos/acme/reports/issues":
			body, _ := io.ReadAll(request.Body)
			_ = json.Unmarshal(body, &sent)
			if request.Method != http.MethodPost {
				t.Errorf("method = %s", request.Method)
			}
			writer.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(writer, `{"number":12,"html_url":"https://github.example/acme/reports/issues/12"}`)
		case "/repos/acme/empty/issues":
			_, _ = io.WriteString(writer, `{}`)
		default:
			writer.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(writer, `{"message":"Resource not accessible by integration"}`)
		}
	}))
	issue, err := client.CreateIssue(t.Context(), "acme/reports", "title", "body")
	if err != nil || issue.Number != 12 || issue.URL != "https://github.example/acme/reports/issues/12" || sent.Title != "title" || sent.Body != "body" {
		t.Errorf("issue = %+v, %v, sent %+v", issue, err, sent)
	}
	if _, err := client.CreateIssue(t.Context(), "acme/empty", "t", "b"); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("an answer without a number: %v", err)
	}
	var status *github.StatusError
	if _, err := client.CreateIssue(t.Context(), "acme/denied", "t", "b"); !errors.As(err, &status) || status.Status != http.StatusForbidden {
		t.Errorf("a forbidden answer: %v", err)
	}
}

func TestFindIssue(t *testing.T) {
	t.Parallel()

	var query string
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		query = request.URL.RawQuery
		switch request.URL.Path {
		case "/repos/acme/reports/issues":
			_, _ = io.WriteString(writer, `[
				{"number":3,"title":"peephole weekly report 2026-W51","body":"`+reportMarker+`","html_url":"https://x.example/3","pull_request":{}},
				{"number":2,"title":"peephole weekly report 2026-W51","body":"someone else wrote this","html_url":"https://x.example/2"},
				{"number":1,"title":"peephole weekly report 2026-W51","body":"`+reportMarker+`\nbody","html_url":"https://x.example/1"}]`)
		case "/repos/acme/none/issues":
			_, _ = io.WriteString(writer, `[]`)
		default:
			writer.WriteHeader(http.StatusInternalServerError)
		}
	}))
	since := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	issue, found, err := client.FindIssue(t.Context(), "acme/reports", "peephole weekly report 2026-W51", reportMarker, since)
	if err != nil || !found || issue.Number != 1 {
		t.Errorf("found %+v %v, %v", issue, found, err)
	}
	for _, want := range []string{"state=all", "since=2026-12-21T00%3A00%3A00Z", "direction=desc"} {
		if !strings.Contains(query, want) {
			t.Errorf("query %q lacks %s", query, want)
		}
	}
	if _, found, err := client.FindIssue(t.Context(), "acme/none", "t", reportMarker, since); found || err != nil {
		t.Errorf("found something in nothing: %v, %v", found, err)
	}
	if _, _, err := client.FindIssue(t.Context(), "acme/broken", "t", reportMarker, since); err == nil {
		t.Error("a failing search must be an error")
	}
}
