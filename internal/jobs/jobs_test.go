package jobs_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/jobs"
)

func tokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func serviceWith(t *testing.T, status int, body string) (client *jobs.Client, asked *[]string) {
	t.Helper()
	asked = &[]string{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		*asked = append(*asked, request.Method+" "+request.URL.Path+" "+request.Header.Get("Authorization")+" "+strings.TrimSpace(string(content)))
		writer.Header().Set("Location", "/elsewhere")
		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, body)
	}))
	t.Cleanup(server.Close)
	return jobs.NewTestClient(server.URL+"/", tokenFile(t)), asked
}

func TestCalls(t *testing.T) {
	t.Parallel()

	client, asked := serviceWith(t, http.StatusOK, `{"id":"a1","key":"k","state":"succeeded","result":{"answer":"no"},"jobs":[{"id":"a1","state":"queued"}]}`)
	listed, err := client.List(t.Context())
	if err != nil || len(listed) != 1 || listed[0].State.Ended() {
		t.Errorf("list = %+v, %v", listed, err)
	}
	job, err := client.Get(t.Context(), "a1")
	if err != nil || !job.State.Ended() || string(job.Result) != `{"answer":"no"}` {
		t.Errorf("job = %+v, %v", job, err)
	}
	if _, err := client.Start(t.Context(), jobs.Request{Key: "k", Title: "t", Access: jobs.ModelOnly, Agent: "pi", Task: "a < b", TimeLimitSeconds: 60}); err != nil {
		t.Error(err)
	}
	if err := client.Cancel(t.Context(), "a1"); err != nil {
		t.Error(err)
	}
	want := []string{
		"GET /v1/jobs Bearer secret ", "GET /v1/jobs/a1 Bearer secret ",
		`POST /v1/jobs Bearer secret {"key":"k","title":"t","access":"model-only","agent":"pi","task":"a < b","time_limit_seconds":60}`, "POST /v1/jobs/a1/cancel Bearer secret ",
	}
	for index, line := range want {
		if (*asked)[index] != line {
			t.Errorf("request %d = %q, want %q", index, (*asked)[index], line)
		}
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		status int
		body   string
		says   string
	}{
		"a full queue":   {http.StatusTooManyRequests, `{"error":"the queue is full"}`, jobs.ErrBusy.Error()},
		"a refusal":      {http.StatusForbidden, `{"error":"you may not"}`, "status 403: you may not"},
		"a redirect":     {http.StatusFound, ``, "status 302"},
		"something else": {http.StatusOK, `<html>`, "read the answer"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client, asked := serviceWith(t, test.status, test.body)
			_, err := client.Start(t.Context(), jobs.Request{Key: "k"})
			if err == nil || !strings.Contains(err.Error(), test.says) || len(*asked) != 1 {
				t.Errorf("error = %v after %d requests", err, len(*asked))
			}
			if errors.Is(err, jobs.ErrBusy) != (test.status == http.StatusTooManyRequests) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestNothingIsSentWithoutATokenOrOutOfTheCluster(t *testing.T) {
	t.Parallel()

	if _, err := jobs.NewTestClient("http://127.0.0.1:1", filepath.Join(t.TempDir(), "none")).List(t.Context()); err == nil || !strings.Contains(err.Error(), "token") {
		t.Errorf("error = %v", err)
	}
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	if _, err := jobs.NewClient(server.URL, tokenFile(t)).List(t.Context()); err == nil || !strings.Contains(err.Error(), "ask the job service") {
		t.Errorf("error = %v", err)
	}
}

func TestTheBranchOfAJob(t *testing.T) {
	t.Parallel()

	if branch := (jobs.Job{ID: "k7x2"}).Branch(); branch != "agent/jobs/k7x2" {
		t.Errorf("branch = %s", branch)
	}
}
