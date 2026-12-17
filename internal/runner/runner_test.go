package runner_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runner"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const runnerToken = "peephole_runner_SECRET"

type lockedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.String()
}

func newRunner(t *testing.T, address, token, script string, change func(*runner.Options)) (*runner.Runner, *lockedBuffer) {
	t.Helper()
	client, err := runner.NewClient(address, token)
	if err != nil {
		t.Fatal(err)
	}
	var output lockedBuffer
	options := runner.Options{
		Client: client, Command: []string{"/bin/sh", "-c", script}, Timeout: time.Minute, Interval: 10 * time.Millisecond,
		Output: &output, Logger: slog.New(slog.NewTextHandler(&output, nil)),
	}
	if change != nil {
		change(&options)
	}
	reviewer, err := runner.New(options)
	if err != nil {
		t.Fatal(err)
	}
	return reviewer, &output
}

func writeFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func reportFile(t *testing.T) string {
	t.Helper()
	encoded, err := json.Marshal(storetest.Report())
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, encoded)
}

type openPull struct{}

func (openPull) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	return github.PullRequest{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}, nil
}

func TestReferenceRunnerCompletesAReview(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	token, secret, err := database.CreateRunnerToken(t.Context(), "reference")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(runnerapi.New(runnerapi.Options{
		Store: database, GitHub: openPull{}, Limits: store.ClaimLimits{Lifetime: time.Hour, MaxAttempts: 1, PerRunner: 1}, VerdictLifetime: time.Hour,
		Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now,
	}))
	t.Cleanup(server.Close)
	script := `test -s bundle.json && test -s verdict.schema.json && test -s questions/1-should_exist.md && test -s questions/4-companion_pins.md && cp ` + reportFile(t) + ` "$PEEPHOLE_VERDICT_FILE"`
	reviewer, output := newRunner(t, server.URL, secret, script, nil)
	if err := reviewer.Once(t.Context()); err != nil {
		t.Fatalf("%v\n%s", err, output.String())
	}
	if verdict, err := database.Verdict(t.Context(), storetest.Snapshot(7).Subject); err != nil || verdict == nil || verdict.Recommendation != review.Approve {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
	if err := reviewer.Once(t.Context()); !errors.Is(err, runner.ErrNothingToReview) {
		t.Errorf("error = %v", err)
	}
	if err := database.RevokeToken(t.Context(), token.ID); err != nil {
		t.Fatal(err)
	}
	var refusal *review.Refusal
	if err := reviewer.Run(t.Context()); !errors.As(err, &refusal) || refusal.Code != review.Unauthorized {
		t.Errorf("a revoked runner goes on: %v", err)
	}
}

type fakeAPI struct {
	mutex      sync.Mutex
	offers     int
	claim      func(http.ResponseWriter)
	submitted  []string
	authorized []string
}

func (f *fakeAPI) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.authorized = append(f.authorized, request.Method+" "+request.URL.Path+" "+request.Header.Get("Authorization"))
	switch {
	case strings.HasSuffix(request.URL.Path, "/claim"):
		f.claim(writer)
	case strings.HasSuffix(request.URL.Path, "/verdict"):
		body, _ := io.ReadAll(request.Body)
		f.submitted = append(f.submitted, string(body))
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, "{}")
	default:
		list := runnerapi.OfferList{}
		for id := range f.offers {
			list.Reviews = append(list.Reviews, review.Offer{ID: int64(id + 1)})
		}
		_ = json.NewEncoder(writer).Encode(list)
	}
}

func assign(expires time.Duration, questions ...review.Question) func(http.ResponseWriter) {
	return func(writer http.ResponseWriter) {
		assignment := review.Assignment{ReviewID: 1, VerdictToken: "peephole_verdict_ONCE", ExpiresAt: time.Now().Add(expires), Subject: facts.Subject{HeadSHA: storetest.Head}}
		for _, question := range questions {
			assignment.Bundle.Questions = append(assignment.Bundle.Questions, review.Prompt{Question: question})
		}
		_ = json.NewEncoder(writer).Encode(assignment)
	}
}

func serve(t *testing.T, api http.Handler) string {
	t.Helper()
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	return server.URL
}

func TestTheCommandNeverSeesAToken(t *testing.T) {
	t.Setenv("UNRELATED_CREDENTIAL", "hunter2")
	t.Setenv("MODEL_NAME", "small")

	api := &fakeAPI{offers: 1, claim: assign(time.Hour, review.ShouldExist)}
	script := `seen=$(env; find .. -type f -exec cat {} +; ls -R ..); printf %s "$seen" > "$PEEPHOLE_VERDICT_FILE"; pwd`
	reviewer, output := newRunner(t, serve(t, api), runnerToken, script, func(o *runner.Options) { o.PassEnv = []string{"MODEL_NAME", "NOT_SET"} })
	if err := reviewer.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	seen := api.submitted[0]
	for _, secret := range []string{runnerToken, "peephole_verdict_ONCE", "hunter2"} {
		if strings.Contains(seen, secret) || strings.Contains(output.String(), secret) {
			t.Errorf("the command could read %s", secret)
		}
	}
	for _, want := range []string{"MODEL_NAME=small", "PATH=", "PEEPHOLE_HEAD_SHA=" + storetest.Head, "bundle.json"} {
		if !strings.Contains(seen, want) {
			t.Errorf("%s is missing in\n%s", want, seen)
		}
	}
	want := []string{"GET /runner/v1/reviews Bearer " + runnerToken, "POST /runner/v1/reviews/1/claim Bearer " + runnerToken, "POST /runner/v1/reviews/1/verdict Bearer peephole_verdict_ONCE"}
	if strings.Join(api.authorized, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests = %v", api.authorized)
	}
	for line := range strings.Lines(output.String()) {
		if path := strings.TrimSpace(line); strings.HasSuffix(path, "/bundle") {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the workspace is left behind: %v", err)
			}
		}
	}
}

func TestPassingTheTokenToTheCommandIsRefused(t *testing.T) {
	t.Setenv("LEAK", "Bearer "+runnerToken)

	client, err := runner.NewClient("http://peephole.example", runnerToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.New(runner.Options{Client: client, Command: []string{"true"}, PassEnv: []string{"LEAK"}}); !errors.Is(err, runner.ErrTokenInEnvironment) || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error = %v", err)
	}
}

func TestNothingIsSubmittedWithoutAUsableVerdict(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		script  string
		expires time.Duration
		want    string
	}{
		"command fails":      {`cp "$REPORT" "$PEEPHOLE_VERDICT_FILE"; exit 3`, time.Hour, "exit status 3"},
		"no file":            {`true`, time.Hour, "no usable verdict"},
		"result removed":     {`rm -rf ../result`, time.Hour, "no usable verdict"},
		"link to elsewhere":  {`ln -s /etc/hosts "$PEEPHOLE_VERDICT_FILE"`, time.Hour, "no usable verdict"},
		"pipe":               {`mkfifo "$PEEPHOLE_VERDICT_FILE"`, time.Hour, "regular file"},
		"too large":          {`head -c 300000 /dev/zero > "$PEEPHOLE_VERDICT_FILE"`, time.Hour, "more than"},
		"unreadable":         {`touch "$PEEPHOLE_VERDICT_FILE"; chmod 000 "$PEEPHOLE_VERDICT_FILE"`, time.Hour, "no usable verdict"},
		"claim about to end": {`sleep 30 & sleep 30`, time.Minute + 200*time.Millisecond, "was stopped"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if name == "unreadable" && os.Geteuid() == 0 {
				t.Skip("root can read every file")
			}
			api := &fakeAPI{offers: 1, claim: assign(test.expires)}
			reviewer, _ := newRunner(t, serve(t, api), runnerToken, test.script, nil)
			started := time.Now()
			if err := reviewer.Once(t.Context()); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
			if len(api.submitted) != 0 || time.Since(started) > 20*time.Second {
				t.Errorf("submitted %v after %s", api.submitted, time.Since(started))
			}
		})
	}
}

func TestUnknownQuestionIsRefused(t *testing.T) {
	t.Parallel()

	api := &fakeAPI{offers: 1, claim: assign(time.Hour, "../../escape")}
	reviewer, _ := newRunner(t, serve(t, api), runnerToken, "true", nil)
	if err := reviewer.Once(t.Context()); err == nil || !strings.Contains(err.Error(), "does not know the question") {
		t.Errorf("error = %v", err)
	}
}

func refuse(status int, code review.RefusalCode) func(http.ResponseWriter) {
	return func(writer http.ResponseWriter) {
		writer.WriteHeader(status)
		_ = json.NewEncoder(writer).Encode(runnerapi.Problem{Error: review.Refuse(code, "no")})
	}
}

func TestAReviewTakenByAnotherRunnerIsSkipped(t *testing.T) {
	t.Parallel()

	api := &fakeAPI{offers: 3, claim: refuse(http.StatusConflict, review.ReviewTaken)}
	reviewer, _ := newRunner(t, serve(t, api), runnerToken, "true", nil)
	if err := reviewer.Once(t.Context()); !errors.Is(err, runner.ErrNothingToReview) || len(api.authorized) != 4 {
		t.Errorf("error = %v after %v", err, api.authorized)
	}
	api.claim = refuse(http.StatusConflict, review.TooManyClaims)
	if err := reviewer.Once(t.Context()); err == nil || !strings.Contains(err.Error(), "too-many-claims") {
		t.Errorf("error = %v", err)
	}
}

func TestRunGoesOnAfterAFailureAndStopsWithItsContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	attempts := 0
	api := &fakeAPI{offers: 1}
	api.claim = func(writer http.ResponseWriter) {
		if attempts++; attempts == 2 {
			assign(time.Hour)(writer)
			return
		}
		if attempts == 4 {
			cancel()
		}
		writer.WriteHeader(http.StatusBadGateway)
	}
	reviewer, output := newRunner(t, serve(t, api), runnerToken, `cp `+reportFile(t)+` "$PEEPHOLE_VERDICT_FILE"`, nil)
	if err := reviewer.Run(ctx); err != nil {
		t.Errorf("error = %v", err)
	}
	if len(api.submitted) != 1 || !strings.Contains(output.String(), "peephole answered 502") {
		t.Errorf("submitted %d\n%s", len(api.submitted), output.String())
	}
}

func TestClientRefusesRedirectsAndOddAddresses(t *testing.T) {
	t.Parallel()

	elsewhere := &fakeAPI{}
	target := serve(t, elsewhere)
	redirecting := serve(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target, http.StatusTemporaryRedirect)
	}))
	client, err := runner.NewClient(redirecting, runnerToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Offers(t.Context()); err == nil || len(elsewhere.authorized) != 0 {
		t.Errorf("error = %v, forwarded %v", err, elsewhere.authorized)
	}
	for _, address := range []string{"", "peephole:8080", "ftp://peephole", "http://user:x@peephole", "http://peephole?x=1", "http://[::1"} {
		if _, err := runner.NewClient(address, runnerToken); !errors.Is(err, runner.ErrAddress) {
			t.Errorf("%q: error = %v", address, err)
		}
	}
	unreachable, err := runner.NewClient("http://127.0.0.1:1", runnerToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unreachable.Offers(t.Context()); err == nil {
		t.Error("no error")
	}
}

func TestARelativeCommandIsFoundFromTheStartDirectory(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	script := "#!/bin/sh\ncp " + reportFile(t) + " \"$PEEPHOLE_VERDICT_FILE\"\n"
	if err := os.WriteFile("review.sh", []byte(script), 0o700); err != nil { //nolint:gosec // the test runs it
		t.Fatal(err)
	}
	api := &fakeAPI{offers: 1, claim: assign(time.Hour)}
	reviewer, _ := newRunner(t, serve(t, api), runnerToken, "", func(o *runner.Options) { o.Command = []string{"./review.sh"} })
	if err := reviewer.Once(t.Context()); err != nil || len(api.submitted) != 1 {
		t.Errorf("error = %v, %d submitted", err, len(api.submitted))
	}
}

func TestAMissingCommandFailsBeforeAnythingIsClaimed(t *testing.T) {
	t.Parallel()

	client, err := runner.NewClient("http://peephole.example", runnerToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"./absent.sh", "no-such-command-anywhere"} {
		if _, err := runner.New(runner.Options{Client: client, Command: []string{command}}); err == nil {
			t.Errorf("%s: no error", command)
		}
	}
	if _, err := runner.New(runner.Options{Client: client}); err == nil {
		t.Error("no error without a command")
	}
}

func TestAReplacedResultDirectoryIsNotRead(t *testing.T) {
	t.Parallel()

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "verdict.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"directory replaced": `rm -rf ../result; ln -s ` + outside + ` ../result`,
		"link inside":        `echo {} > ../result/other; ln -s other ../result/verdict.json`,
	} {
		api := &fakeAPI{offers: 1, claim: assign(time.Hour)}
		reviewer, _ := newRunner(t, serve(t, api), runnerToken, script, nil)
		if err := reviewer.Once(t.Context()); err == nil || len(api.submitted) != 0 {
			t.Errorf("%s: error = %v, submitted %v", name, err, api.submitted)
		}
	}
}
