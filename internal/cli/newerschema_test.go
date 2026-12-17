package cli_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestServeEndsWhenTheDatabaseWasUpgraded(t *testing.T) {
	t.Parallel()

	for name, ask := range map[string]struct {
		method, path string
		check        func(*testing.T, *http.Response)
	}{
		"noticed by the readiness check": {http.MethodGet, "/readyz", func(*testing.T, *http.Response) {}},
		"noticed by a claim": {http.MethodPost, "/runner/v1/reviews/1/claim", func(t *testing.T, response *http.Response) {
			t.Helper()
			var problem runnerapi.Problem
			if err := json.NewDecoder(response.Body).Decode(&problem); err != nil || problem.Error.Code != "outdated" || response.Header.Get("Retry-After") == "" {
				t.Errorf("answer = %+v, %v, %v", problem.Error, response.Header, err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			databaseURL := storetest.DatabaseURL(t)
			path, logs, code := tokenConfig(t, databaseURL), &lockedBuffer{}, make(chan int, 1)
			go func() { code <- cli.Run(t.Context(), []string{"serve", "--config", path}, io.Discard, logs, testBuild) }()
			eventually(t, "the first poll", func() bool { return strings.Contains(logs.String(), "poll failed") })
			token := run(t, "token", "create", "--config", path, "runner")
			if _, err := storetest.Pool(t, databaseURL).Exec(t.Context(), `INSERT INTO schema_migrations (number, name) VALUES (999, 'later')`); err != nil {
				t.Fatal(err)
			}
			address := logs.listenAddress()
			if ask.method == http.MethodPost {
				address = logs.runnerAddresses()[0]
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, ask.method, "http://"+address+ask.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token.stdout))
			response, err := isolatedClient(t).Do(request)
			if err != nil {
				t.Fatal(err)
			}
			if ask.check(t, response); response.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("status = %d", response.StatusCode)
			}
			_ = response.Body.Close()
			if got := <-code; got != cli.ExitFailure || strings.Count(logs.String(), "a newer peephole has taken over") != 1 || !strings.Contains(logs.String(), "migration 999 is applied") {
				t.Errorf("exit code = %d\n%s", got, logs.String())
			}
		})
	}
}
