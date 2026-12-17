package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestTheDocumentedDelivery runs the script for people who write their own runner.
func TestTheDocumentedDelivery(t *testing.T) {
	t.Parallel()

	for _, program := range []string{"curl", "jq"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("the documented script needs %s", program)
		}
	}
	page, err := os.ReadFile("../../docs/runners.md")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(codeBlock(t, string(page), "### Deliver a verdict until it arrives"), "pause=6", "pause=0", 1)
	const busy, used, expired = `503 {"error":{"code":"busy"}}`, `409 {"error":{"code":"token-used"}}`, `403 {"error":{"code":"token-expired"}}`
	for name, test := range map[string]struct {
		answers   []string
		delivered bool
	}{
		"at once":                  {[]string{"201 {}"}, true},
		"after temporary failures": {[]string{busy, "hang up", "502 bad gateway", "404 not found", "201 {}"}, true},
		"the answer was lost":      {[]string{"hang up", used}, true},
		"the claim ended":          {[]string{busy, expired}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var tries atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				body, _ := io.ReadAll(request.Body)
				if string(body) != "the verdict" || request.Header.Get("Authorization") != "Bearer once" || request.Method != http.MethodPost || request.URL.Path != "/runner/v1/reviews/12/verdict" {
					t.Errorf("%s %s %v %q", request.Method, request.URL, request.Header, body)
				}
				status, text, _ := strings.Cut(test.answers[min(int(tries.Add(1)), len(test.answers))-1], " ")
				statuses := map[string]int{"201": http.StatusCreated, "503": http.StatusServiceUnavailable, "502": http.StatusBadGateway, "404": http.StatusNotFound, "409": http.StatusConflict, "403": http.StatusForbidden}
				if statuses[status] == 0 {
					panic(http.ErrAbortHandler)
				}
				writer.WriteHeader(statuses[status])
				_, _ = io.WriteString(writer, text)
			}))
			t.Cleanup(server.Close)
			directory := writeFiles(t, map[string]string{"verdict.json": "the verdict", "deliver.sh": script})
			command := exec.CommandContext(t.Context(), "/bin/sh", filepath.Join(directory, "deliver.sh")) //nolint:gosec // the script comes from our own page
			command.Dir = directory
			command.Env = append(os.Environ(), "PEEPHOLE_URL="+server.URL, "REVIEW_ID=12", "VERDICT_TOKEN=once")
			output, err := command.CombinedOutput()
			if (err == nil) != test.delivered || int(tries.Load()) != len(test.answers) {
				t.Errorf("%d tries, %v\n%s", tries.Load(), err, output)
			}
		})
	}
}
