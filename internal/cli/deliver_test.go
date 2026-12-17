package cli_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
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
	_, list, _ := strings.Cut(script, `final="`)
	list, _, _ = strings.Cut(list, `"`)
	ending := strings.Fields(list)
	_, table, _ := strings.Cut(string(page), "### Refusals")
	table, _, _ = strings.Cut(table, "\n### ")
	for _, code := range regexp.MustCompile("`([a-z-]+)`[,|]?").FindAllStringSubmatch(table, -1) {
		if known := review.RefusalCode(code[1]); runnerapi.Final(known) && known != review.TokenUsed && !slices.Contains(ending, code[1]) {
			t.Errorf("%s does not end the script", known)
		}
	}
	for _, code := range ending {
		if !runnerapi.Final(review.RefusalCode(code)) {
			t.Errorf("%s ends the script and is not final", code)
		}
	}
	const recorded, busy, used, expired = `201 {"review_id":12}`, `503 {"error":{"code":"busy"}}`, `409 {"error":{"code":"token-used"}}`, `403 {"error":{"code":"token-expired"}}`
	for name, test := range map[string]struct {
		answers   []string
		left      time.Duration
		delivered bool
	}{
		"at once":                    {[]string{recorded}, time.Hour, true},
		"after temporary failures":   {[]string{busy, "hang up", "502 bad gateway", "404 not found", recorded}, time.Hour, true},
		"a gateway with errors":      {[]string{`404 {"error":{"code":404}}`, `404 {"error":{"code":"NOT_FOUND"}}`, `404 {"error":{"message":"none"}}`, `404 {"error":"none"}`, recorded}, time.Hour, true},
		"a 201 of something else":    {[]string{"201 <html>", "201 {}", `201 {"review_id":13}`, recorded}, time.Hour, true},
		"the answer was lost":        {[]string{"hang up", used}, time.Hour, true},
		"somebody used the token":    {[]string{used}, time.Hour, false},
		"peephole ends the claim":    {[]string{busy, expired}, time.Hour, false},
		"the claim ends by itself":   {[]string{busy}, -time.Second, false},
		"refused for another reason": {[]string{`409 {"error":{"code":"too-many-failures"}}`}, time.Hour, false},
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
			claim := fmt.Sprintf(`{"review_id": 12, "verdict_token": "once", "expires_at": %q}`, time.Now().Add(test.left).UTC().Format(time.RFC3339Nano))
			directory := writeFiles(t, map[string]string{"claim.json": claim, "verdict.json": "the verdict", "deliver.sh": script})
			command := exec.CommandContext(t.Context(), "/bin/sh", filepath.Join(directory, "deliver.sh")) //nolint:gosec // the script comes from our own page
			command.Dir = directory
			command.Env = append(os.Environ(), "PEEPHOLE_URL="+server.URL)
			output, err := command.CombinedOutput()
			if (err == nil) != test.delivered || int(tries.Load()) != len(test.answers) {
				t.Errorf("%d tries, %v\n%s", tries.Load(), err, output)
			}
		})
	}
}
