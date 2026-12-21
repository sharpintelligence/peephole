package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestServeSaysThatFixesAreOn(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		added     string
		on        bool
		plaintext bool
	}{
		"off":          {"", false, false},
		"a token file": {"fixes: {enabled: true, repositories: [acme/shop], github: {token_file: /fix-token}}\n", true, true},
		"an App":       {"fixes: {enabled: true, repositories: [acme/shop], github: {app: {app_id: \"1\", private_key_file: /key.pem}}}\n", true, true},
		"an endpoint":  {"fixes: {enabled: true, repositories: [acme/shop], branch_prefix: fixes/, api_url: \"https://127.0.0.1:1/github-api\", github: {token_endpoint: {url: \"https://tokens.example\", bearer_file: /b}}}\n", true, false},
	} {
		path := tokenConfig(t, storetest.DatabaseURL(t))
		text, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Clean(path), append(text, test.added...), 0o600); err != nil { //nolint:gosec // a file of this test
			t.Fatal(err)
		}
		logs, stop := startServe(t, path)
		stop()
		on, plaintext := strings.Contains(logs.String(), "fixes are on"), strings.Contains(logs.String(), "credential for fixes is sent without encryption")
		if on != test.on || plaintext != test.plaintext {
			t.Errorf("%s: says that fixes are on: %t, warns: %t\n%s", name, on, plaintext, logs.String())
		}
	}
}
