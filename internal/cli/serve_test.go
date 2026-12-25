package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const policyText = "version: 1\nupdate_bot: {id: 4242, login: bot}\n"

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	directory := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func configText(listen, apiURL, databaseFile, credentials string) string {
	return "version: 1\nlisten: \"" + listen + "\"\npolicy_file: policy.yaml\nrepositories: [acme/shop]\ndatabase: {url_file: " + databaseFile + "}\ngithub: {api_url: \"" + apiURL + "\", " + credentials + "}\n"
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	const toolRule = "rules: [{name: tools, datasources: [github-releases], packages: [\"acme/*\"], paths: [\".github/workflows/*\"], kinds: [patch], soak: 7d}]\n"
	good := configText(":0", "https://api.example", "/db", "token_file: /token")
	directory := writeFiles(t, map[string]string{
		"policy.yaml": policyText, "good.yaml": good, "bad.yaml": "version: 3",
		"tools-policy.yaml":   policyText + toolRule + "tool_inputs: [{action: acme/setup-tool, input: tool-version, repository: acme/tool}]\n",
		"tools.yaml":          strings.Replace(good, "policy.yaml", "tools-policy.yaml", 1),
		"pattern-policy.yaml": policyText + toolRule + "tool_inputs: [{action: \"acme/*\", input: tool-version, repository: acme/tool}]\n",
		"pattern.yaml":        strings.Replace(good, "policy.yaml", "pattern-policy.yaml", 1),
	})
	for _, test := range []struct {
		name   string
		args   []string
		code   int
		output string
	}{
		{"valid", []string{"config", "validate", "--config", filepath.Join(directory, "good.yaml")}, cli.ExitSuccess, "configuration is valid, policy sha256:"},
		{"valid with an equals sign", []string{"config", "validate", "--config=" + filepath.Join(directory, "good.yaml")}, cli.ExitSuccess, "configuration is valid"},
		{"invalid", []string{"config", "validate", "--config", filepath.Join(directory, "bad.yaml")}, cli.ExitFailure, "version must be 1"},
		{"inputs that name the version of a tool", []string{"config", "validate", "--config", filepath.Join(directory, "tools.yaml")}, cli.ExitSuccess, "configuration is valid, policy sha256:"},
		{"an input of every action of an owner", []string{"config", "validate", "--config", filepath.Join(directory, "pattern.yaml")}, cli.ExitFailure, "must be the full name of an action"},
		{"no file", []string{"config", "validate"}, cli.ExitUsage, "needs --config"},
		{"empty file name", []string{"config", "validate", "--config="}, cli.ExitUsage, "needs --config"},
		{"another flag", []string{"config", "validate", "--file", "x"}, cli.ExitUsage, "needs --config"},
		{"another action", []string{"config", "show"}, cli.ExitUsage, "needs the action"},
		{"no action", []string{"config"}, cli.ExitUsage, "needs the action"},
		{"serve without a file", []string{"serve"}, cli.ExitUsage, "needs --config"},
		{"serve with an invalid file", []string{"serve", "--config", filepath.Join(directory, "bad.yaml")}, cli.ExitFailure, "version must be 1"},
		{"serve without a database", []string{"serve", "--config", filepath.Join(directory, "good.yaml")}, cli.ExitFailure, "read database URL"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			if code := cli.Run(t.Context(), test.args, &stdout, &stderr, testBuild); code != test.code || !strings.Contains(stdout.String()+stderr.String(), test.output) {
				t.Errorf("exit code %d, output %q %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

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

func (b *lockedBuffer) listenAddress() string {
	for line := range strings.Lines(b.String()) {
		var entry struct {
			Listen string `json:"listen"`
		}
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Listen != "" {
			return entry.Listen
		}
	}
	return ""
}

func eventually(t *testing.T, what string, reached func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !reached() {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func isolatedClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
}

func fetch(t *testing.T, address string) string {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := isolatedClient(t).Do(request)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = response.Body.Close() }()
	body, _ := io.ReadAll(response.Body)
	return string(body)
}

func claimScan(t *testing.T, base, token string) int {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/api/scan/v1/claim", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := isolatedClient(t).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func TestServe(t *testing.T) {
	t.Parallel()

	gitHub := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/broker" {
			_ = json.NewEncoder(writer).Encode(map[string]any{"token": "secret", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if request.URL.Path != "/repos/acme/shop/pulls" || request.Header.Get("Authorization") != "Bearer secret" {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(writer, "[]")
	}))
	t.Cleanup(gitHub.Close)
	for name, test := range map[string]struct{ credentials, result, logged string }{
		"token file":     {"token_file: TOKEN", "ok", ""},
		"token endpoint": {"token_endpoint: {url: \"" + gitHub.URL + "/broker\", bearer_file: TOKEN}", "ok", ""},
		"app":            {"app: {app_id: \"1\", private_key_file: TOKEN}", "failed", "holds no PEM block"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := writeFiles(t, map[string]string{"policy.yaml": policyText, "db": storetest.DatabaseURL(t) + "\n", "token": "secret"})
			scanToken, scanHash := imagescan.NewToken()
			text := "scan: {token_hashes: [\"" + scanHash + "\"]}\n" + configText("127.0.0.1:0", gitHub.URL, filepath.Join(directory, "db"), strings.ReplaceAll(test.credentials, "TOKEN", filepath.Join(directory, "token")))
			text += "rendering: {worker_url: \"http://127.0.0.1:1\"}\n"
			path := filepath.Join(directory, "config.yaml")
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			var logs lockedBuffer
			code := make(chan int, 1)
			go func() { code <- cli.Run(ctx, []string{"serve", "--config", path}, io.Discard, &logs, testBuild) }()
			eventually(t, "the listener", func() bool { return logs.listenAddress() != "" })
			base := "http://" + logs.listenAddress()
			eventually(t, "a poll", func() bool {
				return strings.Contains(fetch(t, base+"/metrics"), `peephole_polls_total{repository="acme/shop",result="`+test.result+`"} 1`)
			})
			if got := fetch(t, base+"/readyz"); got != "ready\n" {
				t.Errorf("readyz = %q", got)
			}
			for token, want := range map[string]int{scanToken: http.StatusNoContent, "secret": http.StatusUnauthorized} {
				if got := claimScan(t, base, token); got != want {
					t.Errorf("claim answered %d, want %d", got, want)
				}
			}
			stop()
			if got := <-code; got != cli.ExitSuccess {
				t.Errorf("exit code = %d\n%s", got, logs.String())
			}
			if !strings.Contains(logs.String(), test.logged) {
				t.Errorf("the log does not say %q:\n%s", test.logged, logs.String())
			}
			if strings.Contains(logs.String(), "secret") {
				t.Errorf("the log holds a token:\n%s", logs.String())
			}
		})
	}
}

func TestServeFailsWhenItCannotStart(t *testing.T) {
	t.Parallel()

	broken := storetest.DatabaseURL(t)
	for name, test := range map[string]struct{ listen, database, want string }{
		"API URL with a query": {":0", storetest.DatabaseURL(t), "invalid GitHub API URL"},
		"address in use":       {"256.0.0.1:1", storetest.DatabaseURL(t), "listen"},
		"database down":        {":0", "postgres://nobody@127.0.0.1:1/none", "connect to database"},
		"schema does not fit":  {":0", strings.Replace(broken, "search_path=", "search_path=missing_", 1), "migrate"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := writeFiles(t, map[string]string{"policy.yaml": policyText, "db": test.database})
			path := filepath.Join(directory, "config.yaml")
			if err := os.WriteFile(path, []byte(configText(test.listen, map[bool]string{true: "https://api.example/?a=b", false: "https://api.example"}[strings.HasPrefix(name, "API")], filepath.Join(directory, "db"), "token_file: /token")), 0o600); err != nil {
				t.Fatal(err)
			}
			var stderr lockedBuffer
			if code := cli.Run(t.Context(), []string{"serve", "--config", path}, io.Discard, &stderr, testBuild); code != cli.ExitFailure || !strings.Contains(stderr.String(), test.want) {
				t.Errorf("exit code %d, output %s", code, stderr.String())
			}
		})
	}
}
