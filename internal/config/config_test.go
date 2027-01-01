package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	configText = `
version: 1
policy_file: policy.yaml
repositories: [acme/shop]
database: {url_file: /run/secrets/database-url}
github: {token_file: /run/secrets/token}
`
	tokenHash  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	policyText = "version: 1\nupdate_bot: {id: 4242, login: bot}\n"
)

func TestParseFillsInDefaults(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(configText))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Mode != config.Shadow || parsed.Listen != ":8080" || parsed.Interval() != 5*time.Minute || parsed.Comments.Enabled || parsed.GitHub.APIURL != "https://api.github.com" {
		t.Errorf("config = %+v", parsed)
	}
}

func TestParseScan(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(configText + "scan: {token_hashes: [" + tokenHash + "]}\n"))
	if err != nil || !slices.Equal(parsed.Scan.Platforms, []string{"linux/amd64", "linux/arm64"}) {
		t.Errorf("config = %+v, error = %v", parsed, err)
	}
}

func TestParseAcceptsEveryCredential(t *testing.T) {
	t.Parallel()

	for _, github := range []string{
		"{app: {app_id: \"12\", private_key_file: /key}}",
		"{api_url: \"https://github.example/api/v3\", token_endpoint: {url: \"http://broker.example/token\", bearer_file: /bearer}}",
	} {
		if _, err := config.Parse([]byte(strings.Replace(configText, "{token_file: /run/secrets/token}", github, 1))); err != nil {
			t.Errorf("%s: %v", github, err)
		}
	}
}

func TestParseReadsRendering(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(configText + "rendering: {worker_url: \"http://worker.example:8081\", not_reversible_label: stay, repositories: {Acme/Shop: [{chart: \"deploy/*\", values: [../a.yaml], skip_crds: true}, {kustomization: apps}]}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if rules := parsed.Rendering.Repositories["Acme/Shop"]; len(rules) != 2 || !rules[0].SkipCRDs || rules[1].Kustomization != "apps" || parsed.Rendering.NotReversibleLabel != "stay" {
		t.Errorf("rendering = %+v", parsed.Rendering)
	}
}

func TestParseReadsPrivateModules(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(configText + "\ngo: {private_modules: [\"git.example/**\"]}\n"))
	if err != nil || !slices.Equal(parsed.Go.PrivateModules, []string{"git.example/**"}) {
		t.Errorf("configuration = %+v, error %v", parsed, err)
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()

	const fileLogin = "{token_file: /run/secrets/token}"
	for _, test := range []struct{ name, old, new, want string }{
		{"no version", "version: 1\n", "", "version must be 1"},
		{"unknown field", "version: 1\n", "version: 1\nmerge: {enabled: true}\n", "merge"},
		{"private module that cannot match", "version: 1\n", "version: 1\ngo: {private_modules: [\"git.example//lib\"]}\n", "go.private_modules"},
		{"unknown mode", "version: 1\n", "version: 1\nmode: yolo\n", "unknown mode"},
		{"no policy", "policy_file: policy.yaml\n", "", "policy_file"},
		{"no database", "{url_file: /run/secrets/database-url}", "{}", "database.url_file"},
		{"no repositories", "[acme/shop]", "[]", "repositories is required"},
		{"bad repository", "[acme/shop]", "[shop]", "not owner/name"},
		{"repository twice", "[acme/shop]", "[acme/shop, Acme/Shop]", "listed twice"},
		{"polls too often", "version: 1\n", "version: 1\npoll_interval: 5s\n", "poll_interval"},
		{"polls too rarely", "version: 1\n", "version: 1\npoll_interval: 2d\n", "poll_interval"},
		{"no credentials", fileLogin, "{}", "exactly one"},
		{"two credentials", fileLogin, "{token_file: /a, app: {app_id: \"1\", private_key_file: /b}}", "exactly one"},
		{"incomplete app", fileLogin, "{app: {app_id: \"1\"}}", "github.app needs"},
		{"incomplete endpoint", fileLogin, "{token_endpoint: {url: \"https://a.example\"}}", "token_endpoint needs"},
		{"app without an identifier", fileLogin, "{app: {private_key_file: /k}}", "github.app needs"},
		{"unparsable API URL", fileLogin, "{api_url: \"http://[\", token_file: /a}", "api_url"},
		{"API URL of another scheme", fileLogin, "{api_url: \"ftp://api.example\", token_file: /a}", "api_url"},
		{"API URL without a host", fileLogin, "{api_url: \"https:///path\", token_file: /a}", "api_url"},
		{"password in a URL", fileLogin, "{token_endpoint: {url: \"https://user:hunter2@a.example\", bearer_file: /b}}", "token_endpoint needs"},
		{"no worker", "version: 1\n", "version: 1\nrendering: {}\n", "rendering.worker_url"},
		{"rendering of another repository", "version: 1\n", "version: 1\nrendering: {worker_url: http://worker.example, repositories: {acme/other: []}}\n", "not listed in repositories"},
		{"bad rendering rule", "version: 1\n", "version: 1\nrendering: {worker_url: http://worker.example, repositories: {acme/shop: [{chart: a}, {}]}}\n", "acme/shop: entry 2: needs exactly one"},
		{"scan without a token", "version: 1\n", "version: 1\nscan: {}\n", "scan.token_hashes is required"},
		{"scan token instead of its hash", "version: 1\n", "version: 1\nscan: {token_hashes: [hunter2]}\n", "entry 1 is not a hash"},
		{"unknown platform", "version: 1\n", "version: 1\nscan: {token_hashes: [" + tokenHash + "], platforms: [windows/amd64]}\n", "scan.platforms"},
		{"platform twice", "version: 1\n", "version: 1\nscan: {token_hashes: [" + tokenHash + "], platforms: [linux/amd64, linux/amd64]}\n", "scan.platforms"},
		{"no platforms", "version: 1\n", "version: 1\nscan: {token_hashes: [" + tokenHash + "], platforms: []}\n", "scan.platforms"},
		{"bad API URL", fileLogin, "{api_url: api.example, token_file: /a}", "api_url"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := config.Parse([]byte(strings.Replace(configText, test.old, test.new, 1)))
			if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error = %v, want one about %q", err, test.want)
			}
		})
	}
}

func write(t *testing.T, configuration, rules string) string {
	t.Helper()
	directory := t.TempDir()
	for name, text := range map[string]string{"config.yaml": configuration, "policy.yaml": rules} {
		if text == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(directory, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(directory, "config.yaml")
}

func TestLoad(t *testing.T) {
	t.Parallel()

	parsed, rules, err := config.Load(write(t, configText, policyText))
	if err != nil || parsed.Repositories[0] != "acme/shop" || rules.UpdateBot.ID != 4242 {
		t.Errorf("config = %+v, policy = %+v, %v", parsed, rules, err)
	}
	elsewhere := filepath.Join(filepath.Dir(write(t, configText, policyText)), "policy.yaml")
	if _, _, err := config.Load(write(t, strings.Replace(configText, "policy.yaml", elsewhere, 1), "")); err != nil {
		t.Errorf("absolute path: %v", err)
	}
	for name, test := range map[string]struct {
		path string
		want error
		text string
	}{
		"no file":    {"/nonexistent/config.yaml", config.ErrInvalid, "no such file"},
		"bad file":   {write(t, "version: 2", policyText), config.ErrInvalid, "version must be 1"},
		"no policy":  {write(t, configText, ""), policy.ErrInvalid, "no such file"},
		"bad policy": {write(t, configText, "version: 2"), policy.ErrInvalid, "version must be 1"},
	} {
		if _, _, err := config.Load(test.path); !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.text) {
			t.Errorf("%s: error = %v, want %v with %q", name, err, test.want, test.text)
		}
	}
}

func TestReviewSettings(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(configText + "reviews: {enabled: true, claim_lifetime: 1h}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if reviews := parsed.Reviews; !reviews.Enabled || reviews.Listen != ":8081" || time.Duration(*reviews.ClaimLifetime) != time.Hour || time.Duration(*reviews.VerdictLifetime) != 14*24*time.Hour || *reviews.MaxAttempts != 3 || *reviews.ClaimsPerRunner != 4 {
		t.Errorf("reviews = %+v", reviews)
	}
	if parsed, err := config.Parse([]byte(configText)); err != nil || parsed.Reviews.Enabled || time.Duration(*parsed.Reviews.ClaimLifetime) != 45*time.Minute {
		t.Errorf("reviews = %+v, %v", parsed, err)
	}
	for _, field := range []string{"claim_lifetime: 1m", "claim_lifetime: 1d", "verdict_lifetime: 1m", "verdict_lifetime: 90d", "max_attempts: 0", "max_attempts: 21", "claims_per_runner: 0", "claims_per_runner: 101"} {
		name, _, _ := strings.Cut(field, ":")
		if _, err := config.Parse([]byte(configText + "reviews: {" + field + "}\n")); err == nil || !strings.Contains(err.Error(), "reviews."+name) {
			t.Errorf("%s: error = %v", field, err)
		}
	}
}

func TestReviewJobSettings(t *testing.T) {
	t.Parallel()

	const service = "http://agent-jobs.agent-jobs.svc.cluster.local:8080"
	parsed, err := config.Parse([]byte(configText + "reviews: {enabled: true, jobs: {url: '" + service + "', token_file: /token}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if jobs := parsed.Reviews.Jobs; jobs.URL != service || jobs.Agent != "pi" || time.Duration(*jobs.TimeLimit) != 20*time.Minute {
		t.Errorf("jobs = %+v", jobs)
	}
	for reviews, problem := range map[string]string{
		"jobs: {url: 'https://jobs.example', token_file: /token}":                                  "needs reviews.enabled",
		"enabled: true, jobs: {url: 'https://jobs.example'}":                                       "needs token_file",
		"enabled: true, jobs: {url: 'http://jobs.example', token_file: /token}":                    "jobs.url",
		"enabled: true, jobs: {token_file: /token}":                                                "jobs.url",
		"enabled: true, jobs: {url: 'https://jobs.example', token_file: /token, time_limit: 3h}":   "jobs.time_limit",
		"enabled: true, jobs: {url: 'https://jobs.example', token_file: /token, model: something}": "model",
	} {
		if _, err := config.Parse([]byte(configText + "reviews: {" + reviews + "}\n")); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("%s: error = %v", reviews, err)
		}
	}
}
