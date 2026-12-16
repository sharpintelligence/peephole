package config_test

import (
	"errors"
	"os"
	"path/filepath"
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
	policyText    = "version: 1\nupdate_bot: {id: 4242, login: bot}\n"
	protectedList = `protected:
  peephole: {packages: [a], paths: [a]}
  merger: {packages: [b], paths: [b]}
  reviewer: {packages: [c], paths: [c]}
`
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

func TestParseRefuses(t *testing.T) {
	t.Parallel()

	const fileLogin = "{token_file: /run/secrets/token}"
	for _, test := range []struct{ name, old, new, want string }{
		{"no version", "version: 1\n", "", "version must be 1"},
		{"unknown field", "version: 1\n", "version: 1\nmerge: {enabled: true}\n", "merge"},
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
		{"password in a URL", fileLogin, "{token_endpoint: {url: \"https://user:hunter2@a.example\", bearer_file: /b}}", "token_endpoint needs"},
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
	for name, test := range map[string]struct {
		path string
		want error
	}{
		"no file":       {"/nonexistent/config.yaml", config.ErrInvalid},
		"bad file":      {write(t, "version: 2", policyText), config.ErrInvalid},
		"no policy":     {write(t, configText, ""), policy.ErrInvalid},
		"bad policy":    {write(t, configText, "version: 2"), policy.ErrInvalid},
		"absolute path": {write(t, strings.Replace(configText, "policy.yaml", "/nonexistent/policy.yaml", 1), policyText), policy.ErrInvalid},
	} {
		if _, _, err := config.Load(test.path); !errors.Is(err, test.want) {
			t.Errorf("%s: error = %v, want %v", name, err, test.want)
		}
	}
}

func TestShadowModeCannotEnd(t *testing.T) {
	t.Parallel()

	approving := configText + "mode: approve\n"
	if _, _, err := config.Load(write(t, approving, policyText)); !errors.Is(err, policy.ErrUnprotected) {
		t.Errorf("without the protected list: %v, want ErrUnprotected", err)
	}
	_, _, err := config.Load(write(t, approving, policyText+protectedList))
	if !errors.Is(err, config.ErrModeUnsupported) || errors.Is(err, policy.ErrUnprotected) {
		t.Errorf("with the protected list: %v, want only ErrModeUnsupported", err)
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
