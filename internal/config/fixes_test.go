package config_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/config"
)

const fixing = configText + `fixes:
  enabled: true
  repositories: [Acme/Shop]
  github: {token_endpoint: {url: "https://tokens.example/fixes", bearer_file: /run/secrets/fixes}}
`

func TestFixesNeedTheirOwnCredential(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(fixing))
	if err != nil || !slices.Equal(parsed.FixingRepositories(), []string{"Acme/Shop"}) || parsed.Fixes.BranchPrefix != config.DefaultBranchPrefix || parsed.FixAPIURL() != "https://api.github.com" {
		t.Fatalf("fixes are off: %+v, %v", parsed, err)
	}
	for name, test := range map[string]struct{ old, new, want string }{
		"no credential":            {`github: {token_endpoint: {url: "https://tokens.example/fixes", bearer_file: /run/secrets/fixes}}`, "", "needs fixes.github"},
		"two credentials":          {"bearer_file: /run/secrets/fixes}", "bearer_file: /run/secrets/fixes}, token_file: /t", "at most one"},
		"an incomplete endpoint":   {", bearer_file: /run/secrets/fixes", "", "fixes.github.token_endpoint needs"},
		"an incomplete App":        {`token_endpoint: {url: "https://tokens.example/fixes", bearer_file: /run/secrets/fixes}`, "app: {app_id: \"1\"}", "fixes.github.app needs"},
		"no repository":            {"  repositories: [Acme/Shop]\n", "", "needs fixes.repositories"},
		"a repository not watched": {"[Acme/Shop]", "[acme/other]", "is not listed in repositories"},
		"a repository twice":       {"[Acme/Shop]", "[acme/shop, Acme/Shop]", "is listed twice"},
		"the bot's branches":       {"  enabled: true\n", "  enabled: true\n  branch_prefix: renovate/fixes/\n", "overlaps the branches of an update bot"},
		"a prefix of the bot's":    {"  enabled: true\n", "  enabled: true\n  branch_prefix: Dependabot/\n", "overlaps"},
		"a prefix without slash":   {"  enabled: true\n", "  enabled: true\n  branch_prefix: agent\n", "must be letters"},
		"a prefix with dots":       {"  enabled: true\n", "  enabled: true\n  branch_prefix: a/../b/\n", "must be letters"},
		"a switch nobody knows":    {"  enabled: true\n", "  enabled: true\n  approve: true\n", "approve"},
		"an address that is not":   {"  enabled: true\n", "  enabled: true\n  api_url: broker\n", "fixes.api_url must be"},
	} {
		changed := strings.Replace(fixing, test.old, test.new, 1)
		if changed == fixing {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := config.Parse([]byte(changed)); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

func TestFixesCanBeWrittenElsewhere(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(strings.Replace(fixing, "  enabled: true\n", "  enabled: true\n  api_url: http://broker.example/github-api\n", 1)))
	if err != nil || parsed.FixAPIURL() != "http://broker.example/github-api" {
		t.Fatalf("api_url ignored: %+v, %v", parsed, err)
	}
}

func TestFixesAreOffUnlessAskedFor(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"nothing said":      configText,
		"settings prepared": configText + "fixes: {repositories: [acme/shop], branch_prefix: agent/fixes/, github: {token_file: /t}}\n",
		"switched off":      strings.Replace(fixing, "enabled: true", "enabled: false", 1),
	} {
		parsed, err := config.Parse([]byte(text))
		if err != nil || parsed.FixingRepositories() != nil {
			t.Errorf("%s: fixes are on, %v", name, err)
		}
	}
}

const pinRule = `  pins:
    acme/shop:
      - file: .github/workflows/scan.yml
        version: env.GRYPE_VERSION
        checksums:
          env.GRYPE_SHA256: https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_amd64.tar.gz
`

func TestFixesPairVersionsWithChecksumsByRule(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(fixing + pinRule))
	if err != nil || len(parsed.Fixes.Pins["acme/shop"]) != 1 || parsed.Fixes.Pins["acme/shop"][0].Version != "env.GRYPE_VERSION" {
		t.Fatalf("pins = %+v, %v", parsed, err)
	}
	for name, test := range map[string]struct{ old, new, want string }{
		"a repository not fixed": {"    acme/shop:", "    acme/other:", "is not listed in fixes.repositories"},
		"no checksums":           {"        checksums:\n          env.GRYPE_SHA256: https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_amd64.tar.gz\n", "", "needs checksums"},
		"another variable":       {"_linux_amd64", "_linux_{arch}", "other than {version}"},
		"the version twice": {
			"_linux_amd64.tar.gz\n", "_linux_amd64.tar.gz\n      - file: .github/workflows/scan.yml\n        version: env.GRYPE_VERSION\n        checksums: {env.OTHER: \"https://github.com/o/r/releases/download/{version}/r\"}\n", "env.GRYPE_VERSION is named twice",
		},
		"a repository twice in other case": {
			"_linux_amd64.tar.gz\n", "_linux_amd64.tar.gz\n    Acme/Shop:\n      - file: .github/workflows/scan.yml\n        version: env.GRYPE_VERSION\n        checksums: {env.OTHER: \"https://github.com/o/r/releases/download/{version}/r\"}\n", "env.GRYPE_VERSION is named twice",
		},
		"an unknown field": {"        version:", "        arch: amd64\n        version:", "arch"},
	} {
		changed := strings.Replace(fixing+pinRule, test.old, test.new, 1)
		if changed == fixing+pinRule {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := config.Parse([]byte(changed)); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}
