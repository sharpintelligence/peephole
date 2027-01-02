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

const hostedPins = `  hosts:
    get.helm.sh: {repository: helm/helm, tag: "v{version}"}
  pins:
    acme/shop:
      - file: .github/workflows/render.yml
        version: env.HELM_VERSION
        checksums:
          env.HELM_SHA256: https://get.helm.sh/helm-v{version}-linux-amd64.tar.gz
`

func TestFixesNameTheHostsOfProjectsOutsideGitHub(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(fixing + hostedPins))
	if err != nil || len(parsed.Fixes.Hosts) != 1 || parsed.Fixes.Hosts["get.helm.sh"].Repository != "helm/helm" || parsed.Fixes.Hosts["get.helm.sh"].Tag != "v{version}" {
		t.Fatalf("hosts = %+v, %v", parsed, err)
	}
	if parsed, err := config.Parse([]byte(configText + "fixes: {hosts: {dl.example.org: {repository: o/r, tag: \"{version}\"}}}\n")); err != nil || len(parsed.Fixes.Hosts) != 1 {
		t.Fatalf("hosts need no fixes: %+v, %v", parsed, err)
	}
	for name, test := range map[string]struct{ old, new, want string }{
		"GitHub":                  {"    get.helm.sh:", "    github.com:", `"github.com" must be a host name`},
		"capitals":                {"    get.helm.sh:", "    Get.Helm.sh:", `"Get.Helm.sh" must be a host name in lowercase`},
		"a port":                  {"    get.helm.sh:", "    \"get.helm.sh:443\":", "must be a host name"},
		"a dot at the end":        {"    get.helm.sh:", "    get.helm.sh.:", "must be a host name"},
		"an address in numbers":   {"    get.helm.sh:", "    192.0.2.1:", "must be a host name"},
		"an IPv6 address":         {"    get.helm.sh:", "    \"[2001:db8::1]\":", "must be a host name"},
		"a wildcard":              {"    get.helm.sh:", "    \"*.helm.sh\":", "must be a host name"},
		"an address":              {"    get.helm.sh:", "    https://get.helm.sh:", "must be a host name"},
		"no repository":           {"repository: helm/helm, ", "", "fixes.hosts: get.helm.sh: invalid download host: repository"},
		"a tag without version":   {"v{version}\"}", "v4\"}", "does not name {version}"},
		"a tag with a variable":   {"v{version}\"}", "v{version}-{arch}\"}", "fixes.hosts: get.helm.sh: invalid download host: tag"},
		"an unknown field":        {"repository: helm/helm, ", "repository: helm/helm, key: x, ", "key"},
		"a rule on another host":  {"https://get.helm.sh/helm-v", "https://dl.example.org/helm-v", "fixes.pins: acme/shop: entry 1: dl.example.org is not listed in fixes.hosts"},
		"a rule on a longer host": {"https://get.helm.sh/helm-v", "https://mirror.get.helm.sh/helm-v", "mirror.get.helm.sh is not listed in fixes.hosts"},
		"a rule without hosts":    {"  hosts:\n    get.helm.sh: {repository: helm/helm, tag: \"v{version}\"}\n", "", "get.helm.sh is not listed in fixes.hosts"},
		"a rule on plain http":    {"https://get.helm.sh/helm-v", "http://get.helm.sh/helm-v", "is not a download from a GitHub release"},
	} {
		changed := strings.Replace(fixing+hostedPins, test.old, test.new, 1)
		if changed == fixing+hostedPins {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := config.Parse([]byte(changed)); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

const signingKeys = `  keys:
    acme/tool:
      file: /etc/peephole/keys/tool.asc
      fingerprints: [0123456789ABCDEF0123456789ABCDEF01234567, 89abcdef0123456789abcdef0123456789abcdef]
`

func TestFixesNameTheKeysThatSignForAProject(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(fixing + signingKeys))
	if keys := parsed.Fixes.Keys["acme/tool"]; err != nil || len(parsed.Fixes.Keys) != 1 || keys.File != "/etc/peephole/keys/tool.asc" || !slices.Equal(keys.Fingerprints, []string{"0123456789ABCDEF0123456789ABCDEF01234567", "89abcdef0123456789abcdef0123456789abcdef"}) {
		t.Fatalf("keys = %+v, %v", parsed.Fixes.Keys, err)
	}
	if parsed, err := config.Parse([]byte(configText + "fixes: {keys: {o/r: {file: keys.asc, fingerprints: [\"0123456789012345678901234567890123456789\"]}}}\n")); err != nil || len(parsed.Fixes.Keys) != 1 {
		t.Fatalf("keys need no fixes: %+v, %v", parsed, err)
	}
	if parsed, err := config.Parse([]byte(configText + "fixes: {keys: {o/r: {file: keys.asc, fingerprints: [0123456789012345678901234567890123456789, 1234567890123456789012345678901234567e89]}}}\n")); err != nil || !slices.Equal(parsed.Fixes.Keys["o/r"].Fingerprints, []string{"0123456789012345678901234567890123456789", "1234567890123456789012345678901234567e89"}) {
		t.Fatalf("a fingerprint that reads as a number: %+v, %v", parsed.Fixes.Keys, err)
	}
	for name, test := range map[string]struct{ old, new, want string }{
		"a repository without owner": {"    acme/tool:", "    restic:", `fixes.keys: "restic" must be <owner>/<name>`},
		"a repository twice":         {"  keys:\n", "  keys:\n    Acme/Tool: {file: /k.asc, fingerprints: [0123456789ABCDEF0123456789ABCDEF01234567]}\n", `fixes.keys: "acme/tool" is listed twice`},
		"no file":                    {"      file: /etc/peephole/keys/tool.asc\n", "", "fixes.keys: acme/tool: invalid signing keys: no file"},
		"no fingerprints":            {"      fingerprints: [0123456789ABCDEF0123456789ABCDEF01234567, 89abcdef0123456789abcdef0123456789abcdef]\n", "", "fixes.keys: acme/tool: invalid signing keys: no fingerprints"},
		"a key ID":                   {"0123456789ABCDEF0123456789ABCDEF01234567,", "89ABCDEF01234567,", "must be the 40 hex digits of a primary key"},
		"a fingerprint with blanks":  {"0123456789ABCDEF0123456789ABCDEF01234567,", "\"0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567\",", "must be the 40 hex digits of a primary key"},
		"a fingerprint twice":        {"89abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef01234567", "is listed twice"},
		"the key itself":             {"      file: /etc/peephole/keys/tool.asc\n", "      file: /etc/peephole/keys/tool.asc\n      key: x\n", "key"},
	} {
		changed := strings.Replace(fixing+signingKeys, test.old, test.new, 1)
		if changed == fixing+signingKeys {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := config.Parse([]byte(changed)); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

func TestRepairsByAgentsNeedAJobService(t *testing.T) {
	t.Parallel()

	const agents = fixing + "  agents: {repositories: [acme/shop], time_limit: 90m}\n"
	const service = "reviews: {enabled: true, jobs: {url: \"https://jobs.example\", token_file: /j}}\n"
	parsed, err := config.Parse([]byte(agents + service))
	if err != nil || !slices.Equal(parsed.RepairingRepositories(), []string{"acme/shop"}) || parsed.Fixes.Agents.Agent != "pi" || *parsed.Fixes.Agents.AtOnce != 1 {
		t.Fatalf("repairs are off: %+v, %v", parsed, err)
	}
	for name, test := range map[string]struct{ text, want string }{
		"no job service":         {agents, "fixes.agents needs reviews.jobs"},
		"a repository not fixed": {strings.Replace(agents, "{repositories: [acme/shop]", "{repositories: [acme/other]", 1) + service, "is not listed in fixes.repositories"},
		"no repository":          {strings.Replace(agents, "repositories: [acme/shop], ", "", 1) + service, "fixes.agents needs repositories"},
		"too long":               {strings.Replace(agents, "90m", "3h", 1) + service, "fixes.agents.time_limit must be"},
		"none at once":           {strings.Replace(agents, "90m", "90m, at_once: 0", 1) + service, "fixes.agents.at_once must be"},
	} {
		if _, err := config.Parse([]byte(test.text)); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}
