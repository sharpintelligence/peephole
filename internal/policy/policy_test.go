package policy_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestParseRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"no version", "version: 1\n", "", "version must be 1"},
		{"newer version", "version: 1\n", "version: 2\n", "version must be 1"},
		{"unknown field", "version: 1\n", "version: 1\nallow_everything: true\n", "allow_everything"},
		{"compiled rule switched off", "version: 1\n", "version: 1\ndisable: [foreign-push]\n", "disable"},
		{"repeated field", "version: 1\n", "version: 1\nversion: 1\n", "already defined"},
		{"no bot id", "id: 4242, ", "", "update_bot needs id"},
		{"bad repository", "  acme/shop:", "  acme:", "not owner/name"},
		{"repository twice in different case", "  acme/paths:", "  Acme/Shop:", "listed twice in different case"},
		{"check without application", "{name: test, app_id: 15368}", "{name: test}", "each check needs name and app_id"},
		{"bad check path", `["images/**"]`, `["/images"]`, "required_checks of acme/shop"},
		{"bad never-approve path", `["deploy/payments/**"]`, `["../x"]`, "never_approve_paths"},
		{"bad protected path", `["deploy/merger/**"]`, `[""]`, "protected.merger.paths"},
		{"bad severity", "[critical, high]", "[severe]", "unknown severity"},
		{"security soak without severities", "severities: [critical, high], ", "", "security_soak needs"},
		{"threshold that never holds", "version: 1\n", "version: 1\nadvisories: {hold_introduced: never}\n", "advisories.hold_introduced"},
		{"database age without a limit", "version: 1\n", "version: 1\nadvisories: {max_database_age: 365d}\n", "advisories.max_database_age"},
		{"database age too short", "version: 1\n", "version: 1\nadvisories: {max_database_age: 1h}\n", "advisories.max_database_age"},
		{"duplicate rule", "name: slow", "name: images", "unique name"},
		{"rule without kinds", "    kinds: [patch]\n", "", "needs datasources"},
		{"soak below the minimum", "soak: 14d", "soak: 23h", "soak of at least"},
		{"no soak", "    soak: 14d\n", "", "soak of at least"},
		{"bad rule repository", "repositories: [acme/shop]", "repositories: [shop]", "not owner/name"},
		{"unknown datasource", "datasources: [go]", "datasources: [unknown]", "unknown datasource"},
		{"unknown kind", "kinds: [patch]", "kinds: [unknown]", "unknown kind"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			text := strings.Replace(policyText, test.old, test.new, 1)
			if text == policyText {
				t.Fatalf("%q is not in the policy", test.old)
			}
			_, err := policy.Parse([]byte(text))
			if !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want one about %q", err, test.want)
			}
		})
	}
}

func TestPolicyWithoutRulesAllowsNothing(t *testing.T) {
	t.Parallel()

	rules, _, _ := strings.Cut(policyText, "rules:")
	decision := parse(t, rules).Evaluate(goodSnapshot(), goodVerdict(), now)
	if decision.Outcome != policy.NeedsPerson {
		t.Errorf("outcome = %s, want %s", decision.Outcome, policy.NeedsPerson)
	}
}

func TestDigestFollowsTheText(t *testing.T) {
	t.Parallel()

	first, second := parse(t, policyText), parse(t, policyText+"\n")
	if first.Digest() == second.Digest() || !strings.HasPrefix(first.Digest(), "sha256:") {
		t.Errorf("digests = %s and %s", first.Digest(), second.Digest())
	}
}

func TestReadyToApproveNeedsTheWholeProtectedList(t *testing.T) {
	t.Parallel()

	if err := parse(t, policyText).ReadyToApprove(); err != nil {
		t.Errorf("complete list: %v", err)
	}
	for _, missing := range []string{
		`packages: ["registry.example/tools/peephole"], `, `packages: ["registry.example/tools/merger"], `, `packages: ["registry.example/models/**", "docker.io/ollama/ollama", guard, Model_Server], `,
		`, paths: ["deploy/peephole/**"]`, `, paths: ["deploy/merger/**"]`, `, paths: ["deploy/reviewer/**"]`,
	} {
		t.Run(missing, func(t *testing.T) {
			t.Parallel()

			err := parse(t, strings.Replace(policyText, missing, "", 1)).ReadyToApprove()
			if !errors.Is(err, policy.ErrUnprotected) {
				t.Errorf("error = %v, want ErrUnprotected", err)
			}
		})
	}
}
