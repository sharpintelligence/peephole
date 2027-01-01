package policy_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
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
		{"no bot id", "id: 4242, ", "", "an update bot needs id"},
		{"no bot login", `, login: "update-bot[bot]"`, "", "an update bot needs id"},
		{"no bot", `update_bot: {id: 4242, login: "update-bot[bot]"}`, "", "either update_bot or update_bots"},
		{"one bot and a list", "version: 1\n", "version: 1\nupdate_bots: [{id: 7, login: b}]\n", "either update_bot or update_bots"},
		{"the same bot twice", `update_bot: {id: 4242, login: "update-bot[bot]"}`, "update_bots: [{id: 7, login: a}, {id: 7, login: b}]", "7 is listed twice"},
		{"check without a name", "{name: test, app_id: 15368}", "{app_id: 15368}", "each check needs name and app_id"},
		{"rule without a name", "name: slow", "name: ''", "unique name"},
		{"rule without datasources", "    datasources: [docker]\n", "", "needs datasources"},
		{"rule without packages", "    packages: [\"**\"]\n", "", "needs datasources"},
		{"rule without paths", "    paths: [\"deploy/**\", \"images/**\"]\n", "", "needs datasources"},
		{"bad repository", "  acme/shop:", "  acme:", "not owner/name"},
		{"repository twice in different case", "  acme/paths:", "  Acme/Shop:", "listed twice in different case"},
		{"check without application", "{name: test, app_id: 15368}", "{name: test}", "each check needs name and app_id"},
		{"bad check path", `["images/**"]`, `["/images"]`, "required_checks of acme/shop"},
		{"bad never-approve path", `["deploy/payments/**"]`, `["../x"]`, "never_approve_paths"},
		{"bad moving tag", "version: 1", "two_number_tags_move: [\"/x\"]\nversion: 1", "two_number_tags_move"},
		{"bad never-approve package", `["registry.example/models/**",`, `["/models",`, "never_approve_packages"},
		{"shorter soak for security", "version: 1\n", "version: 1\nsecurity_soak: {severities: [critical], soak: 0s}\n", "security_soak"},
		{"compiled rule for advisories switched off", "version: 1\n", "version: 1\nadvisories: {hold_introduced: critical}\n", "hold_introduced"},
		{"database age without a limit", "version: 1\n", "version: 1\nadvisories: {max_database_age: 365d}\n", "advisories.max_database_age"},
		{"database age too short", "version: 1\n", "version: 1\nadvisories: {max_database_age: 1h}\n", "advisories.max_database_age"},
		{"duplicate rule", "name: slow", "name: images", "unique name"},
		{"rule without kinds", "    kinds: [patch]\n", "", "needs datasources"},
		{"soak below the minimum", "soak: 14d", "soak: 23h", "soak of at least"},
		{"no soak", "    soak: 14d\n", "", "soak of at least"},
		{"bad rule repository", "repositories: [acme/shop]", "repositories: [shop]", "not owner/name"},
		{"chart datasource", "datasources: [docker]", "datasources: [helm]", "cannot be approved"},
		{"package datasource", "datasources: [docker]", "datasources: [docker, npm]", "cannot be approved"},
		{"bad repository for unbuilt modules", "version: 1\n", "version: 1\nunbuilt_modules_need_no_rule: [shop]\n", "not owner/name"},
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

func TestEachBotWorksAlone(t *testing.T) {
	t.Parallel()

	const second = 7
	text := strings.Replace(policyText, `update_bot: {id: 4242, login: "update-bot[bot]"}`, `update_bots: [{id: 4242, login: "update-bot[bot]"}, {id: 7, login: "other-bot[bot]"}]`, 1)
	if text == policyText {
		t.Fatal("the policy names its bot differently")
	}
	rules := parse(t, text)
	own := func(s *facts.Snapshot) {
		s.Author = facts.Account{ID: second, Login: "other-bot[bot]"}
		for i := range s.Pushes {
			s.Pushes[i].Actor = s.Author
		}
		for i := range s.Commits {
			s.Commits[i].Author = second
		}
	}
	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   policy.Code
	}{
		"the first bot":                   {func(*facts.Snapshot) {}, ""},
		"the second bot":                  {own, ""},
		"a push by the other bot":         {func(s *facts.Snapshot) { s.Pushes[0].Actor.ID = second }, policy.ForeignPush},
		"a commit by the other bot":       {func(s *facts.Snapshot) { s.Commits[0].Author = second }, policy.UnverifiedCommit},
		"a person's pull request":         {func(s *facts.Snapshot) { s.Author.ID = strangerID }, policy.ForeignAuthor},
		"a person's push to a bot's work": {func(s *facts.Snapshot) { own(s); s.Pushes[0].Actor.ID = strangerID }, policy.ForeignPush},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			test.change(&snapshot)
			decision := rules.Evaluate(snapshot, goodVerdict(), now)
			if test.want == "" && decision.Outcome != policy.Merge || test.want != "" && !slices.Contains(codes(decision), test.want) {
				t.Errorf("decision = %+v, want %q", decision, test.want)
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

func TestNames(t *testing.T) {
	t.Parallel()

	parsed := parse(t, strings.Replace(policyText, "datasources: [docker]", "datasources: [docker, go]", 1))
	for _, test := range []struct {
		repository string
		datasource facts.Datasource
		want       bool
	}{{"Acme/Shop", facts.Go, true}, {"acme/other", facts.Go, false}, {"acme/other", facts.Container, true}, {"acme/shop", facts.NPM, false}} {
		if got := parsed.Names(test.repository, test.datasource); got != test.want {
			t.Errorf("%s in %s: %v", test.datasource, test.repository, got)
		}
	}
	if parse(t, policyText).Names("acme/shop", facts.Go) {
		t.Error("Go modules are on without a rule that names them")
	}
}
