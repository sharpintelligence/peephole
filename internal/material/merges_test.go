package material_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestAnOldPinInNestedMergesNeedsAPerson(t *testing.T) {
	t.Parallel()

	const (
		nested = "a: &a {repository: ghcr.io/acme/operator}\nb: &b {<<: *a, pullPolicy: Always}\n"
		reason = "merges YAML mappings in a way that is not searched"
	)
	for name, test := range map[string]struct{ path, text, want string }{
		"two levels":           {"v.yaml", nested + "prior: {<<: *b, tag: 1.2.4}", reason},
		"name in another part": {"v.yaml", "a: &a {registry: ghcr.io, repository: acme}\nb: &b {<<: *a, x: 1}\nprior: {<<: *b, name: operator, tag: 1.2.4}", reason},
		"one level":            {"v.yaml", "a: &a {repository: ghcr.io/acme/operator}\nprior: {<<: *a, tag: 1.2.4}", "still has the old version"},
		"the new version":      {"v.yaml", nested + "new: {<<: *b, tag: 1.2.5}", ""},
		"escaped version":      {"v.yaml", nested + `prior: {<<: *b, tag: "1\x2e2.4"}`, reason},
		"escaped name":         {"v.yaml", "a: &a {repository: \"ghcr.io/acme/oper\\u0061tor\"}\nb: &b {<<: *a, x: 1}\nprior: {<<: *b, tag: 1.2.4}", reason},
		"both escaped":         {"v.yaml", "a: &a {repository: \"ghcr.io/acme/oper\\u0061tor\"}\nb: &b {<<: *a, x: 1}\nprior: {<<: *b, tag: \"1\\x2e2.4\"}", reason},
		"version on two lines": {"v.yaml", nested + "prior:\n  <<: *b\n  tag: \"1.2\\\n    .4\"\n", reason},
		"escaped new version":  {"v.yaml", nested + `new: {<<: *b, tag: "1\x2e2.5"}`, ""},
		"another image":        {"v.yaml", "a: &a {repository: ghcr.io/acme/web}\nb: &b {<<: *a, x: 1}\nprior: {<<: *b, tag: 1.2.4}", ""},
		"not YAML":             {"v.txt", nested + "prior: {<<: *b, tag: 1.2.4}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{test.path: test.text})})
			found := collect(t, gitHub, update)
			if !strings.Contains(found.obstacles, test.want) || (test.want == "") != (found.obstacles == "") {
				t.Fatalf("obstacles = %q, want %q", found.obstacles, test.want)
			}
			if last := found.decision.Reasons[len(found.decision.Reasons)-1]; test.want == reason && (last.Code != policy.ReviewImpossible || last.Outcome != policy.NeedsPerson) {
				t.Errorf("reason = %+v", last)
			}
		})
	}
	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"v.yaml": nested + "same: {<<: *b, tag: 1.2.5}"}), extra: []string{"acme/operator@v1.2.5"}})
	update.OldVersion, update.NewDigest = update.NewVersion, "sha256:new"
	if found := collect(t, gitHub, update); found.obstacles != "" {
		t.Errorf("obstacles = %q where only the digest changes, which is searched as text", found.obstacles)
	}
}
