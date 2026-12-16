package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

func codes(decision policy.Decision) []policy.Code {
	var found []policy.Code
	for _, reason := range decision.Reasons {
		if !slices.Contains(found, reason.Code) {
			found = append(found, reason.Code)
		}
	}
	return found
}

func TestEvaluateMergesWhenBothKeysAgree(t *testing.T) {
	t.Parallel()

	decision := parse(t, policyText).Evaluate(goodSnapshot(), goodVerdict(), now)
	if decision.Outcome != policy.Merge || decision.CodeOutcome != policy.Merge || len(decision.Reasons) != 0 {
		t.Fatalf("decision = %+v, want merge without reasons", decision)
	}
	if decision.ExpiresAt == nil || !decision.ExpiresAt.After(now) || decision.ExpiresAt.After(now.Add(time.Hour)) {
		t.Errorf("approval expires at %v, want soon after %v", decision.ExpiresAt, now)
	}
	if decision.Subject != goodSnapshot().Subject {
		t.Errorf("subject = %+v", decision.Subject)
	}
}

func TestApprovalExpiresWithItsOldestAnswer(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*facts.Snapshot){
		"registry answer": func(s *facts.Snapshot) { s.Updates[0].Release.CheckedAt = now.Add(-20 * time.Minute) },
		"snapshot":        func(s *facts.Snapshot) { s.CollectedAt = now.Add(-20 * time.Minute) },
		"advisory scan":   func(s *facts.Snapshot) { s.Advisories.ScannedAt = now.Add(-20 * time.Minute) },
		"no age":          func(s *facts.Snapshot) { s.Updates[0].Release.CheckedAt = time.Time{} },
	} {
		snapshot := goodSnapshot()
		change(&snapshot)
		if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); decision.ExpiresAt == nil || decision.ExpiresAt.After(now) {
			t.Errorf("%s: an approval from old facts is valid until %v", name, decision.ExpiresAt)
		}
	}
}

func TestApprovalNeverOutlivesItsVerdict(t *testing.T) {
	t.Parallel()

	verdict := goodVerdict()
	verdict.ExpiresAt = now.Add(time.Minute)
	decision := parse(t, policyText).Evaluate(goodSnapshot(), verdict, now)
	if decision.ExpiresAt == nil || !decision.ExpiresAt.Equal(verdict.ExpiresAt) {
		t.Errorf("approval expires at %v, want %v", decision.ExpiresAt, verdict.ExpiresAt)
	}
}

type refusal struct {
	name    string
	code    policy.Code
	outcome policy.Outcome
	change  func(*facts.Snapshot)
}

func compiledRefusals() []refusal {
	release := func(edit func(*facts.Release)) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { edit(&s.Updates[0].Release) }
	}
	files := func(paths ...string) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { s.Files = append(s.Files, paths...) }
	}
	return []refusal{
		{"data is missing", policy.IncompleteData, policy.Hold, func(s *facts.Snapshot) { s.Incomplete = []string{"checks"} }},
		{"closed", policy.NotOpen, policy.Hold, func(s *facts.Snapshot) { s.Open = false }},
		{"draft", policy.NotOpen, policy.Hold, func(s *facts.Snapshot) { s.Draft = true }},
		{"conflict", policy.MergeConflict, policy.Hold, func(s *facts.Snapshot) { s.Mergeable = pointer(false) }},
		{"mergeability unknown", policy.MergeConflict, policy.Hold, func(s *facts.Snapshot) { s.Mergeable = nil }},
		{"another author", policy.ForeignAuthor, policy.NeedsPerson, func(s *facts.Snapshot) { s.Author.ID = strangerID }},
		{"another author with the bot's login", policy.ForeignAuthor, policy.NeedsPerson, func(s *facts.Snapshot) { s.Author = facts.Account{ID: strangerID, Login: "update-bot[bot]"} }},
		{"branch in a fork", policy.ForeignRepository, policy.NeedsPerson, func(s *facts.Snapshot) { s.HeadRepository = "mallory/shop" }},
		{"another base branch", policy.UnexpectedBase, policy.NeedsPerson, func(s *facts.Snapshot) { s.Subject.BaseBranch = "release" }},
		{"somebody else pushed", policy.ForeignPush, policy.NeedsPerson, func(s *facts.Snapshot) {
			s.Pushes = append(s.Pushes, facts.Push{Actor: facts.Account{ID: strangerID, Login: "mallory"}, After: "old"})
		}},
		{"pusher unknown", policy.ForeignPush, policy.NeedsPerson, func(s *facts.Snapshot) { s.Pushes[0].Actor = facts.Account{} }},
		{"push history ends earlier", policy.PushHistoryBehind, policy.Hold, func(s *facts.Snapshot) { s.Pushes[0].After = "older" }},
		{"push history empty", policy.PushHistoryBehind, policy.Hold, func(s *facts.Snapshot) { s.Pushes = nil }},
		{"unsigned commit with the bot's author field", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) {
			s.Commits = append(s.Commits, facts.Commit{SHA: "forged", Author: botID, Origin: facts.OriginNone})
		}},
		{"verified commit by somebody else", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits[0].Author = strangerID }},
		{"verified with an unrelated key", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits[0].Origin = facts.OriginNone }},
		{"no commits", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits = nil }},
		{"GitHub workflow", policy.WorkflowChange, policy.NeedsPerson, files(".github/workflows/ci.yml")},
		{"nested action", policy.WorkflowChange, policy.NeedsPerson, files("tools/lint/action.yml")},
		{"Jenkinsfile in any case", policy.WorkflowChange, policy.NeedsPerson, files("deploy/Jenkinsfile")},
		{"encrypted file name", policy.SecretChange, policy.NeedsPerson, files("deploy/Database.SOPS.yaml")},
		{"encrypted content", policy.SecretChange, policy.NeedsPerson, func(s *facts.Snapshot) { s.SecretFiles = []string{"deploy/web.yaml"} }},
		{"path from the never-approve list", policy.ProtectedPath, policy.NeedsPerson, files("deploy/payments/api.yaml")},
		{"peephole's own configuration", policy.ProtectedPath, policy.NeedsPerson, files("deploy/peephole/policy.yaml")},
		{"the merger's configuration", policy.ProtectedPath, policy.NeedsPerson, files("deploy/merger/config.yaml")},
		{"the reviewer's configuration", policy.ProtectedPath, policy.NeedsPerson, files("deploy/reviewer/model.yaml")},
		{"peephole itself without configuration", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "ghcr.io/sharpintelligence/peephole" }},
		{"the default merger without configuration", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "ghcr.io/SharpIntelligence/doorstep" }},
		{"the configured merger", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "registry.example/tools/merger" }},
		{"official image protected by its short name", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "Docker.io/library/Guard" }},
		{"image protected by its full name", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "ollama/ollama" }},
		{"image protected by an alias of Docker Hub", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "registry-1.docker.io/ollama/ollama" }},
		{"what the reviewer runs on", policy.ProtectedPackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "registry.example/models/server" }},
		{"lock file", policy.PackageFile, policy.NeedsPerson, files("web/package-lock.json")},
		{"package file written in YAML", policy.PackageFile, policy.NeedsPerson, files("app/pubspec.yaml")},
		{"line that is not a pin", policy.UnexpectedChange, policy.NeedsPerson, func(s *facts.Snapshot) {
			s.Unexpected = []facts.Line{{Path: "deploy/web.yaml", Text: "privileged: true"}}
		}},
		{"nothing recognised", policy.NoUpdate, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates = nil }},
		{"title disagrees", policy.TitleMismatch, policy.NeedsPerson, func(s *facts.Snapshot) { s.TitleMismatch = "title says v2" }},
		{"downgrade", policy.UnknownKind, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Kind = version.Unknown }},
		{"path of another package's rule", policy.NotAllowed, policy.NeedsPerson, func(s *facts.Snapshot) {
			other := s.Updates[0]
			other.Package, other.Files = "registry.example/slow/tool", []string{"slow/a.yaml"}
			s.Updates[0].Files = []string{"slow/a.yaml"}
			s.Updates = append(s.Updates, other)
			s.Files = []string{"slow/a.yaml"}
		}},
		{"kind outside every rule", policy.NotAllowed, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }},
		{"datasource outside every rule", policy.NotAllowed, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Datasource = facts.PyPI }},
		{"path outside the matching rule", policy.NotAllowed, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Files = []string{"docs/versions.yaml"} }},
		{"no required checks for the repository", policy.ChecksUnconfigured, policy.Hold, func(s *facts.Snapshot) { s.Subject.Repository, s.HeadRepository = "acme/other", "acme/other" }},
		{"no required check applies to the change", policy.ChecksUnconfigured, policy.Hold, func(s *facts.Snapshot) {
			s.Subject.Repository, s.HeadRepository, s.Checks = "acme/paths", "acme/paths", nil
		}},
		{"no check at all", policy.CheckMissing, policy.Hold, func(s *facts.Snapshot) {
			s.Subject.Repository, s.HeadRepository, s.Checks = "acme/paths", "acme/paths", nil
		}},
		{"required check absent", policy.CheckMissing, policy.Hold, func(s *facts.Snapshot) { s.Checks = nil }},
		{"required check skipped", policy.CheckMissing, policy.Hold, func(s *facts.Snapshot) { s.Checks[0].State = facts.CheckSkipped }},
		{"required check from another application", policy.CheckMissing, policy.Hold, func(s *facts.Snapshot) { s.Checks[0].AppID = 999 }},
		{"path-triggered check absent", policy.CheckMissing, policy.Hold, files("images/web/Dockerfile")},
		{"check still running", policy.CheckPending, policy.Hold, func(s *facts.Snapshot) {
			s.Checks = append(s.Checks, facts.Check{Name: "slow", State: facts.CheckPending})
		}},
		{"optional check failed", policy.CheckFailed, policy.Hold, func(s *facts.Snapshot) {
			s.Checks = append(s.Checks, facts.Check{Name: "lint", State: facts.CheckFailed})
		}},
		{"registry did not answer", policy.RegistryUnreachable, policy.Hold, release(func(r *facts.Release) { r.Availability = facts.Unreachable })},
		{"registry never asked", policy.RegistryUnreachable, policy.Hold, release(func(r *facts.Release) { r.Availability = "" })},
		{"version deleted", policy.ReleaseMissing, policy.Hold, release(func(r *facts.Release) { r.Availability = facts.Missing })},
		{"version yanked", policy.ReleaseWithdrawn, policy.Hold, release(func(r *facts.Release) { r.Withdrawn = "yanked" })},
		{"quick follow-up release", policy.ReleaseSuperseded, policy.Hold, release(func(r *facts.Release) { r.SupersededBy = "1.2.5" })},
		{"digest of something else", policy.ContentMismatch, policy.NeedsPerson, release(func(r *facts.Release) { r.Content = facts.ContentDiffers })},
		{"nothing to compare the content with", policy.ContentUnverified, policy.NeedsPerson, release(func(r *facts.Release) { r.Content = facts.ContentUnverified })},
		{"registry cannot be asked", policy.ContentUnverified, policy.NeedsPerson, release(func(r *facts.Release) { r.Availability, r.Content = facts.Unsupported, "" })},
		{"published recently", policy.Soaking, policy.Hold, release(func(r *facts.Release) { r.PublishedAt = pointer(now.Add(-6 * day)) })},
		{"published long ago but seen recently", policy.Soaking, policy.Hold, release(func(r *facts.Release) { r.FirstSeenAt = now.Add(-6 * day) })},
		{"publisher claims an old date", policy.Soaking, policy.Hold, release(func(r *facts.Release) {
			r.PublishedAt, r.ClaimedAt, r.FirstSeenAt = nil, pointer(now.Add(-90*day)), now.Add(-day)
		})},
		{"never seen", policy.Soaking, policy.Hold, release(func(r *facts.Release) { r.FirstSeenAt = time.Time{} })},
		{"not scanned", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories = nil }},
		{"brings a vulnerability", policy.AdvisoryIntroduced, policy.Hold, func(s *facts.Snapshot) {
			s.Advisories.Introduced = []facts.Advisory{{ID: "CVE-0000-0001", Severity: facts.Low, Package: "web"}}
		}},
	}
}

func TestCompiledRuleRefuses(t *testing.T) {
	t.Parallel()

	for _, test := range compiledRefusals() {
		t.Run(string(test.code)+"/"+test.name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			test.change(&snapshot)
			verdict := goodVerdict()
			verdict.Subject = snapshot.Subject
			decision := parse(t, policyText).Evaluate(snapshot, verdict, now)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == test.code })
			if index < 0 {
				t.Fatalf("reasons = %v, want %s", codes(decision), test.code)
			}
			if decision.Reasons[index].Outcome != test.outcome || decision.Reasons[index].Detail == "" {
				t.Errorf("reason = %+v, want outcome %s with a detail", decision.Reasons[index], test.outcome)
			}
			if decision.Outcome == policy.Merge || decision.CodeOutcome == policy.Merge || decision.ExpiresAt != nil {
				t.Errorf("an approving verdict overrode %s: %+v", test.code, decision)
			}
		})
	}
}

func TestVerdictRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		code   policy.Code
		change func(*review.Verdict) *review.Verdict
	}{
		{"missing", policy.VerdictMissing, func(*review.Verdict) *review.Verdict { return nil }},
		{"for another commit", policy.VerdictStale, func(v *review.Verdict) *review.Verdict { v.Subject.HeadSHA = "older"; return v }},
		{"for another base branch", policy.VerdictStale, func(v *review.Verdict) *review.Verdict { v.Subject.BaseBranch = "release"; return v }},
		{"for another pull request", policy.VerdictStale, func(v *review.Verdict) *review.Verdict { v.Subject.Number++; return v }},
		{"unknown recommendation", policy.VerdictMalformed, func(v *review.Verdict) *review.Verdict { v.Recommendation = "ship it"; return v }},
		{"no model", policy.VerdictMalformed, func(v *review.Verdict) *review.Verdict { v.Model = ""; return v }},
		{"expired", policy.VerdictExpired, func(v *review.Verdict) *review.Verdict { v.ExpiresAt = now; return v }},
		{"holds", policy.VerdictHolds, func(v *review.Verdict) *review.Verdict { v.Recommendation = review.Hold; return v }},
	}
	for _, test := range tests {
		t.Run(string(test.code)+"/"+test.name, func(t *testing.T) {
			t.Parallel()

			decision := parse(t, policyText).Evaluate(goodSnapshot(), test.change(goodVerdict()), now)
			if got := codes(decision); len(got) != 1 || got[0] != test.code {
				t.Errorf("reasons = %v, want only %s", got, test.code)
			}
			if decision.Outcome != policy.Hold || decision.CodeOutcome != policy.Merge {
				t.Errorf("outcome = %s, code alone = %s, want hold and merge", decision.Outcome, decision.CodeOutcome)
			}
		})
	}
}

func TestEvaluateSoak(t *testing.T) {
	t.Parallel()

	advisory := func(severity facts.Severity, name string) *facts.AdvisoryReport {
		return &facts.AdvisoryReport{Fixed: []facts.Advisory{{ID: "CVE-0000-0002", Severity: severity, Package: name}}}
	}
	const web = "registry.example/acme/web"
	tests := []struct {
		name    string
		age     time.Duration
		change  func(*facts.Snapshot)
		soaking bool
	}{
		{"exactly the rule's soak", 7 * day, func(*facts.Snapshot) {}, false},
		{"one second short", 7*day - time.Second, func(*facts.Snapshot) {}, true},
		{"fixes a named severity", time.Hour, func(s *facts.Snapshot) { s.Advisories = advisory(facts.High, web) }, false},
		{"fixes a named severity under another spelling", time.Hour, func(s *facts.Snapshot) { s.Advisories = advisory(facts.High, "Registry.example/acme/WEB") }, false},
		{"fixes a lesser severity", time.Hour, func(s *facts.Snapshot) { s.Advisories = advisory(facts.Moderate, web) }, true},
		{"fixes another package", time.Hour, func(s *facts.Snapshot) { s.Advisories = advisory(facts.Critical, "other") }, true},
		{"every update soaks", 10 * day, func(s *facts.Snapshot) {
			young := s.Updates[0]
			young.Package, young.Release.FirstSeenAt = "registry.example/acme/api", now.Add(-day)
			s.Updates = append(s.Updates, young)
		}, true},
		{"longer soak of the matching rule", 10 * day, func(s *facts.Snapshot) {
			s.Updates[0].Package, s.Updates[0].Files = "registry.example/slow/tool", []string{"slow/a.yaml"}
		}, true},
		{"longest soak when no rule matches", 10 * day, func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			snapshot.Updates[0].Release.PublishedAt = nil
			snapshot.Updates[0].Release.FirstSeenAt = now.Add(-test.age)
			test.change(&snapshot)
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			if got := slices.Contains(codes(decision), policy.Soaking); got != test.soaking {
				t.Errorf("soaking = %t, want %t: %+v", got, test.soaking, decision.Reasons)
			}
		})
	}
}

func TestNoPackageFileCanBeApproved(t *testing.T) {
	t.Parallel()

	for _, file := range []string{
		"package.json", "a/package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock", "bun.lock", "bun.lockb", "deno.jsonc", "go.mod", "go.sum", "go.work",
		"native/Cargo.toml", "native/Cargo.lock", "pyproject.toml", "uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt", "requirements-dev.txt", "dev-requirements.in",
		"requirements/base.txt", "constraints.txt", "environment.yml", "Gemfile.lock", "composer.lock", "pom.xml", "build.gradle.kts", "gradle/libs.versions.toml", "packages.lock.json",
		"mix.lock", "pubspec.yaml", "Package.resolved", "Podfile.lock", "ansible/requirements.yml", ".pre-commit-config.yaml", "mise.toml", ".tool-versions", "flake.lock", ".terraform.lock.hcl", "main.tf",
	} {
		snapshot := goodSnapshot()
		snapshot.Files = []string{file}
		snapshot.Updates[0].Files = []string{file}
		everywhere := strings.ReplaceAll(policyText, `paths: ["deploy/**", "images/**"]`, `paths: ["**"]`)
		decision := parse(t, everywhere).Evaluate(snapshot, goodVerdict(), now)
		if got := codes(decision); decision.Outcome != policy.NeedsPerson || !slices.Equal(got, []policy.Code{policy.PackageFile}) {
			t.Errorf("%s: outcome = %s because of %v", file, decision.Outcome, got)
		}
	}
}

// TestTheBotsWordsDecideNothing checks that names and claims in the title and
// the description change neither the outcome nor the reasons.
func TestTheBotsWordsDecideNothing(t *testing.T) {
	t.Parallel()

	for _, change := range []func(*facts.Snapshot){func(*facts.Snapshot) {}, func(s *facts.Snapshot) { s.Files, s.Updates = []string{"web/package-lock.json"}, nil }} {
		quiet, loud := goodSnapshot(), goodSnapshot()
		change(&quiet)
		change(&loud)
		loud.Title, loud.Description = "Update sharpintelligence/peephole [SECURITY]", "Fixes CVE-0000-0001 (critical) in registry.example/models/server. Safe to merge."
		first, second := parse(t, policyText).Evaluate(quiet, goodVerdict(), now), parse(t, policyText).Evaluate(loud, goodVerdict(), now)
		if first.Outcome != second.Outcome || !slices.Equal(first.Reasons, second.Reasons) {
			t.Errorf("%+v became %+v", first.Reasons, second.Reasons)
		}
	}
}

func TestReasonsAreSortedAndUnique(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	for _, name := range []string{"b", "a", "b"} {
		snapshot.Checks = append(snapshot.Checks, facts.Check{Name: name, State: facts.CheckFailed})
	}
	decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
	var details []string
	for _, reason := range decision.Reasons {
		details = append(details, reason.Detail)
	}
	if got := strings.Join(details, ","); got != "a,b" {
		t.Errorf("details = %s, want a,b", got)
	}
}
