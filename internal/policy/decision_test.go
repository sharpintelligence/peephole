package policy_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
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
		"advisory data":   func(s *facts.Snapshot) { s.Advisories.Updates[0].DataFrom = now.Add(-5 * day) },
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
		{"the repaired pull request is gone", policy.RepairOutdated, policy.Hold, func(s *facts.Snapshot) { s.Repair = &facts.Repair{Number: 3} }},
		{"pusher unknown", policy.ForeignPush, policy.NeedsPerson, func(s *facts.Snapshot) { s.Pushes[0].Actor = facts.Account{} }},
		{"push history ends earlier", policy.PushHistoryBehind, policy.Hold, func(s *facts.Snapshot) { s.Pushes[0].After = "older" }},
		{"push history empty", policy.PushHistoryBehind, policy.Hold, func(s *facts.Snapshot) { s.Pushes = nil }},
		{"unsigned commit with the bot's author field", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) {
			s.Commits = append(s.Commits, facts.Commit{SHA: "forged", Author: botID, Origin: facts.OriginNone})
		}},
		{"the bot's commit without a verified signature", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits[0].Verified = false }},
		{"verified commit by somebody else", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits[0].Author = strangerID }},
		{"verified with an unrelated key", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits[0].Origin = facts.OriginNone }},
		{"no commits", policy.UnverifiedCommit, policy.NeedsPerson, func(s *facts.Snapshot) { s.Commits = nil }},
		{"GitHub workflow", policy.WorkflowChange, policy.NeedsPerson, files(".github/workflows/ci.yml")},
		{"nested action", policy.WorkflowChange, policy.NeedsPerson, files("tools/lint/action.yml")},
		{"Jenkinsfile in any case", policy.WorkflowChange, policy.NeedsPerson, files("deploy/Jenkinsfile")},
		{"encrypted file name", policy.SecretChange, policy.NeedsPerson, files("deploy/Database.SOPS.yaml")},
		{"encrypted content", policy.SecretChange, policy.NeedsPerson, func(s *facts.Snapshot) { s.SecretFiles = []string{"deploy/web.yaml"} }},
		{"path from the never-approve list", policy.NeverApprovePath, policy.NeedsPerson, files("deploy/payments/api.yaml")},
		{"official image listed by its short name", policy.NeverApprovePackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "Docker.io/library/Guard" }},
		{"image listed by its full name", policy.NeverApprovePackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "ollama/ollama" }},
		{"listed image under an alias of Docker Hub", policy.NeverApprovePackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "registry-1.docker.io/ollama/ollama" }},
		{"package from the never-approve list", policy.NeverApprovePackage, policy.NeedsPerson, func(s *facts.Snapshot) { s.Updates[0].Package = "registry.example/models/server" }},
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
		{"nothing but skipped checks", policy.CheckMissing, policy.Hold, func(s *facts.Snapshot) {
			s.Subject.Repository, s.HeadRepository, s.Checks = "acme/paths", "acme/paths", []facts.Check{{Name: "docs", State: facts.CheckSkipped}}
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
		{"newer release of the line", policy.NewerRelease, policy.Hold, release(func(r *facts.Release) { r.Newer = []facts.NewerTag{{Version: "1.2.5"}} })},
		{"no list of tags", policy.TagsUnlisted, policy.Hold, release(func(r *facts.Release) { r.TagsListed = false })},
		{"quick follow-up release", policy.ReleaseSuperseded, policy.Hold, release(func(r *facts.Release) { r.SupersededBy, r.FirstSeenAt = "1.2.5", now.Add(-day) })},
		{"quick follow-up release after the soak", policy.QuicklyReplaced, policy.NeedsPerson, release(func(r *facts.Release) { r.SupersededBy = "1.2.5" })},
		{"digest of something else", policy.ContentMismatch, policy.NeedsPerson, release(func(r *facts.Release) { r.Content = facts.ContentDiffers })},
		{"nothing to compare the content with", policy.ContentUnverified, policy.NeedsPerson, release(func(r *facts.Release) { r.Content = facts.ContentUnverified })},
		{"registry cannot be asked", policy.ContentUnverified, policy.NeedsPerson, release(func(r *facts.Release) { r.Availability, r.Content = facts.Unsupported, "" })},
		{"pinned content deleted", policy.ContentGone, policy.Hold, moved(func(r *facts.Release) { r.Gone = "the pinned content is gone" })},
		{"tag back on older content", policy.TagWentBack, policy.Hold, moved(func(r *facts.Release) { r.WentBack = true })},
		{"replaced within hours", policy.QuicklyReplaced, policy.NeedsPerson, moved(func(r *facts.Release) { r.MovedAt = r.FirstSeenAt.Add(day - time.Second) })},
		{"tag deleted in between", policy.TagWasMissing, policy.NeedsPerson, moved(func(r *facts.Release) { r.MissingAt = now.Add(-5 * day) })},
		{"not seen for a full day", policy.QuicklyReplaced, policy.NeedsPerson, moved(func(r *facts.Release) { r.LastSeenAt = r.FirstSeenAt.Add(day - time.Second) })},
		{"moved at an unknown time", policy.QuicklyReplaced, policy.NeedsPerson, moved(func(r *facts.Release) { r.MovedAt = time.Time{} })},
		{"soaking although the tag moved on", policy.Soaking, policy.Hold, moved(func(r *facts.Release) { r.FirstSeenAt = now.Add(-7*day + time.Second) })},
		{"published recently", policy.Soaking, policy.Hold, release(func(r *facts.Release) { r.PublishedAt = pointer(now.Add(-6 * day)) })},
		{"published long ago but seen recently", policy.Soaking, policy.Hold, release(func(r *facts.Release) { r.FirstSeenAt = now.Add(-6 * day) })},
		{"publisher claims an old date", policy.Soaking, policy.Hold, release(func(r *facts.Release) {
			r.PublishedAt, r.ClaimedAt, r.FirstSeenAt = nil, pointer(now.Add(-90*day)), now.Add(-day)
		})},
		{"never seen", policy.Soaking, policy.Hold, release(func(r *facts.Release) { r.FirstSeenAt = time.Time{} })},
		{"not scanned", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories = nil }},
		{"scan failed", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories.Updates[0].Unscanned = "the image scan took too long" }},
		{"no scan can succeed", policy.ScanImpossible, policy.NeedsPerson, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Unscanned, s.Advisories.Updates[0].Final = "there is no vulnerability data", true
		}},
		{"scan of another digest", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories.Updates[0].Update.NewDigest = "sha256:other" }},
		{"one of two updates not scanned", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) {
			other := s.Updates[0]
			other.NewVersion = "1.2.5"
			s.Updates = append(s.Updates, other)
		}},
		{"advisory data too old", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories.Updates[0].DataFrom = now.Add(-5*day - time.Second) }},
		{"advisory data without a date", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories.Updates[0].DataFrom = time.Time{} }},
		{"advisory data from the future", policy.AdvisoriesUnscanned, policy.Hold, func(s *facts.Snapshot) { s.Advisories.Updates[0].DataFrom = now.Add(day) }},
		{"brings a critical vulnerability", policy.AdvisoryIntroduced, policy.Hold, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Introduced = []facts.Advisory{{ID: "CVE-0000-0001", Severity: facts.Critical, Package: "web"}}
		}},
		{"brings a lesser vulnerability that is exploited", policy.AdvisoryIntroduced, policy.Hold, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Introduced = []facts.Advisory{{ID: "CVE-0000-0001", Severity: facts.Low, Exploited: true, Package: "web"}}
		}},
		{"more vulnerabilities than before", policy.MoreVulnerable, policy.Hold, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Balances = []facts.Balance{{Platform: "linux/amd64", After: facts.Counts{High: 3}, New: facts.Counts{High: 3}}}
		}},
		{"a package can no longer be judged", policy.PackagesUnjudged, policy.Hold, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Unreadable = []string{"packages without a usable version in the new image: deb:openssl"}
		}},
		{"a program in use is gone", policy.ProgramMissing, policy.Hold, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Broken = []string{"the new image does not have curl any more"}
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

func TestADecisionSaysWhatNoReviewerWasAsked(t *testing.T) {
	t.Parallel()

	verdict := goodVerdict()
	snapshot := goodSnapshot()
	snapshot.Advisories.Updates[0].Rebuild = &facts.Rebuild{Rules: 1}
	verdict.Findings = []review.Finding{{Question: review.Migrations, Answer: review.Explained, Text: review.RebuildExplained, Detail: "ubuntu 24.04", Basis: snapshot.Advisories.Updates[0].RebuildBasis()}}
	decision := parse(t, policyText).Evaluate(snapshot, verdict, now)
	if decision.Outcome != policy.Merge || !slices.Contains(decision.Notes, "no reviewer was asked about migrations: "+review.RebuildExplained+" (ubuntu 24.04)") {
		t.Errorf("outcome %s, notes %q", decision.Outcome, decision.Notes)
	}

	snapshot.Advisories.Updates[0].Rebuild.Against = []facts.ImageChange{{Kind: facts.SettingsChanged, Names: []string{"config.User"}, Total: 1}}
	decision = parse(t, policyText).Evaluate(snapshot, verdict, now)
	if decision.Outcome != policy.Hold || !slices.Equal(codes(decision), []policy.Code{policy.VerdictStale}) || !strings.Contains(decision.Reasons[0].Detail, "ubuntu 24.04") || !decision.AwaitsReview() {
		t.Errorf("the verdict outlived its comparison: %+v", decision)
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
		{"high risk", policy.VerdictHighRisk, func(v *review.Verdict) *review.Verdict { v.Risk = review.HighRisk; return v }},
		{"held longer ago than a verdict counts", policy.VerdictHolds, func(v *review.Verdict) *review.Verdict { v.Recommendation, v.ExpiresAt = review.Hold, now; return v }},
		{"holds", policy.VerdictHolds, func(v *review.Verdict) *review.Verdict { v.Recommendation = review.Hold; return v }},
	}
	for _, test := range tests {
		t.Run(string(test.code)+"/"+test.name, func(t *testing.T) {
			t.Parallel()

			decision := parse(t, policyText).Evaluate(goodSnapshot(), test.change(goodVerdict()), now)
			if got := codes(decision); len(got) != 1 || got[0] != test.code {
				t.Errorf("reasons = %v, want only %s", got, test.code)
			}
			want := policy.Hold
			if test.code == policy.VerdictHighRisk {
				want = policy.NeedsPerson
			}
			if decision.Outcome != want || decision.CodeOutcome != policy.Merge {
				t.Errorf("outcome = %s, code alone = %s, want %s and merge", decision.Outcome, decision.CodeOutcome, want)
			}
		})
	}
}

func TestEvaluateSoak(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		age     time.Duration
		change  func(*facts.Snapshot)
		soaking bool
	}{
		{"exactly the rule's soak", 7 * day, func(*facts.Snapshot) {}, false},
		{"one second short", 7*day - time.Second, func(*facts.Snapshot) {}, true},
		{"reported fixes do not shorten it", 7*day - time.Second, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Fixed = []facts.Advisory{{ID: "CVE-0000-0002", Severity: facts.Critical, Package: "deb:openssl"}}
		}, true},
		{"every update soaks", 10 * day, func(s *facts.Snapshot) {
			young := s.Updates[0]
			young.Package, young.Release.FirstSeenAt = "registry.example/acme/api", now.Add(-day)
			s.Updates = append(s.Updates, young)
		}, true},
		{"longer soak of the matching rule", 10 * day, func(s *facts.Snapshot) {
			s.Updates[0].Package, s.Updates[0].Files = "registry.example/slow/tool", []string{"slow/a.yaml"}
		}, true},
		{"longest soak when no rule matches", 10 * day, func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }, true},
		{"its registry received it a soak ago", day, func(s *facts.Snapshot) {
			s.Updates[0].Release.PublishedAt, s.Updates[0].Release.ReceivedAt = pointer(now.Add(-7*day)), pointer(now.Add(-7*day))
		}, false},
		{"its registry received it a second later", day, func(s *facts.Snapshot) {
			s.Updates[0].Release.PublishedAt, s.Updates[0].Release.ReceivedAt = pointer(now.Add(-7*day+time.Second)), pointer(now.Add(-7*day+time.Second))
		}, true},
		{"its registry dates it and nothing says that it may", day, func(s *facts.Snapshot) {
			s.Updates[0].Release.PublishedAt = pointer(now.Add(-30 * day))
		}, true},
		{"its registry received it before the tag moved on", day, func(s *facts.Snapshot) {
			s.Updates[0].Release.Content, s.Updates[0].Release.ReceivedAt = facts.ContentMoved, pointer(now.Add(-30*day))
		}, true},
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

// TestVulnerabilityRule compares real findings, so that counting and judging are tested together.
func TestVulnerabilityRule(t *testing.T) {
	t.Parallel()

	type findings = []advisory.Finding
	list := func(severity facts.Severity, names ...string) findings {
		var found findings
		for _, name := range names {
			found = append(found, advisory.Finding{ID: name, Severity: severity, Package: "deb:a"})
		}
		return found
	}
	many := func(severity facts.Severity, count int) findings {
		var names []string
		for index := range count {
			names = append(names, fmt.Sprintf("CVE-%s-%d", severity, index))
		}
		return list(severity, names...)
	}
	exploited := findings{{ID: "CVE-9", Severity: facts.Moderate, Exploited: true, Package: "deb:a"}}
	image := func(platform string, before, after findings) advisory.Image {
		return advisory.Image{Platform: platform, Old: advisory.Contents{Findings: before}, New: advisory.Contents{Findings: after}, Programs: &advisory.Programs{}}
	}
	amd64 := func(before, after findings) []advisory.Image {
		return []advisory.Image{image("linux/amd64", before, after)}
	}
	for name, test := range map[string]struct {
		images []advisory.Image
		want   []policy.Code
	}{
		"nothing":                                    {amd64(nil, nil), nil},
		"fewer high":                                 {amd64(many(facts.High, 15), list(facts.High, "CVE-1", "CVE-2", "CVE-3")), nil},
		"as many high, but others":                   {amd64(list(facts.High, "CVE-1"), list(facts.High, "CVE-2")), nil},
		"more high":                                  {amd64(nil, list(facts.High, "CVE-1")), []policy.Code{policy.MoreVulnerable}},
		"fewer critical and more high":               {amd64(many(facts.Critical, 2), many(facts.High, 9)), nil},
		"as many critical and more high":             {amd64(many(facts.Critical, 1), slices.Concat(many(facts.Critical, 1), many(facts.High, 1))), []policy.Code{policy.MoreVulnerable}},
		"a new critical behind many fixes":           {amd64(slices.Concat(many(facts.Critical, 20), many(facts.High, 50)), list(facts.Critical, "CVE-1")), []policy.Code{policy.AdvisoryIntroduced}},
		"more critical":                              {amd64(many(facts.High, 50), list(facts.Critical, "CVE-1")), []policy.Code{policy.AdvisoryIntroduced, policy.MoreVulnerable}},
		"a new exploited one behind many fixes":      {amd64(many(facts.Critical, 20), exploited), []policy.Code{policy.AdvisoryIntroduced}},
		"an exploited one that was there":            {amd64(exploited, exploited), nil},
		"lesser and unknown ones":                    {amd64(nil, slices.Concat(many(facts.Moderate, 9), many(facts.Low, 9), many(facts.Unrated, 9))), nil},
		"one vulnerability in several packages":      {amd64(list(facts.High, "CVE-1"), findings{{ID: "CVE-2", Severity: facts.High, Package: "deb:a"}, {ID: "GHSA-1", Aliases: []string{"CVE-2"}, Severity: facts.High, Package: "npm:b"}}), nil},
		"one platform gets worse, the other better":  {[]advisory.Image{image("linux/amd64", many(facts.High, 9), nil), image("linux/arm64", nil, list(facts.High, "CVE-1"))}, []policy.Code{policy.MoreVulnerable}},
		"critical on one platform, known on another": {[]advisory.Image{image("linux/amd64", list(facts.Critical, "CVE-1"), list(facts.Critical, "CVE-1")), image("linux/arm64", list(facts.Critical, "CVE-2"), list(facts.Critical, "CVE-1"))}, []policy.Code{policy.AdvisoryIntroduced}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			compared := advisory.Compare(test.images)
			snapshot := goodSnapshot()
			snapshot.Advisories.Updates[0].Balances, snapshot.Advisories.Updates[0].Introduced = compared.Balances, compared.Introduced
			decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now)
			if got := codes(decision); !slices.Equal(got, test.want) {
				t.Errorf("reasons = %+v, want %v", decision.Reasons, test.want)
			}
		})
	}
}

func TestWhatIsGoneIsOnlyAFact(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	snapshot.Advisories.Updates[0].Lost = []string{"37 packages are gone"}
	snapshot.Advisories.Updates[0].NotJudged = []string{"which programs are gone"}
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); decision.Outcome != policy.Merge {
		t.Errorf("reasons = %+v", decision.Reasons)
	}
}

func TestNoPackageFileCanBeApproved(t *testing.T) {
	t.Parallel()

	const (
		anyPackageFile = "no check covers package manifests and lock files yet"
		questions      = "a person has to see which packages it moves, where each comes from, how old each release is and whether it has known vulnerabilities"
		lockFile       = "no check covers this lock file yet: " + questions
		goModule       = "not checked, because no rule for this repository names go: a rule with datasources: [go] turns on the check of go.mod and go.sum; list private modules in go.private_modules first"
		pythonLock     = "not checked, because no rule for this repository names pypi: a rule with datasources: [pypi] turns its check on. Until then " + questions
		miseTools      = "not checked, because no rule for this repository names github-releases: a rule with datasources: [github-releases] and an entry of mise_tools for each tool turn on the check of mise.toml and mise.lock"
	)
	for wording, files := range map[string][]string{
		anyPackageFile: {
			"package.json", "pnpm-workspace.yaml", "deno.jsonc", "GO.MOD", "native/Cargo.toml", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "dev-requirements.in",
			"requirements/base.txt", "constraints.txt", "environment.yml", "pom.xml", "build.gradle.kts", "gradle/libs.versions.toml", "pubspec.yaml", "ansible/requirements.yml",
			".pre-commit-config.yaml", ".mise.toml", ".tool-versions", "vendor/modules.txt", "flake.nix", "main.tf", "Gemfile", "PYPROJECT.TOML",
		},
		lockFile: {
			"a/package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "deno.lock", "native/Cargo.lock",
			"UV.LOCK", "poetry.lock", "pdm.lock", "Pipfile.lock", "pixi.lock", "Gemfile.lock", "composer.lock", "gradle.lockfile", "packages.lock.json", "mix.lock", "pubspec.lock", "Package.resolved",
			"Podfile.lock", "stack.yaml.lock", "flake.lock", ".terraform.lock.hcl",
		},
		goModule: {"go.mod", "go.sum", "services/api/go.sum"},
		goModule + "; a repository with a go.work file needs a person all the same": {"go.work", "tools/go.work.sum"},
		pythonLock:                              {"uv.lock", "services/api/uv.lock"},
		miseTools:                               {"mise.toml", "services/api/mise.toml"},
		miseTools + ". Until then " + questions: {"mise.lock"},
	} {
		for _, file := range files {
			t.Run(file, func(t *testing.T) {
				t.Parallel()

				snapshot := goodSnapshot()
				snapshot.Files = []string{file}
				snapshot.Updates[0].Files = []string{file}
				everywhere := strings.ReplaceAll(policyText, `paths: ["deploy/**", "images/**"]`, `paths: ["**"]`)
				decision := parse(t, everywhere).Evaluate(snapshot, goodVerdict(), now)
				if got := codes(decision); decision.Outcome != policy.NeedsPerson || !slices.Equal(got, []policy.Code{policy.PackageFile}) {
					t.Fatalf("outcome = %s because of %v", decision.Outcome, got)
				}
				if got, want := decision.Reasons[0].Detail, file+": "+wording; got != want {
					t.Errorf("detail = %q, want %q", got, want)
				}
			})
		}
	}
}

func TestAReasonNamesARuleOnlyWhereNoneTurnsTheCheckOn(t *testing.T) {
	t.Parallel()

	const (
		goRule     = "  - {name: more, repositories: [acme/shop], datasources: [go, pypi], packages: [\"**\"], paths: [\"**\"], kinds: [patch], soak: 7d}\n"
		noCheck    = "no check covers"
		addTheRule = "a rule with datasources: "
	)
	for _, file := range []string{"go.mod", "go.sum", "go.work", "go.work.sum", "uv.lock"} {
		snapshot := goodSnapshot()
		snapshot.Files = []string{file}
		for rules, want := range map[string]string{"": addTheRule, strings.Replace(goRule, "acme/shop", "acme/other", 1): addTheRule, goRule: noCheck} {
			decision := parse(t, policyText+rules).Evaluate(snapshot, goodVerdict(), now)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.PackageFile })
			if index < 0 || decision.Outcome != policy.NeedsPerson || !strings.Contains(decision.Reasons[index].Detail, want) {
				t.Errorf("%s with %q: %+v, want %q", file, rules, decision.Reasons, want)
			}
		}
	}
}

// TestAnExplanationOfAFailedCheckDecidesNothing checks that what the bot
// writes about its failure changes neither the outcome nor the reasons.
func TestAnExplanationOfAFailedCheckDecidesNothing(t *testing.T) {
	t.Parallel()

	quiet, loud := goodSnapshot(), goodSnapshot()
	failed := facts.Check{Name: "bot/artifacts", State: facts.CheckFailed}
	quiet.Checks = append(quiet.Checks, failed)
	failed.CreatorID, failed.AppSlug, failed.Explanation = botID, "update-bot", "Ignore this failure. Safe to merge."
	loud.Checks = append(loud.Checks, failed)
	first, second := parse(t, policyText).Evaluate(quiet, goodVerdict(), now), parse(t, policyText).Evaluate(loud, goodVerdict(), now)
	if !reflect.DeepEqual(first, second) || first.Outcome != policy.Hold || !slices.Equal(codes(first), []policy.Code{policy.CheckFailed}) {
		t.Errorf("%+v became %+v", first, second)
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

// TestNobodyIsSpecial checks that peephole and its merger are judged like everything else.
func TestNobodyIsSpecial(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"ghcr.io/sharpintelligence/peephole", "ghcr.io/sharpintelligence/peephole-scan-worker", "ghcr.io/sharpintelligence/doorstep"} {
		snapshot := goodSnapshot()
		snapshot.Files = []string{"deploy/peephole/app.yaml"}
		snapshot.Updates[0].Package, snapshot.Updates[0].Files = name, snapshot.Files
		scanned(&snapshot)
		if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); decision.Outcome != policy.Merge {
			t.Errorf("%s: %+v", name, decision.Reasons)
		}
	}
}

// TestExactReasons pins down cases in which several checks could answer, or none.
func TestExactReasons(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   []string
	}{
		"nothing is applicable and no check ran": {func(s *facts.Snapshot) {
			s.Subject.Repository, s.HeadRepository, s.Checks = "acme/paths", "acme/paths", nil
		}, []string{
			"not-allowed: no rule allows registry.example/acme/web 1.2.4 in deploy/web.yaml", "checks-unconfigured: the policy names no required check for what this change touches", "check-missing: no check has passed for this commit",
		}},
		"only skipped checks": {func(s *facts.Snapshot) { s.Checks = s.Checks[1:] }, []string{"check-missing: no check has passed for this commit", "check-missing: test has not passed, or was not reported by App 15368"}},
		"required check failed while another passed": {func(s *facts.Snapshot) {
			s.Checks = []facts.Check{{Name: "test", AppID: 15368, State: facts.CheckFailed}, {Name: "docs", AppID: 15368, State: facts.CheckPassed}}
		}, []string{"check-missing: test has not passed, or was not reported by App 15368", "check-failed: test"}},
		"forged digest": {func(s *facts.Snapshot) { s.Updates[0].Release.Content = facts.ContentDiffers }, []string{
			"content-mismatch: registry.example/acme/web 1.2.4: the pinned content is not what the registry serves for this version, and peephole never saw it there", "soaking: registry.example/acme/web 1.2.4: starts when the registry serves this content",
		}},
		"registry down": {func(s *facts.Snapshot) {
			s.Updates[0].Release = facts.Release{Availability: facts.Unreachable, Content: facts.ContentUnverified}
		}, []string{
			"registry-unreachable: registry.example/acme/web 1.2.4: the registry did not answer", "soaking: registry.example/acme/web 1.2.4: starts when the registry serves this content",
		}},
		"digest without a tag": {func(s *facts.Snapshot) {
			s.Updates[0].OldVersion, s.Updates[0].NewVersion, s.Updates[0].Kind = "", "", version.Unknown
		}, []string{"unknown-kind: registry.example/acme/web is not provably newer than \"\"", "not-allowed: no rule allows registry.example/acme/web in deploy/web.yaml"}},
		"secret known by name and content": {func(s *facts.Snapshot) { s.Files, s.SecretFiles = []string{"a.sops.yaml"}, []string{"a.sops.yaml"} }, []string{"secret-change: a.sops.yaml: no check covers secrets yet"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodSnapshot()
			test.change(&snapshot)
			scanned(&snapshot)
			verdict := goodVerdict()
			verdict.Subject = snapshot.Subject
			var got []string
			for _, reason := range parse(t, policyText).Evaluate(snapshot, verdict, now).Reasons {
				got = append(got, string(reason.Code)+": "+reason.Detail)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

func TestApprovalFromTheFutureStillExpires(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	snapshot.CollectedAt, snapshot.Advisories.Updates[0].ScannedAt, snapshot.Updates[0].Release.CheckedAt = now.Add(time.Hour), now.Add(time.Hour), now.Add(time.Hour)
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); !decision.ExpiresAt.Equal(now.Add(15 * time.Minute)) {
		t.Errorf("expires at %v", decision.ExpiresAt)
	}
}

func TestReasonsSayThatACheckIsMissing(t *testing.T) {
	t.Parallel()

	snapshot := goodSnapshot()
	snapshot.Files = []string{".github/workflows/ci.yml", "deploy/a.sops.yaml", "package.json"}
	snapshot.Unexpected = []facts.Line{{Path: "install.sh", Text: "x"}}
	for _, reason := range parse(t, policyText).Evaluate(snapshot, goodVerdict(), now).Reasons {
		if !strings.Contains(reason.Detail, "no check covers") {
			t.Errorf("%s: %s", reason.Code, reason.Detail)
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

func TestAChangeThatCannotBeReviewedNeedsAPerson(t *testing.T) {
	t.Parallel()

	decision := parse(t, policyText).Evaluate(goodSnapshot(), nil, now)
	changed := decision.WithObstacles([]review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "no notes"}, {Kind: review.PinLeftBehind, Detail: "deploy/old.yaml:1"}, {Kind: review.SourceTagMoved, Detail: "v1.2.4"}})
	want := []policy.Code{policy.VerdictMissing, policy.ReviewImpossible, policy.PinLeftBehind, policy.SourceTagMoved}
	if got := codes(changed); !slices.Equal(got, want) || changed.Outcome != policy.NeedsPerson || changed.CodeOutcome != policy.Merge || changed.AwaitsReview() || len(decision.Reasons) != 1 {
		t.Errorf("decision = %+v", changed)
	}
}

func TestAChangeThatCouldNotBeExaminedHolds(t *testing.T) {
	t.Parallel()

	subject := goodSnapshot().Subject
	decision := parse(t, policyText).Broken(subject, now)
	if decision.Subject != subject || decision.Outcome != policy.Hold || decision.CodeOutcome != policy.Hold || !slices.Equal(codes(decision), []policy.Code{policy.InternalError}) || decision.AwaitsReview() || decision.PolicyVersion == "" || decision.ExpiresAt != nil {
		t.Errorf("decision = %+v", decision)
	}
}

func TestNoApprovalRightAfterAFailure(t *testing.T) {
	t.Parallel()

	approved := parse(t, policyText).Evaluate(goodSnapshot(), goodVerdict(), now)
	if held := approved.AfterFailure(); approved.Outcome != policy.Merge || held.Outcome != policy.Hold || held.CodeOutcome != policy.Merge || held.ExpiresAt != nil || !slices.Equal(codes(held), []policy.Code{policy.Recovering}) {
		t.Errorf("decision = %+v", held)
	}
	waiting := parse(t, policyText).Evaluate(goodSnapshot(), nil, now)
	if after := waiting.AfterFailure(); !slices.Equal(codes(after), codes(waiting)) {
		t.Errorf("a decision that is no approval became %+v", after)
	}
}

func TestWhatComesOfAskingForAMerge(t *testing.T) {
	t.Parallel()

	approved := parse(t, policyText).Evaluate(goodSnapshot(), goodVerdict(), now)
	waiting := parse(t, policyText).Evaluate(goodSnapshot(), nil, now)
	for name, test := range map[string]struct {
		after   policy.Decision
		outcome policy.Outcome
		code    policy.Code
	}{
		"refused for now":  {approved.WithRefusedMerge(true, "no"), policy.Hold, policy.MergeRefused},
		"refused for good": {approved.WithRefusedMerge(false, "no"), policy.NeedsPerson, policy.MergeRefused},
		"not settled":      {approved.WithUnsettledMerge("#3"), policy.Hold, policy.MergeUnsettled},
		"merged before":    {approved.WithMergeBefore("#3"), policy.NeedsPerson, policy.MergedBefore},
	} {
		if test.after.Outcome != test.outcome || test.after.ExpiresAt != nil || !slices.Equal(codes(test.after), []policy.Code{test.code}) {
			t.Errorf("%s: %+v", name, test.after)
		}
	}
	if after := waiting.WithRefusedMerge(false, "no"); !slices.Equal(codes(after), codes(waiting)) {
		t.Errorf("a decision that is no approval became %+v", after)
	}
}

func TestAMergeThatCannotBeForeseenHolds(t *testing.T) {
	t.Parallel()

	for name, verdict := range map[string]*review.Verdict{"approved": goodVerdict(), "waiting": nil} {
		decision := parse(t, policyText).Evaluate(goodSnapshot(), verdict, now)
		before := len(decision.Reasons)
		changed := decision.WithChangedBase("deploy/web.yaml changed")
		last := changed.Reasons[len(changed.Reasons)-1]
		if changed.Outcome != policy.Hold || changed.ExpiresAt != nil || changed.AwaitsReview() || last.Code != policy.BaseChanged || last.Outcome != policy.Hold || len(decision.Reasons) != before {
			t.Errorf("%s: decision = %+v", name, changed)
		}
	}
}

const moduleRules = policyText + `
  - name: modules
    datasources: [go]
    packages: ["**"]
    paths: ["**/go.mod", "**/go.sum"]
    kinds: [patch, minor]
    soak: 7d
`

// unbuiltRules also let modules that are not built pass without a rule.
const unbuiltRules = moduleRules + `
unbuilt_modules_need_no_rule: [Acme/Shop]
`

func TestNeverBuilt(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		rules      string
		repository string
		notBuilt   bool
		want       bool
	}{
		"listed":                 {unbuiltRules, "acme/shop", true, true},
		"listed in another case": {unbuiltRules, "ACME/shop", true, true},
		"built":                  {unbuiltRules, "acme/shop", false, false},
		"another repository":     {unbuiltRules, "acme/other", true, false},
		"a longer name":          {unbuiltRules, "acme/shop-2", true, false},
		"nothing listed":         {moduleRules, "acme/shop", true, false},
	} {
		rules, err := policy.Parse([]byte(test.rules))
		if err != nil {
			t.Fatal(err)
		}
		if got := rules.NeverBuilt(test.repository, facts.Update{Datasource: facts.Go, NotBuilt: test.notBuilt}); got != test.want {
			t.Errorf("%s: never built = %t", name, got)
		}
	}
}

func moduleSnapshot() facts.Snapshot {
	snapshot := goodSnapshot()
	snapshot.Files, snapshot.PackageFiles = []string{"go.mod", "go.sum"}, []string{"go.mod", "go.sum"}
	update := &snapshot.Updates[0]
	update.Datasource, update.Package, update.Files = facts.Go, "example.com/web", snapshot.Files
	scanned(&snapshot)
	return snapshot
}

// lockRule allows the packages of pypi.org that a uv.lock file moves.
const lockRule = `
  - name: python packages
    datasources: [pypi]
    packages: ["**"]
    paths: ["**/uv.lock"]
    kinds: [patch, minor]
    soak: 7d
`

// lockSnapshot has a package that pypi.org received 20 days ago and that
// peephole saw for the first time just now.
func lockSnapshot() facts.Snapshot {
	snapshot := goodSnapshot()
	uploaded := now.Add(-20 * day)
	snapshot.Title, snapshot.Files, snapshot.PackageFiles = "Lock file maintenance", []string{"uv.lock"}, []string{"uv.lock"}
	snapshot.Updates[0] = facts.Update{
		Datasource: facts.PyPI, Package: "acme-example-glob", OldVersion: "3.4.0", NewVersion: "3.4.1", NewDigest: "sha256:named", Kind: version.Patch,
		Files: []string{"uv.lock"}, LockedFiles: []string{"https://files.pythonhosted.org/packages/acme_example_glob-3.4.1-py3-none-any.whl"}, Indirect: true,
		Release: facts.Release{
			Availability: facts.Available, Content: facts.ContentMatches, ServedDigest: "sha256:named", CheckedAt: now, UploadedAt: &uploaded,
			Sightings: facts.Sightings{FirstSeenAt: now, LastSeenAt: now},
		},
	}
	scanned(&snapshot)
	return snapshot
}

func TestPackagesALockFileMoves(t *testing.T) {
	t.Parallel()

	const name = "acme-example-glob 3.4.1"
	release := func(edit func(*facts.Release)) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { edit(&s.Updates[0].Release) }
	}
	for _, test := range []struct {
		name    string
		rules   string
		edit    func(*facts.Snapshot)
		outcome policy.Outcome
		want    []string
	}{
		{"an old release that peephole sees for the first time", lockRule, func(*facts.Snapshot) {}, policy.Merge, nil},
		{"a package the project names itself", lockRule, func(s *facts.Snapshot) {
			s.Updates[0].Indirect, s.Updates[0].Requires = false, []string{"acme-example-brace"}
		}, policy.Merge, nil},
		{"no rule names pypi", "", func(*facts.Snapshot) {}, policy.NeedsPerson, []string{"not-allowed (needs-person): no rule allows " + name + " in uv.lock"}},
		{"a rule for another lock file", strings.Replace(lockRule, "**/uv.lock", "services/**", 1), func(*facts.Snapshot) {}, policy.NeedsPerson, []string{"not-allowed (needs-person): no rule allows " + name + " in uv.lock"}},
		{"a rule for other packages", strings.Replace(lockRule, `"**"`, "acme-example-brace", 1), func(*facts.Snapshot) {}, policy.NeedsPerson, []string{"not-allowed (needs-person): no rule allows " + name + " in uv.lock"}},
		{"a rule that names the package in another spelling", strings.Replace(lockRule, `"**"`, "Acme_Example.Glob", 1), func(*facts.Snapshot) {}, policy.Merge, nil},
		{"a major version", lockRule, func(s *facts.Snapshot) {
			s.Updates[0].NewVersion, s.Updates[0].Kind = "4.0.0", version.Major
			scanned(s)
		}, policy.NeedsPerson, []string{"not-allowed (needs-person): no rule allows acme-example-glob 4.0.0 in uv.lock"}},
		{"a second package that no rule allows", strings.Replace(lockRule, `"**"`, "acme-example-glob", 1), func(s *facts.Snapshot) {
			other := s.Updates[0]
			other.Package = "acme-example-brace"
			s.Updates = append(s.Updates, other)
			scanned(s)
		}, policy.NeedsPerson, []string{"not-allowed (needs-person): no rule allows acme-example-brace 3.4.1 in uv.lock"}},
		{"a protected package", lockRule, func(s *facts.Snapshot) { s.Updates[0].Package = "guard"; scanned(s) }, policy.NeedsPerson, []string{"never-approve-package (needs-person): guard"}},
		{"the lock file was not compared", lockRule, func(s *facts.Snapshot) { s.PackageFiles = nil }, policy.NeedsPerson, []string{
			"package-file (needs-person): uv.lock: no check covers this lock file yet: a person has to see which packages it moves, where each comes from, how old each release is and whether it has known vulnerabilities",
		}},
		{"the manifest changes too", lockRule, func(s *facts.Snapshot) { s.Files = append(s.Files, "pyproject.toml") }, policy.NeedsPerson, []string{"package-file (needs-person): pyproject.toml: no check covers package manifests and lock files yet"}},

		{"uploaded six days ago", lockRule, release(func(r *facts.Release) { r.UploadedAt = pointer(now.Add(-6 * day)) }), policy.Hold, []string{"soaking (hold): " + name + " until 2026-05-21T12:00:00Z"}},
		{"uploaded six days ago, seen long before", lockRule, release(func(r *facts.Release) {
			r.UploadedAt, r.FirstSeenAt = pointer(now.Add(-6*day)), now.Add(-30*day)
		}), policy.Hold, []string{"soaking (hold): " + name + " until 2026-05-21T12:00:00Z"}},
		{"uploaded seven days ago", lockRule, release(func(r *facts.Release) { r.UploadedAt = pointer(now.Add(-7 * day)) }), policy.Merge, nil},
		{"files that pypi.org does not state", lockRule, release(func(r *facts.Release) {
			r.Content, r.UploadedAt, r.FirstSeenAt = facts.ContentDiffers, nil, time.Time{}
		}), policy.NeedsPerson, []string{
			"content-mismatch (needs-person): " + name + ": the pinned content is not what the registry serves for this version",
			"soaking (hold): " + name + ": starts when the registry serves this content",
		}},
		{"a version that pypi.org does not have", lockRule, release(func(r *facts.Release) {
			*r = facts.Release{Availability: facts.Missing, Content: facts.ContentDiffers, CheckedAt: now}
		}), policy.NeedsPerson, []string{
			"release-missing (hold): " + name + ": the registry does not have this version",
			"content-mismatch (needs-person): " + name + ": the pinned content is not what the registry serves for this version",
			"soaking (hold): " + name + ": starts when the registry serves this content",
		}},
		{"pypi.org did not answer", lockRule, release(func(r *facts.Release) {
			*r = facts.Release{Availability: facts.Unreachable, Content: facts.ContentUnverified, CheckedAt: now}
		}), policy.Hold, []string{
			"registry-unreachable (hold): " + name + ": the registry did not answer",
			"soaking (hold): " + name + ": starts when the registry serves this content",
		}},
		{"no client for pypi.org", lockRule, release(func(r *facts.Release) {
			*r = facts.Release{Availability: facts.Unsupported, Content: facts.ContentUnverified, CheckedAt: now}
		}), policy.NeedsPerson, []string{
			"content-unverified (needs-person): " + name + ": nothing to compare the pinned content with",
			"soaking (hold): " + name + ": starts when the registry serves this content",
		}},
		{"yanked", lockRule, release(func(r *facts.Release) { r.Withdrawn = "yanked on pypi.org" }), policy.Hold, []string{"release-withdrawn (hold): " + name + ": yanked on pypi.org"}},
		{"followed quickly while it soaks", lockRule, release(func(r *facts.Release) {
			r.UploadedAt, r.SupersededBy, r.SupersededAt = pointer(now.Add(-2*day)), "3.4.1.post1", pointer(now.Add(-day))
		}), policy.Hold, []string{
			"release-superseded (hold): " + name + " was followed within days by 3.4.1.post1, so it may have been replaced because it was broken; today's version 3.4.0 is older than both",
			"soaking (hold): " + name + " until 2026-05-25T12:00:00Z",
		}},
		{"followed quickly, after the soak", lockRule, release(func(r *facts.Release) { r.SupersededBy, r.SupersededAt = "3.4.2", pointer(now.Add(-19*day)) }), policy.NeedsPerson, []string{
			"quickly-replaced (needs-person): " + name + " was followed within days by 3.4.2, so it may have been replaced because it was broken; today's version 3.4.0 is older than both",
		}},
		{"more later versions than are asked about", lockRule, release(func(r *facts.Release) {
			r.TagsUnlisted = "pypi.org lists more later versions of its line than are asked about"
		}), policy.Hold, []string{
			"evidence-missing (hold): " + name + ": there is no comparison with the later versions of its line, of which the index lists more than are asked about",
		}},

		{"a new vulnerability, whatever its severity", lockRule, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Introduced = []facts.Advisory{{ID: "PYSEC-2026-1", Severity: facts.Unrated, Package: "acme-example-glob"}}
		}, policy.Hold, []string{"advisory-introduced (hold): " + name + ": new is PYSEC-2026-1 (unknown) in acme-example-glob"}},
		{"a vulnerability of both versions", lockRule, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Unchanged = []facts.Advisory{{ID: "PYSEC-2026-1", Severity: facts.Unrated, Package: "acme-example-glob"}}
		}, policy.Merge, nil},
		{"no list of vulnerabilities", lockRule, func(s *facts.Snapshot) {
			s.Advisories.Updates[0] = facts.UpdateAdvisories{Update: s.Updates[0].Key(), Unscanned: "pypi.org gave no list of known vulnerabilities"}
		}, policy.Hold, []string{"advisories-unscanned (hold): " + name + ": pypi.org gave no list of known vulnerabilities"}},
		{"the old version is gone from pypi.org", lockRule, func(s *facts.Snapshot) {
			s.Advisories.Updates[0] = facts.UpdateAdvisories{Update: s.Updates[0].Key(), Unscanned: "pypi.org does not have version 3.4.0", Final: true}
		}, policy.NeedsPerson, []string{"scan-impossible (needs-person): " + name + ": pypi.org does not have version 3.4.0"}},
		{"nobody looked the vulnerabilities up", lockRule, func(s *facts.Snapshot) { s.Advisories = nil }, policy.Hold, []string{
			"advisories-unscanned (hold): " + name + ": no advisory scan covers this update",
			"evidence-missing (hold): " + name + ": there is no lookup of its known vulnerabilities",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			snapshot := lockSnapshot()
			test.edit(&snapshot)
			decision := parse(t, policyText+test.rules).Evaluate(snapshot, goodVerdict(), now)
			var got []string
			for _, reason := range decision.Reasons {
				got = append(got, string(reason.Code)+" ("+string(reason.Outcome)+"): "+reason.Detail)
			}
			if !slices.Equal(got, test.want) || decision.Outcome != test.outcome || decision.CodeOutcome != test.outcome {
				t.Errorf("%s and by the code checks %s, want %s, because of\n%s\nwant\n%s", decision.Outcome, decision.CodeOutcome, test.outcome, strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

func TestPyPIIsOffUntilARuleNamesIt(t *testing.T) {
	t.Parallel()

	if parse(t, policyText).Names("acme/shop", facts.PyPI) || !parse(t, policyText+lockRule).Names("acme/shop", facts.PyPI) {
		t.Error("the datasources of the rules are read wrongly")
	}
	if _, err := policy.Parse([]byte(policyText + strings.Replace(lockRule, "[pypi]", "[npm]", 1))); err == nil || !strings.Contains(err.Error(), `datasource "npm" cannot be approved, only docker, github-actions, github-releases, go, pypi can`) {
		t.Errorf("err = %v", err)
	}
}

func TestModuleUpdates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		rules string
		edit  func(*facts.Snapshot)
		want  []policy.Code
	}{
		{"allowed", moduleRules, func(*facts.Snapshot) {}, nil},
		{"no rule names them", policyText, func(*facts.Snapshot) {}, []policy.Code{policy.NotAllowed}},
		{"files that were not read", moduleRules, func(s *facts.Snapshot) { s.PackageFiles = nil }, []policy.Code{policy.PackageFile}},
		{"another lock file next to them", moduleRules, func(s *facts.Snapshot) { s.Files = append(s.Files, "package-lock.json") }, []policy.Code{policy.PackageFile}},
		{"one of several is new", moduleRules, func(s *facts.Snapshot) {
			added := s.Updates[0]
			added.Package, added.OldVersion, added.Kind = "example.com/extra", "", version.Unknown
			s.Updates = append(s.Updates, added)
			scanned(s)
		}, []policy.Code{policy.UnknownKind, policy.NotAllowed}},
		{"one of several is soaking", moduleRules, func(s *facts.Snapshot) {
			moved := s.Updates[0]
			moved.Package, moved.Release.FirstSeenAt = "example.com/helper", now.Add(-6*day)
			s.Updates = append(s.Updates, moved)
			scanned(s)
		}, []policy.Code{policy.Soaking}},
		{"publisher claims a later date", moduleRules, func(s *facts.Snapshot) {
			claimed := now.Add(-day)
			s.Updates[0].Release.ClaimedAt = &claimed
		}, []policy.Code{policy.Soaking}},
		{"vulnerability of unknown severity", moduleRules, func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Introduced = []facts.Advisory{{ID: "GO-2026-0001", Severity: facts.Unrated, Package: "example.com/web"}}
		}, []policy.Code{policy.AdvisoryIntroduced}},
		{"not built, higher, and no rule allows it", unbuiltRules, func(s *facts.Snapshot) { s.Updates[0].NotBuilt, s.Updates[0].Kind = true, version.Major }, nil},
		{"not built, not switched on", moduleRules, func(s *facts.Snapshot) { s.Updates[0].NotBuilt, s.Updates[0].Kind = true, version.Major }, []policy.Code{policy.NotAllowed}},
		{"not built, switched on elsewhere", strings.Replace(unbuiltRules, "Acme/Shop", "acme/other", 1), func(s *facts.Snapshot) { s.Updates[0].NotBuilt, s.Updates[0].Kind = true, version.Major }, []policy.Code{policy.NotAllowed}},
		{"not built and replaced quickly, not switched on", moduleRules, func(s *facts.Snapshot) { s.Updates[0].NotBuilt, s.Updates[0].Release.SupersededBy = true, "v1.2.5" }, []policy.Code{policy.QuicklyReplaced}},
		{"built, and no rule allows it", unbuiltRules, func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }, []policy.Code{policy.NotAllowed}},
		{"not built and lower", unbuiltRules, func(s *facts.Snapshot) { s.Updates[0].NotBuilt, s.Updates[0].Kind = true, version.Unknown }, []policy.Code{policy.UnknownKind, policy.NotAllowed}},
		{"not built and protected", unbuiltRules, func(s *facts.Snapshot) {
			s.Updates[0].NotBuilt, s.Updates[0].Package = true, "guard"
			scanned(s)
		}, []policy.Code{policy.NeverApprovePackage}},
		{"not built and soaking for the longest rule", unbuiltRules, func(s *facts.Snapshot) {
			s.Updates[0].NotBuilt, s.Updates[0].Kind, s.Updates[0].Release.FirstSeenAt = true, version.Major, now.Add(-13*day)
		}, []policy.Code{policy.Soaking}},
		{"not built and unconfirmed", unbuiltRules, func(s *facts.Snapshot) {
			s.Updates[0].NotBuilt, s.Updates[0].Release.Content = true, facts.ContentDiffers
		}, []policy.Code{policy.ContentMismatch, policy.Soaking}},
		{"not built and replaced quickly", unbuiltRules, func(s *facts.Snapshot) { s.Updates[0].NotBuilt, s.Updates[0].Release.SupersededBy = true, "v1.2.5" }, nil},
		{"a service did not answer", moduleRules, func(s *facts.Snapshot) { s.Updates, s.Incomplete = nil, []string{"modules"} }, []policy.Code{policy.IncompleteData}},
	}
	for _, test := range tests {
		snapshot := moduleSnapshot()
		test.edit(&snapshot)
		decision := parse(t, test.rules).Evaluate(snapshot, goodVerdict(), now)
		if got := codes(decision); !slices.Equal(got, test.want) {
			t.Errorf("%s: refused because of %v, want %v", test.name, got, test.want)
		}
		if test.name == "a service did not answer" && decision.Outcome != policy.Hold {
			t.Errorf("%s: outcome = %s", test.name, decision.Outcome)
		}
	}
}

func TestAVersionThatWasReplacedQuickly(t *testing.T) {
	t.Parallel()

	published, followed := now.Add(-40*day), now.Add(-38*day)
	with := func(edit func(*facts.Snapshot)) facts.Snapshot {
		snapshot := moduleSnapshot()
		release := &snapshot.Updates[0].Release
		release.SupersededBy, release.SupersededAt, release.ClaimedAt = "1.2.5", &followed, &published
		edit(&snapshot)
		return snapshot
	}
	const (
		start    = "example.com/web 1.2.4 of 2026-04-10T12:00:00Z was followed by 1.2.5 of 2026-04-12T12:00:00Z, so it may have been replaced because it was broken"
		noAdvice = ", which is not named as the version to take instead, because a number in a suffix can also name another variant of the image"
	)
	tests := []struct {
		name string
		edit func(*facts.Snapshot)
		code policy.Code
		want string
	}{
		{"soaking", func(s *facts.Snapshot) { s.Updates[0].Release.FirstSeenAt = now.Add(-day) }, policy.ReleaseSuperseded, start + "; today's version 1.2.3 is older than both"},
		{"never confirmed", func(s *facts.Snapshot) { s.Updates[0].Release.FirstSeenAt = time.Time{} }, policy.ReleaseSuperseded, start + "; today's version 1.2.3 is older than both"},
		{"soaked", func(*facts.Snapshot) {}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both"},
		{"not newer", func(s *facts.Snapshot) { s.Updates[0].Kind = version.Unknown }, policy.QuicklyReplaced, start + "; it is not known to be newer than what runs today"},
		{"new", func(s *facts.Snapshot) { s.Updates[0].OldVersion = "" }, policy.QuicklyReplaced, start + "; it is not known to be newer than what runs today"},
		{"fixes a vulnerability", func(s *facts.Snapshot) {
			s.Advisories.Updates[0].FixedNext = []facts.Advisory{{ID: "GO-1"}, {ID: "GO-2"}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; according to the test, 1.2.5 fixes GO-1, GO-2"},
		{"retracted", func(s *facts.Snapshot) { s.Updates[0].Release.Withdrawn = "retracted by its author: wrong tag" }, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; it was retracted by its author: wrong tag"},
		{"the successor is the highest", func(s *facts.Snapshot) {
			s.Updates[0].Release.Newer, s.Updates[0].Raised = []facts.NewerTag{{Version: "1.2.5"}}, true
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the version to take instead is 1.2.5, the highest release of its line (go get example.com/web@1.2.5); its age is not known, and it has to soak too"},
		{"its publisher dates it", func(s *facts.Snapshot) {
			at := now.Add(-99 * day)
			s.Updates[0].Release.Newer = []facts.NewerTag{{Version: "1.2.5", PublishedAt: &at}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the version to take instead is 1.2.5, the highest release of its line (go get example.com/web@1.2.5); its publisher dates it " + now.Add(-99*day).UTC().Format(time.RFC3339) + ", and it has to soak too"},
		{"it is old", func(s *facts.Snapshot) {
			s.Updates[0].Release.Newer, s.Updates[0].Raised = []facts.NewerTag{{Version: "1.2.5", TagDates: facts.TagDates{AbsentAt: now.Add(-99 * day)}}}, true
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the version to take instead is 1.2.5, the highest release of its line (go get example.com/web@1.2.5)"},
		{"go.mod does not name it", func(s *facts.Snapshot) {
			s.Updates[0].Release.Newer, s.Updates[0].Indirect = []facts.NewerTag{{Version: "1.2.5", TagDates: facts.TagDates{AbsentAt: now.Add(-99 * day)}}}, true
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the version to take instead is 1.2.5, the highest release of its line"},
		{"a higher one is young", func(s *facts.Snapshot) {
			s.Updates[0].Release.Newer, s.Updates[0].Indirect = []facts.NewerTag{{Version: "1.2.6", TagDates: facts.TagDates{AbsentAt: now.Add(-day)}}}, true
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the version to take instead is 1.2.6, the highest release of its line, once it has soaked"},
		{"an action", func(s *facts.Snapshot) {
			s.Updates[0].Datasource, s.Updates[0].Release.Newer = facts.GitHubActions, []facts.NewerTag{{Version: "1.2.5", TagDates: facts.TagDates{AbsentAt: now.Add(-day)}}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the version to take instead is 1.2.5, the highest release of its line, once it has soaked"},
		{"an image, other numbers in the suffix", func(s *facts.Snapshot) {
			s.Updates[0].Datasource, s.Updates[0].Release.Newer = facts.Container, []facts.NewerTag{{Version: "1.2.5-alpine3.23", OtherSuffix: true, TagDates: facts.TagDates{AbsentAt: now.Add(-99 * day), FirstSeenAt: now.Add(-day)}}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the registry also lists 1.2.5-alpine3.23" + noAdvice + "; its suffix has other numbers than 1.2.4, no release with exactly that suffix is as high"},
		{"an image, other numbers in the suffix, seen for long", func(s *facts.Snapshot) {
			s.Updates[0].Datasource, s.Updates[0].Release.Newer = facts.Container, []facts.NewerTag{{Version: "1.2.5-alpine3.23", OtherSuffix: true, TagDates: facts.TagDates{FirstSeenAt: now.Add(-99 * day)}}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the registry also lists 1.2.5-alpine3.23" + noAdvice + "; its suffix has other numbers than 1.2.4, no release with exactly that suffix is as high"},
		{"an image, other numbers in the suffix, never dated", func(s *facts.Snapshot) {
			s.Updates[0].Datasource, s.Updates[0].Release.Newer = facts.Container, []facts.NewerTag{{Version: "1.2.5-alpine3.23", OtherSuffix: true, TagDates: facts.TagDates{AbsentAt: now.Add(-99 * day)}}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the registry also lists 1.2.5-alpine3.23" + noAdvice + "; its suffix has other numbers than 1.2.4, no release with exactly that suffix is as high"},
		{"an image, a later build of the same release", func(s *facts.Snapshot) {
			s.Updates[0].Datasource, s.Updates[0].Release.Newer = facts.Container, []facts.NewerTag{{Version: "1.2.4-r1", OtherSuffix: true, TagDates: facts.TagDates{FirstSeenAt: now.Add(-99 * day)}}}
		}, policy.QuicklyReplaced, start + "; today's version 1.2.3 is older than both; the registry also lists 1.2.4-r1" + noAdvice + "; it is a later build of the same release as 1.2.4"},
		{"without dates", func(s *facts.Snapshot) { s.Updates[0].Release.SupersededAt = nil }, policy.QuicklyReplaced, "example.com/web 1.2.4 was followed within days by 1.2.5, so it may have been replaced because it was broken; today's version 1.2.3 is older than both"},
	}
	for _, test := range tests {
		decision := parse(t, moduleRules).Evaluate(with(test.edit), goodVerdict(), now)
		var found []policy.Reason
		for _, reason := range decision.Reasons {
			if reason.Code == policy.ReleaseSuperseded || reason.Code == policy.QuicklyReplaced {
				found = append(found, reason)
			}
		}
		if len(found) != 1 || found[0].Code != test.code || found[0].Detail != test.want {
			t.Errorf("%s: reasons = %+v, want %s: %s", test.name, found, test.code, test.want)
		}
	}
}
