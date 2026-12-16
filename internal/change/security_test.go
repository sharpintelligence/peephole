package change_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// TestSecurityUpdateDoesNotExcuseWhatElseTheLockMoves covers an update whose
// title and advisory name acme-forms, while the lock file also moves
// acme-core to a release from yesterday.
func TestSecurityUpdateDoesNotExcuseWhatElseTheLockMoves(t *testing.T) {
	t.Parallel()

	rename := func(text string) string { return replace(text, "click", "acme-forms", "base", "acme-core") }
	sources := []change.File{
		edited("pyproject.toml", strings.ReplaceAll(pythonProject, "click", "acme-forms"), replace(strings.ReplaceAll(pythonProject, "click", "acme-forms"), "1.2.3", "1.2.4")),
		edited("uv.lock", replace(rename(uvLock), "acme-forms-1", "acme_forms-1", "acme-core-2", "acme_core-2"), replace(rename(uvLock), "acme-forms-1", "acme_forms-1", "acme-core-2", "acme_core-2", "1.2.3", "1.2.4", "2.0.0", "2.0.1")),
	}
	securityPolicy := judgePolicy + "security_soak: {severities: [high], soak: 0s}\n"
	const day = 24 * time.Hour
	evaluate := func(coreAge time.Duration) policy.Decision {
		decision, result := judgeWith(t, securityPolicy, sources, func(snapshot *facts.Snapshot) {
			snapshot.Title = "Update dependency acme-forms to v1.2.4 [SECURITY]"
			for index := range snapshot.Advisories.Updates {
				if scan := &snapshot.Advisories.Updates[index]; scan.Update.Package == "acme-forms" {
					scan.Fixed = []facts.Advisory{{ID: "TEST-0001", Severity: facts.High, Package: "Acme_Forms"}}
				}
			}
			for index := range snapshot.Updates {
				update := &snapshot.Updates[index]
				published := judgedAt.Add(-time.Hour)
				if update.Package == "acme-core" {
					published = judgedAt.Add(-coreAge)
				}
				update.Release.PublishedAt, update.Release.FirstSeenAt = &published, published
			}
		})
		if len(result.Updates) != 2 {
			t.Fatalf("both packages should be updates:\n%s", explain(result))
		}
		return decision
	}

	decision := evaluate(day)
	var soaking []string
	for _, reason := range decision.Reasons {
		if reason.Code == policy.Soaking {
			soaking = append(soaking, reason.Detail)
		}
	}
	if decision.CodeOutcome != policy.Hold || len(soaking) != 1 || !strings.HasPrefix(soaking[0], "acme-core 2.0.1 until 2026-05-26") {
		t.Errorf("outcome = %s, soaking = %q; want a hold that names only acme-core", decision.CodeOutcome, soaking)
	}
	if decision := evaluate(8 * day); decision.CodeOutcome != policy.Merge {
		t.Errorf("once acme-core has soaked: %+v", decision.Reasons)
	}
}
