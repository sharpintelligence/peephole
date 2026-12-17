package controller_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

// TestARenewedScanIsJudgedAgain follows one pull request while its image scan is renewed.
func TestARenewedScanIsJudgedAgain(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	database, isStore := f.options.Store.(*store.Store)
	if !isStore {
		t.Fatal("the fixture has no database")
	}
	f.options.Enrichers = []controller.Enricher{&advisory.Enricher{
		Images: &imagescan.Source{Scans: database, Platforms: []string{"linux/amd64"}}, Files: f.gitHub, Logger: slog.New(slog.DiscardHandler),
	}}
	f.soaked(t)
	f.options.Metrics = f.registry
	watcher := controller.New(f.options)
	high := advisory.Finding{ID: "CVE-1", Severity: facts.High, Fix: facts.NoFix, Package: "deb:a"}
	critical := advisory.Finding{ID: "CVE-2", Severity: facts.Critical, Fix: facts.NoFix, Package: "deb:a"}
	for _, step := range []struct {
		name     string
		scanned  bool
		old, new []advisory.Finding
		outcome  policy.Outcome
		codes    string
	}{
		{"before the first scan", false, nil, nil, policy.Hold, "advisories-unscanned verdict-missing"},
		{"worse than before", true, nil, []advisory.Finding{high}, policy.Hold, "more-vulnerable verdict-missing"},
		{"the old image has it as well", true, []advisory.Finding{high}, []advisory.Finding{high}, policy.Merge, "verdict-missing"},
		{"something critical became known", true, []advisory.Finding{high}, []advisory.Finding{high, critical}, policy.Hold, "advisory-introduced more-vulnerable verdict-missing"},
	} {
		if step.scanned {
			if _, err := f.pool.Exec(t.Context(), `UPDATE image_scans SET due_at = clock_timestamp()`); err != nil {
				t.Fatal(err)
			}
			job, found, err := database.ClaimScan(t.Context(), time.Minute)
			if err != nil || !found {
				t.Fatalf("%s: no scan is due: %v", step.name, err)
			}
			packages := []advisory.Package{{Name: "deb:a", Version: "1", Origin: "a"}}
			report := &imagescan.Report{Scanner: "test", DatabaseBuiltAt: time.Now(), Images: []advisory.Image{{
				Platform: "linux/amd64", Old: advisory.Contents{Packages: packages, Findings: step.old}, New: advisory.Contents{Packages: packages, Findings: step.new},
			}}}
			if stored, err := database.FinishScan(t.Context(), imagescan.Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Report: report}); err != nil || !stored {
				t.Fatalf("%s: not stored: %v", step.name, err)
			}
		}
		if err := watcher.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.latest(t); got.codeOutcome != step.outcome || got.codes != step.codes {
			t.Errorf("%s: decision = %+v, want %s because of %s", step.name, got, step.outcome, step.codes)
		}
	}
}
