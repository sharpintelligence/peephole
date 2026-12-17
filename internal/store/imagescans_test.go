package store_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func scanTarget(letter string) imagescan.Target {
	return imagescan.Target{
		Image: "registry.example/web", OldDigest: "sha256:" + strings.Repeat("a", 64), NewDigest: "sha256:" + strings.Repeat(letter, 64), Platforms: imagescan.Platforms,
	}
}

func scanReport() *imagescan.Report {
	return &imagescan.Report{Scanner: "test", DatabaseBuiltAt: time.Now().UTC(), Images: []advisory.Image{{Platform: "linux/amd64", Old: advisory.Contents{Findings: []advisory.Finding{{ID: "CVE-1", Severity: facts.High, Package: "a"}}}}}}
}

func want(t *testing.T, database *store.Store, target imagescan.Target) imagescan.State {
	t.Helper()
	state, err := database.WantScan(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func claim(t *testing.T, database *store.Store) (imagescan.Job, bool) {
	t.Helper()
	job, found, err := database.ClaimScan(t.Context(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return job, found
}

func finish(t *testing.T, database *store.Store, result imagescan.Result) bool {
	t.Helper()
	stored, err := database.FinishScan(t.Context(), result)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func change(t *testing.T, pool *pgxpool.Pool, statement string) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), statement); err != nil {
		t.Fatal(err)
	}
}

func TestImageScan(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	if _, found := claim(t, database); found {
		t.Fatal("a scan nobody wants was handed out")
	}
	if state := want(t, database, scanTarget("b")); state.Report != nil || state.Failure != "" {
		t.Errorf("state = %+v", state)
	}
	want(t, database, scanTarget("b"))
	want(t, database, scanTarget("c"))
	first, _ := claim(t, database)
	second, _ := claim(t, database)
	if first.NewDigest != scanTarget("b").NewDigest || second.NewDigest != scanTarget("c").NewDigest || first.Claim == second.Claim || !slices.Equal(first.Platforms, imagescan.Platforms) {
		t.Errorf("jobs = %+v and %+v", first, second)
	}
	if _, found := claim(t, database); found {
		t.Error("a scan was handed out twice")
	}

	good := imagescan.Result{ID: first.ID, Claim: first.Claim, Target: first.Target, Report: scanReport()}
	for name, forge := range map[string]func(*imagescan.Result){
		"claim":      func(r *imagescan.Result) { r.Claim = second.Claim },
		"job":        func(r *imagescan.Result) { r.ID = second.ID },
		"image":      func(r *imagescan.Result) { r.Image = "registry.example/other" },
		"old digest": func(r *imagescan.Result) { r.OldDigest = second.NewDigest },
		"new digest": func(r *imagescan.Result) { r.NewDigest = second.NewDigest },
		"platforms":  func(r *imagescan.Result) { r.Platforms = r.Platforms[:1] },
	} {
		forged := good
		forge(&forged)
		if finish(t, database, forged) {
			t.Errorf("a result with another %s was stored", name)
		}
	}
	if !finish(t, database, good) || finish(t, database, good) {
		t.Error("a result must be stored exactly once")
	}
	if state := want(t, database, scanTarget("b")); state.Report == nil || state.Report.Images[0].Old.Findings[0].ID != "CVE-1" || state.ScannedAt.IsZero() {
		t.Errorf("state = %+v", state)
	}
	if state := want(t, database, scanTarget("c")); state.Report != nil {
		t.Errorf("the other scan has a result: %+v", state)
	}
}

func TestImageScanIsRetriedLaterAndLater(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	want(t, database, scanTarget("b"))
	var waits []time.Duration
	for range 10 {
		job, found := claim(t, database)
		if !found {
			t.Fatal("the scan is not due")
		}
		if !finish(t, database, imagescan.Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Failure: imagescan.PullFailed}) {
			t.Fatal("the failure was not stored")
		}
		if _, found := claim(t, database); found {
			t.Fatal("the scan is retried at once")
		}
		var wait time.Duration
		if err := pool.QueryRow(t.Context(), `SELECT due_at - clock_timestamp() FROM image_scans`).Scan(&wait); err != nil {
			t.Fatal(err)
		}
		waits = append(waits, wait.Round(time.Minute))
		change(t, pool, `UPDATE image_scans SET due_at = clock_timestamp()`)
	}
	if waits[0] != 5*time.Minute || waits[1] != 10*time.Minute || waits[9] != 6*time.Hour {
		t.Errorf("waits = %v", waits)
	}
	if state := want(t, database, scanTarget("b")); state.Failure != imagescan.PullFailed {
		t.Errorf("state = %+v", state)
	}
}

func TestImageScanOfAWorkerThatDied(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	want(t, database, scanTarget("b"))
	lost, _ := claim(t, database)
	change(t, pool, `UPDATE image_scans SET claimed_until = clock_timestamp()`)
	late := imagescan.Result{ID: lost.ID, Claim: lost.Claim, Target: lost.Target, Report: scanReport()}
	if finish(t, database, late) {
		t.Error("a result was stored after its claim ended")
	}
	if _, found := claim(t, database); found {
		t.Error("an image that killed its worker is retried at once")
	}
	change(t, pool, `UPDATE image_scans SET due_at = clock_timestamp()`)
	again, found := claim(t, database)
	if !found || again.ID != lost.ID || finish(t, database, late) {
		t.Errorf("job = %+v, found %t", again, found)
	}
}

func TestImageScanKeepsItsReportWhenARefreshFails(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	want(t, database, scanTarget("b"))
	job, _ := claim(t, database)
	finish(t, database, imagescan.Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Report: scanReport()})
	if _, found := claim(t, database); found {
		t.Error("a fresh result is replaced at once")
	}
	change(t, pool, `UPDATE image_scans SET due_at = clock_timestamp()`)
	job, _ = claim(t, database)
	finish(t, database, imagescan.Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Failure: imagescan.TimedOut})
	if state := want(t, database, scanTarget("b")); state.Report == nil || state.Failure != imagescan.TimedOut {
		t.Errorf("state = %+v", state)
	}
}

func TestImageScanIsForgottenWhenNobodyWantsIt(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	want(t, database, scanTarget("b"))
	want(t, database, scanTarget("c"))
	change(t, pool, `UPDATE image_scans SET last_wanted_at = clock_timestamp() - CASE WHEN id = 1 THEN interval '3 hours' ELSE interval '31 days' END`)
	if job, found := claim(t, database); found {
		t.Errorf("job = %+v", job)
	}
	var left int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM image_scans`).Scan(&left); err != nil || left != 1 {
		t.Errorf("%d scans are left, error %v", left, err)
	}
}

func TestImageScanReportsDatabaseErrors(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	database.Close()
	if _, err := database.WantScan(t.Context(), scanTarget("b")); err == nil {
		t.Error("want: no error")
	}
	if _, _, err := database.ClaimScan(t.Context(), time.Hour); err == nil {
		t.Error("claim: no error")
	}
	if _, err := database.FinishScan(t.Context(), imagescan.Result{}); err == nil {
		t.Error("finish: no error")
	}
}

func TestImageScanKeepsTheReportWithTheNewerDatabase(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	target := scanTarget("b")
	want(t, database, target)
	current := time.Now().UTC().Truncate(time.Second)
	deliver := func(built time.Time, scanner string) imagescan.Job {
		t.Helper()
		change(t, pool, `UPDATE image_scans SET due_at = clock_timestamp()`)
		job, found := claim(t, database)
		report := scanReport()
		report.Scanner, report.DatabaseBuiltAt = scanner, built
		if !found || !finish(t, database, imagescan.Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Report: report}) {
			t.Fatalf("the report of %s was not taken", scanner)
		}
		return job
	}
	deliver(current, "current worker")
	before := want(t, database, target)
	if job := deliver(current.AddDate(0, 0, -4), "outdated worker"); !job.DatabaseNotBefore.Equal(current) {
		t.Errorf("the job accepts a database from %v, want %v", job.DatabaseNotBefore, current)
	}
	if state := want(t, database, target); state.Report.Scanner != "current worker" || !state.ScannedAt.Equal(before.ScannedAt) || state.Failure != imagescan.DatabaseOutdated {
		t.Errorf("state = %+v, want the report of the current worker", state)
	}
	var wait time.Duration
	if err := pool.QueryRow(t.Context(), `SELECT due_at - clock_timestamp() FROM image_scans`).Scan(&wait); err != nil || wait > time.Hour {
		t.Errorf("the next attempt is in %v, error %v; want it soon", wait, err)
	}
	deliver(current, "same database")
	deliver(current.Add(time.Hour), "newer database")
	if state := want(t, database, target); state.Report.Scanner != "newer database" || state.Failure != "" {
		t.Errorf("state = %+v, want the newest report", state)
	}
}
