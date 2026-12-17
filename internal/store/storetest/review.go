package storetest

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

// Head is the head commit of the changes made by Snapshot.
const Head = "1111111111111111111111111111111111111111"

// Sources stands for the list of release sources used by Offer.
const Sources = "test"

// Snapshot describes an open pull request of acme/shop.
func Snapshot(number int) facts.Snapshot {
	bot := facts.Account{ID: 4242, Login: "update-bot[bot]"}
	return facts.Snapshot{
		Subject: facts.Subject{Repository: "acme/shop", Number: number, HeadSHA: Head, BaseBranch: "main"},
		Title:   "Update web to v1.2.4", URL: "https://github.example/7", Author: bot, Open: true, CollectedAt: time.Now(),
		Pushes:  []facts.Push{{Actor: bot, Action: "branch_creation", After: Head, At: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}},
		Updates: []facts.Update{{Datasource: facts.Container, Package: "registry.example/acme/web", OldVersion: "1.2.3", NewVersion: "1.2.4", Files: []string{"deploy/web.yaml"}}},
	}
}

// Lease takes the lease of acme/shop.
func Lease(tb testing.TB, database *store.Store) store.Lease {
	tb.Helper()
	lease, held, err := database.Acquire(tb.Context(), "repository:acme/shop", "test", time.Hour)
	if err != nil || !held {
		tb.Fatalf("lease: %t, %v", held, err)
	}
	return lease
}

// Offer saves a snapshot and offers it for review.
func Offer(tb testing.TB, database *store.Store, snapshot facts.Snapshot) {
	tb.Helper()
	lease := Lease(tb, database)
	if _, err := database.SaveSnapshot(tb.Context(), lease, snapshot); err != nil {
		tb.Fatal(err)
	}
	state, err := database.SetOffered(tb.Context(), lease, snapshot.Subject, true)
	if err != nil || !state.Missing {
		tb.Fatalf("review state = %+v, %v", state, err)
	}
	material := review.Material{
		Diff:         []review.FileDiff{{Path: "deploy/web.yaml", Patch: "-image: web:1.2.3\n+image: web:1.2.4"}},
		ReleaseNotes: []review.ReleaseNote{{Package: "web", Version: "1.2.4", URL: "https://github.com/acme/web/releases/tag/1.2.4", Text: "Fixes a crash."}},
		Mentions:     []review.Mention{{Path: "deploy/web.yaml", Line: 1, Text: "image: web:1.2.4"}, {Path: "deploy/web.yaml", Line: 2, Text: "args: [--store, postgres]"}},
		Gaps:         []review.Gap{}, Findings: []review.Finding{},
	}
	if err := database.AddReview(tb.Context(), lease, snapshot, store.Prepared{Material: material, Sources: Sources, Search: "shown", BaseSHA: "base"}); err != nil {
		tb.Fatal(err)
	}
}

// bytesInALongRelease is so much that no two such releases fit one prompt.
const bytesInALongRelease = 40 << 10

// LongNotes replaces the release notes of every review with long ones of these
// versions, so that each needs a part of its own.
func LongNotes(tb testing.TB, pool *pgxpool.Pool, versions ...string) {
	tb.Helper()
	const word = "word "
	notes := make([]review.ReleaseNote, len(versions))
	for index, version := range versions {
		notes[index] = review.ReleaseNote{Package: "web", Version: version, URL: "https://github.com/acme/web/releases/tag/" + version, Text: strings.Repeat(word, bytesInALongRelease/len(word))}
	}
	if _, err := pool.Exec(tb.Context(), `UPDATE reviews SET material = jsonb_set(material, '{release_notes}', $1)`, notes); err != nil {
		tb.Fatal(err)
	}
}

// ExpireClaims lets every open claim expire now.
func ExpireClaims(tb testing.TB, pool *pgxpool.Pool) {
	tb.Helper()
	if _, err := pool.Exec(tb.Context(), `UPDATE review_claims SET expires_at = clock_timestamp() WHERE used_at IS NULL AND expires_at > clock_timestamp()`); err != nil {
		tb.Fatal(err)
	}
}

// Report is a verdict document that supports a merge of Snapshot.
func Report() map[string]any {
	answer := func(reply string) map[string]any {
		return map[string]any{"answer": reply, "claims": []any{map[string]any{"text": "The release notes say so.", "sources": []string{"https://github.com/acme/web/releases/tag/1.2.4", "deploy/web.yaml:1"}}}}
	}
	return map[string]any{
		"schema_version": 1, "head_sha": Head, "recommendation": "merge", "risk": "low", "model": "test-model", "summary": "Looks fine.", "unchecked": []string{},
		"answers": map[string]any{"should_exist": answer("yes"), "migrations": answer("no"), "breaking_changes": answer("no"), "companion_pins": answer("no")},
	}
}
