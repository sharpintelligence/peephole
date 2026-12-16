package policy_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	botID      = 4242
	strangerID = 777
	headSHA    = "1111111111111111111111111111111111111111"
	ciApp      = 15368
	day        = 24 * time.Hour
)

const policyText = `
version: 1
update_bot: {id: 4242, login: "update-bot[bot]"}
required_checks:
  acme/shop:
    - {name: test, app_id: 15368}
    - {name: images, app_id: 15368, paths: ["images/**"]}
  acme/paths:
    - {name: images, app_id: 15368, paths: ["images/**"]}
never_approve_paths: ["deploy/payments/**"]
protected:
  peephole: {packages: ["registry.example/tools/peephole"], paths: ["deploy/peephole/**"]}
  merger: {packages: ["registry.example/tools/merger"], paths: ["deploy/merger/**"]}
  reviewer: {packages: ["registry.example/models/**", "docker.io/ollama/ollama", guard, Model_Server], paths: ["deploy/reviewer/**"]}
security_soak: {severities: [critical, high], soak: 0s}
rules:
  - name: images
    repositories: [acme/shop]
    datasources: [docker, npm]
    packages: ["**"]
    paths: ["deploy/**", "images/**", "web/package-lock.json"]
    kinds: [digest, patch, minor]
    soak: 7d
  - name: slow
    datasources: [go]
    packages: ["**"]
    paths: ["**"]
    kinds: [patch]
    soak: 14d
`

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, text string) *policy.Policy {
	t.Helper()
	parsed, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func pointer[T any](value T) *T {
	return &value
}

func goodSnapshot() facts.Snapshot {
	published := now.Add(-30 * day)
	bot := facts.Account{ID: botID, Login: "update-bot[bot]"}
	snapshot := facts.Snapshot{
		CollectedAt: now, Subject: facts.Subject{Repository: "acme/shop", Number: 7, HeadSHA: headSHA, BaseBranch: "main"},
		Title: "Update web to v1.2.4", DefaultBranch: "main", HeadRepository: "acme/shop", Open: true, Mergeable: pointer(true), Author: bot,
		Commits: []facts.Commit{{SHA: headSHA, Verified: true, Origin: facts.OriginForge, Author: botID}},
		Pushes:  []facts.Push{{Actor: bot, Action: "branch_creation", After: headSHA, At: now.Add(-day)}},
		Files:   []string{"deploy/web.yaml"},
		Updates: []facts.Update{{
			Datasource: facts.Container, Package: "registry.example/acme/web", OldVersion: "1.2.3", NewVersion: "1.2.4", NewDigest: "sha256:new",
			Kind: version.Patch, Files: []string{"deploy/web.yaml"},
			Release: facts.Release{Availability: facts.Available, PublishedAt: &published, FirstSeenAt: now.Add(-20 * day), CheckedAt: now, Content: facts.ContentMatches},
		}},
		Checks: []facts.Check{{Name: "test", AppID: ciApp, State: facts.CheckPassed}, {Name: "docs", AppID: ciApp, State: facts.CheckSkipped}},
	}
	scanned(&snapshot)
	return snapshot
}

func goodVerdict() *review.Verdict {
	return &review.Verdict{Subject: goodSnapshot().Subject, Recommendation: review.Approve, Model: "test-model", ExpiresAt: now.Add(time.Hour)}
}

func scanned(snapshot *facts.Snapshot) {
	snapshot.Advisories = &facts.AdvisoryReport{}
	for _, update := range snapshot.Updates {
		snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, facts.UpdateAdvisories{Update: update.Key(), Scanner: "test", ScannedAt: now, DataFrom: now})
	}
}
