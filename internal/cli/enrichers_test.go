package cli

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

func TestTheScanFollowsThePolicyWhenATagMoves(t *testing.T) {
	t.Parallel()

	rules, err := policy.Parse([]byte(`{version: 1, update_bot: {id: 1, login: bot}, rules: [{name: all, datasources: [docker], packages: ["**"], paths: ["**"], kinds: [digest], soak: 7d}]}`))
	if err != nil {
		t.Fatal(err)
	}
	found := enrichers(&config.Config{Scan: &config.Scan{}}, rules, nil, nil, nil)
	scans, isScan := found[0].(*advisory.Enricher)
	if len(found) != 1 || !isScan {
		t.Fatalf("enrichers = %+v", found)
	}
	const day = 24 * time.Hour
	for age, want := range map[time.Duration]bool{8 * day: true, 6 * day: false} {
		first := time.Now().Add(-age)
		update := facts.Update{Datasource: facts.Container, Package: "web", Kind: version.Digest, Files: []string{"a.yaml"}, Release: facts.Release{
			Content: facts.ContentMoved, Sightings: facts.Sightings{FirstSeenAt: first, MovedAt: first.Add(2 * day)},
		}}
		if got := scans.WantsSuccessor("acme/shop", update); got != want {
			t.Errorf("after %s: wanted = %t", age, got)
		}
	}
}
