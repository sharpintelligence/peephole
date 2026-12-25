package cli

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/pinfix"
)

func TestPlannerKnowsTheRulesAndHostsOfTheConfiguration(t *testing.T) {
	t.Parallel()

	fixes := config.Fixes{
		Pins:  map[string][]pinfix.Rule{"acme/shop": {{File: "x.yml", Version: "v"}}},
		Hosts: map[string]pinfix.Host{"get.example.org": {Repository: "acme/tool", Tag: "v{version}"}},
	}
	planned := planner(nil, "agent/peephole/", fixes)
	if planned.Prefix != "agent/peephole/" || len(planned.Rules["acme/shop"]) != 1 || planned.Resolver.Hosts["get.example.org"] != fixes.Hosts["get.example.org"] {
		t.Fatalf("planner = %+v", planned)
	}
	if without := planner(nil, "agent/peephole/", config.Fixes{}); len(without.Resolver.Hosts) != 0 || len(without.Rules) != 0 {
		t.Fatalf("planner = %+v", without)
	}
}
