package policy_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

func TestSettleRollback(t *testing.T) {
	t.Parallel()

	rules := parse(t, strings.Replace(policyText, "    soak: 14d\n", "    soak: 14d\n    deploys_nothing: true\n", 1))
	slow := facts.Update{Datasource: facts.Container, Package: "registry.example/slow/tool", OldVersion: "1.0.0", NewVersion: "1.0.1", Kind: version.Patch, Files: []string{"slow/a.yaml"}}
	deployed, unknown := slow, slow
	deployed.Package, deployed.Files = "registry.example/app", []string{"deploy/a.yaml"}
	unknown.Kind = version.Major
	uncovered := facts.RollbackReason{Code: facts.NotCovered, Detail: "slow/a.yaml"}
	label := facts.RollbackReason{Code: facts.RaisedByLabel, Detail: "a label"}
	rendered := facts.NewRollbackReport(uncovered)
	rendered.Rendered = []facts.RenderedSource{{Path: "deploy"}}
	for name, test := range map[string]struct {
		updates []facts.Update
		known   *facts.RollbackReport
		settled bool
		can     bool
	}{
		"no analysis":                      {[]facts.Update{slow}, nil, true, true},
		"nothing was rendered":             {[]facts.Update{slow}, facts.NewRollbackReport(uncovered), true, true},
		"a major version":                  {[]facts.Update{slow}, facts.NewRollbackReport(uncovered, facts.RollbackReason{Code: facts.MajorVersion, Detail: "1 to 2"}), true, true},
		"a label raises the risk":          {[]facts.Update{slow}, facts.NewRollbackReport(uncovered, label), true, false},
		"something was rendered":           {[]facts.Update{slow}, rendered, false, false},
		"another update is deployed":       {[]facts.Update{slow, deployed}, nil, false, false},
		"no rule allows the update":        {[]facts.Update{unknown}, nil, false, false},
		"no update":                        {nil, nil, false, false},
		"the analysis says it is deployed": {[]facts.Update{deployed}, facts.NewRollbackReport(uncovered), false, false},
	} {
		snapshot := facts.Snapshot{Subject: facts.Subject{Repository: "acme/shop"}, Updates: test.updates}
		if test.known != nil {
			snapshot.Rollback = test.known.Clone()
		}
		rules.SettleRollback(&snapshot)
		if got := snapshot.Rollback.CanRollBack(); got != test.can {
			t.Errorf("%s: can roll back = %t, want %t", name, got, test.can)
		}
		if settled := snapshot.Rollback != nil && snapshot.Rollback.DeploysNothing; settled != test.settled || !settled && !reflect.DeepEqual(snapshot.Rollback, test.known) {
			t.Errorf("%s: report = %+v, want settled %t", name, snapshot.Rollback, test.settled)
		}
	}
}
