package usage_test

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/usage"
)

func TestTheStepsThatUseAnActionAreItsSettings(t *testing.T) {
	t.Parallel()

	const workflow = `on: push
jobs:
  test:
    steps:
      - uses: acme/tools@new # v1.2.4
        with:
          script: |
            one
            two
      - uses: acme/tools@old # v1.2.3
        with: {a: 1}
      - name: again
        uses: acme/tools@new # v1.2.4
      - run: acme/tools@new
`
	update := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4", NewDigest: "new"}
	if got := usage.Settings(".github/workflows/ci.yml", []byte(workflow), update); !slices.Equal(got, []int{5, 6, 7, 8, 9, 12, 13}) {
		t.Errorf("lines = %v", got)
	}
	update.Package = "acme/other"
	if got := usage.Settings(".github/workflows/ci.yml", []byte(workflow), update); len(got) != 0 {
		t.Errorf("lines of another action = %v", got)
	}
}
