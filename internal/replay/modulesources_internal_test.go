package replay

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestWhatThePolicyNamesIsCapturedOnlyFromGitHubCom(t *testing.T) {
	t.Parallel()

	rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 1, login: bot}\nmodule_sources: [{module: go.example.org/ink, repository: acme-example/ink}]\npackage_sources: [{package: acme-example-glob, repository: acme-example/glob}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		datasource           facts.Datasource
		noun, named, unnamed string
	}{
		{facts.Go, "module", "go.example.org/ink", "go.example.org/other"},
		{facts.PyPI, "package", "acme-example-glob", "acme-example-other"},
	} {
		update := func(name string) facts.Snapshot {
			return facts.Snapshot{Updates: []facts.Update{{Datasource: test.datasource, Package: name, OldVersion: "0.7.1", NewVersion: "0.7.2"}}}
		}
		refusal := "the releases of the " + test.noun + " " + test.named + " are read only from github.com, and it is recorded from another GitHub"
		for address, refused := range map[string]bool{"https://api.github.com": false, "https://github.example/api/v3": true} {
			client, err := github.New(github.Options{APIURL: address})
			if err != nil {
				t.Fatal(err)
			}
			r := &recorder{origin: Origin{GitHub: client}, policy: rules}
			err = r.refuseOtherSources(update(test.named))
			if refused != (err != nil) || refused && !strings.Contains(err.Error(), refusal) {
				t.Errorf("%s: %v", address, err)
			}
			if err := r.refuseOtherSources(update(test.unnamed)); err != nil {
				t.Errorf("%s, a %s without a source: %v", address, test.noun, err)
			}
		}
	}
}
