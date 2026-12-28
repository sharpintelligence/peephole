package replay

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestAModuleThatThePolicyNamesIsCapturedOnlyFromGitHubCom(t *testing.T) {
	t.Parallel()

	rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 1, login: bot}\nmodule_sources: [{module: go.example.org/ink, repository: acme-example/ink}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	update := func(path string) facts.Snapshot {
		return facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Go, Package: path, OldVersion: "v0.7.1", NewVersion: "v0.7.2"}}}
	}
	for address, refused := range map[string]bool{"https://api.github.com": false, "https://github.example/api/v3": true} {
		client, err := github.New(github.Options{APIURL: address})
		if err != nil {
			t.Fatal(err)
		}
		r := &recorder{origin: Origin{GitHub: client}, policy: rules}
		err = r.refuseOtherSources(update("go.example.org/ink"))
		if refused != (err != nil) || refused && !strings.Contains(err.Error(), "the releases of the module go.example.org/ink are read only from github.com, and it is recorded from another GitHub") {
			t.Errorf("%s: %v", address, err)
		}
		if err := r.refuseOtherSources(update("go.example.org/other")); err != nil {
			t.Errorf("%s, a module without a source: %v", address, err)
		}
	}
}
