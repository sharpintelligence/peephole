package miselock_test

import (
	"fmt"
	"strings"

	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
)

func ExampleCompare() {
	quill := miselocktest.Tool{Name: "quill", Repository: "acme-example/quill", Version: "1.2.3"}
	before := miselock.Files{Config: []byte(miselocktest.Config(quill)), Lock: []byte(miselocktest.Lock(quill))}
	quill.Version = "1.2.4"
	after := miselock.Files{Config: []byte(miselocktest.Config(quill)), Lock: []byte(miselocktest.Lock(quill))}

	for _, moved := range miselock.Compare(before, after, []string{"quill"}).Moved {
		update := moved.Update([]string{"mise.toml", "mise.lock"}, "acme-example/quill", "v{version}", nil)
		fmt.Println(update.Datasource, update.Package, update.OldVersion, update.NewVersion, update.Kind, update.Tool.Name, update.Files)
		fmt.Println(update.LockedArtifacts[0].Platform, update.LockedArtifacts[0].URL)
	}
	after.Lock = []byte(strings.Replace(string(after.Lock), "github:acme-example", "github:mallory", 1))
	for _, problem := range miselock.Compare(before, after, []string{"quill"}).Problems {
		fmt.Println(problem.File, problem.Text)
	}
	// Output:
	// github-releases acme-example/quill 1.2.3 1.2.4 patch quill [mise.toml mise.lock]
	// linux-arm64 https://github.com/acme-example/quill/releases/download/v1.2.4/quill-1.2.4-linux-arm64.tar.gz
	// mise.lock line 7: only the version, the addresses and the checksums of a tool that mise.toml moves may differ
}
