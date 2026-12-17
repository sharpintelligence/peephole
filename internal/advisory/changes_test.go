package advisory_test

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestChanges(t *testing.T) {
	t.Parallel()

	list := func(pairs ...[2]string) advisory.Contents {
		var contents advisory.Contents
		for _, pair := range pairs {
			contents.Packages = append(contents.Packages, advisory.Package{Name: pair[0], Version: pair[1]})
		}
		return contents
	}
	old := list([2]string{"deb:openssl", "3.0.1"}, [2]string{"deb:curl", "8"}, [2]string{"deb:same", "1"}, [2]string{"go:x", "1"}, [2]string{"go:x", "2"})
	next := list([2]string{"deb:openssl", "3.0.2"}, [2]string{"deb:same", "1"}, [2]string{"deb:new", "5"}, [2]string{"go:x", "2"}, [2]string{"go:x", "1"})
	got := advisory.Changes([]advisory.Image{
		{Platform: "linux/amd64", Old: old, New: next, Programs: &advisory.Programs{Gone: []string{"curl"}}},
		{Platform: "linux/arm64", Old: old, New: next},
	})
	both := []string{"linux/amd64", "linux/arm64"}
	want := []facts.ImageChange{
		{Kind: facts.PackagesAdded, Platforms: both, Names: []string{"deb:new@5"}, Total: 1},
		{Kind: facts.PackagesRemoved, Platforms: both, Names: []string{"deb:curl@8"}, Total: 1},
		{Kind: facts.PackagesUpdated, Platforms: both, Names: []string{"deb:openssl@3.0.1..3.0.2"}, Total: 1},
		{Kind: facts.ProgramsGone, Platforms: both[:1], Names: []string{"curl"}, Total: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("changes = %+v\nwant %+v", got, want)
	}
}

func TestLongListsOfChangesAreCounted(t *testing.T) {
	t.Parallel()

	var packages []advisory.Package
	for index := range 150 {
		packages = append(packages, advisory.Package{Name: fmt.Sprintf("deb:p%03d", index), Version: "1"})
	}
	got := advisory.Changes([]advisory.Image{{Platform: "linux/amd64", New: advisory.Contents{Packages: packages}}})
	if len(got) != 1 || got[0].Total != 150 || len(got[0].Names) != 100 {
		t.Errorf("changes = %+v", got)
	}
}
