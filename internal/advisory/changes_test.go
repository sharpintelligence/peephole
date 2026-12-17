package advisory_test

import (
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestChanges(t *testing.T) {
	t.Parallel()

	list := func(pairs ...[2]string) advisory.Contents {
		contents := advisory.Contents{System: "debian 13"}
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
	got := advisory.Changes([]advisory.Image{{Platform: "linux/amd64", Old: advisory.Contents{System: "debian 13"}, New: advisory.Contents{Packages: packages, System: "debian 13"}}})
	if len(got) != 1 || got[0].Total != 150 || len(got[0].Names) != 100 {
		t.Errorf("changes = %+v", got)
	}
}

func TestDisruptiveChanges(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		system  [2]string
		version map[string][2]string
		want    []facts.ImageChangeKind
	}{
		"nothing":                 {[2]string{"debian 13", "debian 13"}, nil, nil},
		"patch":                   {[2]string{"debian 13", "debian 13"}, map[string][2]string{"deb:openssl": {"3.0.1-1", "3.0.2-1"}}, []facts.ImageChangeKind{facts.PackagesUpdated}},
		"major":                   {[2]string{"debian 13", "debian 13"}, map[string][2]string{"deb:icu": {"1:72.1", "1:76.1"}}, []facts.ImageChangeKind{facts.PackagesJumped, facts.PackagesUpdated}},
		"minor below one":         {[2]string{"debian 13", "debian 13"}, map[string][2]string{"npm:x": {"0.1.9", "0.2.0"}}, []facts.ImageChangeKind{facts.PackagesJumped, facts.PackagesUpdated}},
		"minor of a C library":    {[2]string{"debian 13", "debian 13"}, map[string][2]string{"deb:libc6": {"2.36-9", "2.41-1"}}, []facts.ImageChangeKind{facts.PackagesJumped, facts.PackagesUpdated}},
		"rebuild of a C library":  {[2]string{"debian 13", "debian 13"}, map[string][2]string{"deb:libc6": {"2.41-1", "2.41-2"}}, []facts.ImageChangeKind{facts.PackagesUpdated}},
		"minor of another":        {[2]string{"debian 13", "debian 13"}, map[string][2]string{"deb:curl": {"8.1", "8.2"}}, []facts.ImageChangeKind{facts.PackagesUpdated}},
		"a date":                  {[2]string{"debian 13", "debian 13"}, map[string][2]string{"deb:tzdata": {"2025b-1", "2026a-1"}}, []facts.ImageChangeKind{facts.PackagesUpdated}},
		"unreadable":              {[2]string{"debian 13", "debian 13"}, map[string][2]string{"go:x": {"(devel)", "abc"}}, []facts.ImageChangeKind{facts.PackagesJumped, facts.PackagesUpdated}},
		"new release":             {[2]string{"debian 12", "debian 13"}, nil, []facts.ImageChangeKind{facts.SystemChanged}},
		"new minor release":       {[2]string{"alpine 3.21.2", "alpine 3.22.0"}, nil, []facts.ImageChangeKind{facts.SystemChanged}},
		"point release":           {[2]string{"alpine 3.22.1", "alpine 3.22.2"}, nil, nil},
		"debian point release":    {[2]string{"debian 13.7", "debian 13.8"}, nil, nil},
		"next debian release":     {[2]string{"debian 12.9", "debian 13.0"}, nil, []facts.ImageChangeKind{facts.SystemChanged}},
		"next ubuntu release":     {[2]string{"ubuntu 24.04", "ubuntu 24.10"}, nil, []facts.ImageChangeKind{facts.SystemChanged}},
		"another distribution":    {[2]string{"debian 13", "ubuntu 13"}, nil, []facts.ImageChangeKind{facts.SystemChanged}},
		"distribution is gone":    {[2]string{"debian 13", ""}, nil, []facts.ImageChangeKind{facts.SystemChanged}},
		"distribution not known":  {[2]string{"", ""}, map[string][2]string{"deb:a": {"1", "1"}}, []facts.ImageChangeKind{facts.SystemUnknown}},
		"release not known":       {[2]string{"wolfi", "wolfi"}, map[string][2]string{"apk:a": {"1", "1"}}, []facts.ImageChangeKind{facts.SystemUnknown}},
		"no distribution, static": {[2]string{"", ""}, map[string][2]string{"go:a": {"1", "1"}}, nil},
	} {
		image := advisory.Image{Platform: "linux/amd64", Old: advisory.Contents{System: test.system[0]}, New: advisory.Contents{System: test.system[1]}}
		for title, versions := range test.version {
			image.Old.Packages = append(image.Old.Packages, advisory.Package{Name: title, Version: versions[0]})
			image.New.Packages = append(image.New.Packages, advisory.Package{Name: title, Version: versions[1]})
		}
		var got []facts.ImageChangeKind
		for _, change := range advisory.Changes([]advisory.Image{image}) {
			got = append(got, change.Kind)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: changes = %v, want %v", name, got, test.want)
		}
	}
}
