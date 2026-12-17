package advisory_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
)

func packages(entries ...string) []advisory.Package {
	var list []advisory.Package
	for _, entry := range entries {
		parts := strings.Split(entry+"||", "|")
		list = append(list, advisory.Package{Name: parts[0], Version: parts[1], Origin: parts[2]})
	}
	return list
}

func TestComparePackages(t *testing.T) {
	t.Parallel()

	many := func(count int) []string {
		var entries []string
		for index := range count {
			entries = append(entries, fmt.Sprintf("deb:lib%d|1.0|lib%d", index, index))
		}
		return entries
	}
	kind := func(name string, count int) []string {
		var entries []string
		for index := range count {
			entries = append(entries, fmt.Sprintf("%s:lib%d|1.0", name, index))
		}
		return entries
	}
	for _, test := range []struct {
		name                        string
		old, new                    []string
		lost, unreadable, notJudged string
	}{
		{name: "new versions", old: []string{"deb:openssl|3.0|openssl", "go-module:a|v1.0.0"}, new: []string{"deb:openssl|3.1|openssl", "go-module:a|v1.1.0"}},
		{name: "version of a system package damaged", old: []string{"deb:gnutls|3.7|gnutls"}, new: []string{"deb:gnutls||gnutls"}, unreadable: "no longer have a usable version: deb:gnutls"},
		{name: "program no longer stamped", old: []string{"go-module:a|v3.0.0"}, new: []string{"go-module:a|(devel)"}, unreadable: "no longer have a usable version: go-module:a"},
		{name: "commit instead of a version", old: []string{"binary:a|1.0"}, new: []string{"binary:a|0a1b2c3d4e"}, unreadable: "no longer have a usable version: binary:a"},
		{name: "another commit instead of a version", old: []string{"go-module:a|v487d7a93"}, new: []string{"go-module:a|UNKNOWN"}, notJudged: "without a usable version: go-module:a"},
		{name: "one of two copies was readable", old: []string{"go-module:a|v1.0", "go-module:a|(devel)"}, new: []string{"go-module:a|(devel)"}, unreadable: "no longer have a usable version: go-module:a"},
		{name: "new package without a version", old: []string{"npm:a|1.0"}, new: []string{"npm:a|1.0", "npm:b|UNKNOWN"}, notJudged: "without a usable version: npm:b"},
		{name: "unreadable before and after", old: []string{"go-module:a|(devel)"}, new: []string{"go-module:a|(devel)"}, notJudged: "without a usable version: go-module:a"},
		{name: "unreadable copy next to a readable one", old: []string{"go-module:a|v1.0"}, new: []string{"go-module:a|v1.1", "go-module:a|"}, notJudged: "without a usable version: go-module:a"},
		{name: "becomes readable", old: []string{"go-module:a|(devel)"}, new: []string{"go-module:a|v1.0"}},
		{name: "system package gone", old: []string{"deb:openssl|3.0|openssl", "deb:a|1|a"}, new: []string{"deb:a|1|a", "deb:b|1|b"}, lost: "1 packages are gone: deb:openssl"},
		{name: "system package renamed by its source", old: []string{"deb:libssl3|3.0|openssl"}, new: []string{"deb:libssl3t64|3.1|openssl"}},
		{name: "gone although a sibling was there before", old: []string{"deb:libssl3|3.0|openssl", "deb:openssl|3.0|openssl"}, new: []string{"deb:openssl|3.1|openssl"}, lost: "deb:libssl3"},
		{name: "renamed without a known source", old: []string{"apk:a|1"}, new: []string{"apk:b|1"}, lost: "apk:a"},
		{name: "library gone", old: []string{"npm:a|1", "npm:b|1"}, new: []string{"npm:a|1"}, lost: "npm:b"},
		{name: "a quarter is left", old: many(20), new: many(5), lost: "15 packages are gone: deb:lib10, deb:lib11, deb:lib12, deb:lib13, deb:lib14 and 10 more"},
		{name: "less than a quarter is left", old: many(20), new: many(4), lost: "16 packages are gone", unreadable: "the new image lists 4 packages, the old one 20"},
		{name: "short lists change by large parts", old: many(19), new: many(1), lost: "18 packages are gone"},
		{name: "distribution's list lost", old: append(many(5), "go-module:a|v1"), new: []string{"go-module:a|v1"}, lost: "5 packages are gone", unreadable: "lists 0 packages of kind deb, the old one 5"},
		{name: "every Go module vanishes behind the distribution", old: append(many(88), kind("go-module", 200)...), new: many(88), lost: "200 packages are gone", unreadable: "lists 0 packages of kind go-module, the old one 200"},
		{name: "most npm packages vanish", old: append(many(88), kind("npm", 20)...), new: append(many(88), kind("npm", 4)...), lost: "16 packages are gone", unreadable: "lists 4 packages of kind npm, the old one 20"},
		{name: "a quarter of a kind is left", old: append(many(88), kind("npm", 20)...), new: append(many(88), kind("npm", 5)...), lost: "15 packages are gone"},
		{name: "a few of a kind vanish", old: append(many(88), kind("npm", 19)...), new: many(88), lost: "19 packages are gone"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			same := advisory.Contents{Packages: packages("deb:a|1|a")}
			result := advisory.Compare([]advisory.Image{
				{Platform: "linux/arm64", Old: same, New: same, Programs: &advisory.Programs{}},
				{Platform: "linux/amd64", Old: advisory.Contents{Packages: packages(test.old...)}, New: advisory.Contents{Packages: packages(test.new...)}, Programs: &advisory.Programs{}},
			})
			for _, list := range []struct {
				name string
				got  []string
				want string
			}{{"lost", result.Lost, test.lost}, {"unreadable", result.Unreadable, test.unreadable}, {"not judged", result.NotJudged, test.notJudged}} {
				got := strings.Join(list.got, "; ")
				if (got == "") != (list.want == "") || !strings.Contains(got, list.want) || got != "" && !strings.HasSuffix(got, "(linux/amd64)") {
					t.Errorf("%s = %q, want %q", list.name, got, list.want)
				}
			}
		})
	}
}

func TestCompareReportsProgramsAndGaps(t *testing.T) {
	t.Parallel()

	contents := advisory.Contents{Packages: packages("deb:a|1|a")}
	gone := &advisory.Programs{Gone: []string{"/usr/bin/curl", "curl", "jq"}}
	result := advisory.Compare([]advisory.Image{
		{Platform: "linux/amd64", Old: contents, New: contents, Programs: gone}, {Platform: "linux/arm64", Old: contents, New: contents, Programs: gone},
	})
	if want := []string{"2 programs are gone: curl, jq (linux/amd64, linux/arm64)"}; !slices.Equal(result.Lost, want) || result.NotJudged != nil {
		t.Errorf("lost = %q, not judged = %q", result.Lost, result.NotJudged)
	}
	old := contents
	old.SystemUnsupported = true
	if result := advisory.Compare([]advisory.Image{{Platform: "linux/amd64", Old: old, New: contents}}); len(result.NotJudged) != 2 || result.Lost != nil || result.Unreadable != nil {
		t.Errorf("result = %+v", result)
	}
}
