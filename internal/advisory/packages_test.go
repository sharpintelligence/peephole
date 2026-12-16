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
	for _, test := range []struct {
		name      string
		old, new  []string
		lost      string
		notJudged []string
	}{
		{name: "new versions", old: []string{"deb:openssl|3.0|openssl", "go-module:a|v1.0.0"}, new: []string{"deb:openssl|3.1|openssl", "go-module:a|v1.1.0"}},
		{name: "version of a system package damaged", old: []string{"deb:gnutls|3.7|gnutls"}, new: []string{"deb:gnutls||gnutls"}, lost: "packages without a usable version: deb:gnutls"},
		{name: "program no longer stamped", old: []string{"go-module:a|v3.0.0"}, new: []string{"go-module:a|(devel)"}, lost: "packages without a usable version: go-module:a"},
		{name: "commit instead of a version", old: []string{"binary:a|1.0"}, new: []string{"binary:a|0a1b2c3d4e"}, lost: "packages without a usable version: binary:a"},
		{name: "new package without a version", old: []string{"npm:a|1.0"}, new: []string{"npm:a|1.0", "npm:b|UNKNOWN"}, lost: "packages without a usable version: npm:b"},
		{name: "one of two copies was readable", old: []string{"go-module:a|v1.0", "go-module:a|(devel)"}, new: []string{"go-module:a|(devel)"}, lost: "packages without a usable version: go-module:a"},
		{name: "unreadable before and after", old: []string{"go-module:a|(devel)"}, new: []string{"go-module:a|(devel)"}, notJudged: []string{"go-module:a"}},
		{name: "unreadable copy next to a readable one", old: []string{"go-module:a|v1.0", "go-module:a|"}, new: []string{"go-module:a|v1.1", "go-module:a|"}, notJudged: []string{"go-module:a"}},
		{name: "becomes readable", old: []string{"go-module:a|(devel)"}, new: []string{"go-module:a|v1.0"}},
		{name: "system package gone", old: []string{"deb:openssl|3.0|openssl", "deb:a|1|a"}, new: []string{"deb:a|1|a", "deb:b|1|b"}, lost: "no longer lists deb:openssl"},
		{name: "system package renamed by its source", old: []string{"deb:libssl3|3.0|openssl"}, new: []string{"deb:libssl3t64|3.1|openssl"}},
		{name: "gone although a sibling was there before", old: []string{"deb:libssl3|3.0|openssl", "deb:openssl|3.0|openssl"}, new: []string{"deb:openssl|3.1|openssl"}, lost: "no longer lists deb:libssl3"},
		{name: "renamed without a known source", old: []string{"apk:a|1"}, new: []string{"apk:b|1"}, lost: "no longer lists apk:a"},
		{name: "many are gone", old: append(many(8), "deb:a|1|a"), new: []string{"deb:a|1|a"}, lost: "deb:lib4 and 3 more"},
		{name: "libraries replaced", old: []string{"npm:a|1", "npm:b|1"}, new: []string{"npm:a|1", "npm:c|1"}},
		{name: "fewer libraries", old: []string{"npm:a|1", "npm:b|1"}, new: []string{"npm:a|1"}, lost: "lists 1 packages of kind npm, the old one 2"},
		{name: "a kind is gone", old: []string{"npm:a|1", "go-module:b|v1"}, new: []string{"npm:a|1", "npm:b|1"}, lost: "lists 0 packages of kind go-module, the old one 1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result := advisory.Compare([]advisory.Image{
				{Platform: "linux/arm64", Old: advisory.Contents{Packages: packages("deb:a|1|a")}, New: advisory.Contents{Packages: packages("deb:a|1|a")}},
				{Platform: "linux/amd64", Old: advisory.Contents{Packages: packages(test.old...)}, New: advisory.Contents{Packages: packages(test.new...)}},
			})
			got := strings.Join(result.Lost, "; ")
			if (got == "") != (test.lost == "") || !strings.Contains(got, test.lost) || got != "" && !strings.Contains(got, "linux/amd64") || len(result.Lost) > 1 {
				t.Errorf("lost = %q, want %q", got, test.lost)
			}
			if !slices.Equal(result.NotJudged, test.notJudged) {
				t.Errorf("not judged = %v, want %v", result.NotJudged, test.notJudged)
			}
		})
	}
}
