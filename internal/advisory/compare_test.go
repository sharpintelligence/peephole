package advisory_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
)

func finding(packageName string, severity facts.Severity, names ...string) advisory.Finding {
	return advisory.Finding{ID: names[0], Aliases: names[1:], Severity: severity, Package: packageName, URL: "https://advisories.example/" + names[0]}
}

func compare(before, after []advisory.Finding) advisory.Comparison {
	return advisory.Compare([]advisory.Image{{Platform: "linux/amd64", Old: advisory.Contents{Findings: before}, New: advisory.Contents{Findings: after}}})
}

func summary(list []facts.Advisory) string {
	var parts []string
	for _, entry := range list {
		parts = append(parts, fmt.Sprintf("%s/%s/%s", entry.ID, entry.Package, entry.Severity))
	}
	return strings.Join(parts, " ")
}

func TestCompare(t *testing.T) {
	t.Parallel()

	type findings = []advisory.Finding
	for _, test := range []struct {
		name                         string
		before, after                findings
		fixed, introduced, unchanged string
	}{
		{name: "nothing"},
		{
			name:   "one of each",
			before: findings{finding("a", facts.High, "CVE-1"), finding("a", facts.Low, "CVE-2")},
			after:  findings{finding("a", facts.Low, "CVE-2"), finding("a", facts.Moderate, "CVE-3")},
			fixed:  "CVE-1/a/high", introduced: "CVE-3/a/moderate", unchanged: "CVE-2/a/low",
		},
		{
			name:   "three names for one vulnerability count once",
			before: findings{finding("a", facts.High, "GHSA-aaaa-bbbb-cccc", "CVE-1", "GO-1"), finding("a", facts.Unrated, "GO-1", "CVE-1"), finding("a", facts.Unrated, "CVE-1")},
			fixed:  "CVE-1/a/high",
		},
		{
			name:      "another database's name is not a fix",
			before:    findings{finding("a", facts.High, "GHSA-aaaa-bbbb-cccc", "CVE-1")},
			after:     findings{finding("a", facts.High, "CVE-1")},
			unchanged: "CVE-1/a/high",
		},
		{
			name:      "names linked only through a third finding",
			before:    findings{finding("a", facts.High, "GHSA-aaaa-bbbb-cccc")},
			after:     findings{finding("a", facts.High, "GO-1", "GHSA-AAAA-bbbb-cccc"), finding("a", facts.High, "GO-1", "cve-1")},
			unchanged: "CVE-1/a/high",
		},
		{
			name:      "names without a CVE",
			before:    findings{finding("a", facts.High, "GO-1", "RUSTSEC-1")},
			after:     findings{finding("a", facts.High, "RUSTSEC-1")},
			unchanged: "GO-1/a/high",
		},
		{
			name:       "an advisory about several vulnerabilities does not hide a new one",
			before:     findings{finding("a", facts.High, "ALAS-1", "CVE-1", "CVE-2")},
			after:      findings{finding("a", facts.High, "ALAS-2", "CVE-2", "CVE-3")},
			fixed:      "CVE-1/a/high",
			introduced: "CVE-3/a/high",
			unchanged:  "CVE-2/a/high",
		},
		{
			name:      "a vulnerability that moved to another package is not fixed",
			before:    findings{finding("libssl3", facts.Critical, "CVE-1")},
			after:     findings{finding("libssl3t64", facts.Critical, "CVE-1")},
			unchanged: "CVE-1/libssl3/critical CVE-1/libssl3t64/critical",
		},
		{
			name:   "databases disagree about a fix",
			before: findings{finding("a", facts.Critical, "GHSA-aaaa-bbbb-cccc", "CVE-1"), finding("a", facts.Low, "CVE-1")},
			fixed:  "CVE-1/a/critical",
		},
		{
			name:       "databases disagree about something new",
			after:      findings{finding("a", facts.Low, "CVE-1"), finding("a", facts.Critical, "GHSA-aaaa-bbbb-cccc", "CVE-1")},
			introduced: "CVE-1/a/critical",
		},
		{
			name:       "nobody knows the severity",
			before:     findings{finding("a", facts.Unrated, "CVE-1")},
			after:      findings{finding("a", "nonsense", "CVE-2"), finding("a", facts.Critical, "CVE-3")},
			fixed:      "CVE-1/a/unknown",
			introduced: "CVE-3/a/critical CVE-2/a/unknown",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result := compare(test.before, test.after)
			if got := summary(result.Fixed); got != test.fixed {
				t.Errorf("fixed = %q, want %q", got, test.fixed)
			}
			if got := summary(result.Introduced); got != test.introduced {
				t.Errorf("introduced = %q, want %q", got, test.introduced)
			}
			if got := summary(result.Unchanged); got != test.unchanged {
				t.Errorf("unchanged = %q, want %q", got, test.unchanged)
			}
		})
	}
}

func TestCompareKeepsAliasesAndSource(t *testing.T) {
	t.Parallel()

	result := compare(nil, []advisory.Finding{finding("a", facts.High, "GO-1", "CVE-1"), finding("a", facts.High, "GHSA-aaaa-bbbb-cccc", "CVE-1", "GO-1")})
	got := result.Introduced[0]
	if !slices.Equal(got.Aliases, []string{"GHSA-aaaa-bbbb-cccc", "GO-1"}) || got.URL != "https://advisories.example/GHSA-aaaa-bbbb-cccc" {
		t.Errorf("advisory = %+v", got)
	}
}

func TestCompareAcrossPlatforms(t *testing.T) {
	t.Parallel()

	contents := func(names ...string) advisory.Contents {
		var found advisory.Contents
		for _, name := range names {
			found.Findings = append(found.Findings, finding("a", facts.High, name))
		}
		return found
	}
	result := advisory.Compare([]advisory.Image{
		{Platform: "linux/amd64", Old: contents("CVE-1", "CVE-2", "CVE-3"), New: contents("CVE-3", "CVE-4")},
		{Platform: "linux/arm64", Old: contents("CVE-1", "CVE-2", "CVE-4"), New: contents("CVE-2", "CVE-3", "CVE-4")},
	})
	if got := summary(result.Fixed); got != "CVE-1/a/high" {
		t.Errorf("fixed = %q, want only what is gone everywhere", got)
	}
	if got := summary(result.Introduced); got != "CVE-3/a/high CVE-4/a/high" {
		t.Errorf("introduced = %q, want what is new anywhere", got)
	}
	if got := summary(result.Unchanged); got != "CVE-2/a/high" {
		t.Errorf("unchanged = %q", got)
	}
}

func TestCompareCountsEachVulnerabilityOnce(t *testing.T) {
	t.Parallel()

	result := advisory.Compare([]advisory.Image{
		{Platform: "linux/amd64", Old: advisory.Contents{Findings: []advisory.Finding{
			finding("a", facts.High, "CVE-1"), finding("b", facts.Critical, "GHSA-aaaa-bbbb-cccc", "CVE-1"), finding("a", facts.High, "CVE-2"), finding("a", facts.Low, "CVE-3"),
		}}, New: advisory.Contents{Findings: []advisory.Finding{
			finding("b", facts.High, "CVE-2"), finding("c", facts.High, "CVE-4"), finding("d", facts.High, "CVE-4"), finding("d", facts.Critical, "CVE-5"), {ID: "CVE-6", Severity: facts.Unrated, Exploited: true, Package: "d"},
		}}},
		{Platform: "linux/arm64"},
	})
	want := []facts.Balance{
		{Platform: "linux/amd64", Before: facts.Counts{Critical: 1, High: 1}, After: facts.Counts{Critical: 1, High: 2}, New: facts.Counts{Critical: 1, High: 1}, NewExploited: 1},
		{Platform: "linux/arm64"},
	}
	if !slices.Equal(result.Balances, want) {
		t.Errorf("balances = %+v, want %+v", result.Balances, want)
	}
}

func TestCompareKeepsFixAndExploitation(t *testing.T) {
	t.Parallel()

	found := func(name string, fix facts.FixState, exploited bool) advisory.Finding {
		return advisory.Finding{ID: name, Severity: facts.High, Fix: fix, Exploited: exploited, Package: "a"}
	}
	result := compare(nil, []advisory.Finding{
		found("CVE-1", facts.NoFix, false), found("CVE-1", facts.FixAvailable, true), found("CVE-2", facts.FixUnknown, false), found("CVE-2", facts.WillNotFix, false), found("CVE-3", "", false),
	})
	var got []string
	for _, entry := range result.Introduced {
		got = append(got, fmt.Sprintf("%s %s %t", entry.ID, entry.Fix, entry.Exploited))
	}
	if want := []string{"CVE-1 available true", "CVE-2 refused false", "CVE-3 unknown false"}; !slices.Equal(got, want) {
		t.Errorf("advisories = %q, want %q", got, want)
	}
}
