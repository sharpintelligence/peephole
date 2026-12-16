package github_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

func TestSecurityAdvisories(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/tool/security-advisories":   `2|[{"ghsa_id": "GHSA-1", "cve_id": "CVE-1", "severity": "high", "html_url": "https://github.example/GHSA-1", "vulnerabilities": [{"vulnerable_version_range": "< 1.2"}, {"vulnerable_version_range": null}]}]`,
		"/repos/acme/tool/security-advisories#2": `[{"ghsa_id": "GHSA-2", "withdrawn_at": "2026-01-01T00:00:00Z"}, {"ghsa_id": "GHSA-3", "cve_id": null, "severity": null, "vulnerabilities": null}]`,
	})
	found, err := client.SecurityAdvisories(t.Context(), repository, "acme/tool")
	if err != nil || len(found) != 2 {
		t.Fatalf("advisories = %+v, error = %v", found, err)
	}
	first := found[0]
	if first.ID != "GHSA-1" || first.CVE != "CVE-1" || first.Severity != "high" || first.URL != "https://github.example/GHSA-1" || !slices.Equal(first.Ranges, []string{"< 1.2", ""}) {
		t.Errorf("first = %+v", first)
	}
	if found[1].ID != "GHSA-3" || found[1].Ranges != nil {
		t.Errorf("second = %+v", found[1])
	}
	if _, err := client.SecurityAdvisories(t.Context(), repository, "acme/hidden"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v, want ErrNotFound", err)
	}
}
