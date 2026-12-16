package github

import (
	"context"
	"fmt"
	"net/url"
)

// SecurityAdvisory is an advisory published by the maintainers of a
// repository. Ranges are the affected versions in the words of its author.
type SecurityAdvisory struct {
	ID       string
	CVE      string
	Severity string
	URL      string
	Ranges   []string
}

// SecurityAdvisories returns every published advisory of an upstream repository.
func (c *Client) SecurityAdvisories(ctx context.Context, credentialRepository, upstream string) ([]SecurityAdvisory, error) {
	type listed struct {
		ID              string  `json:"ghsa_id"`
		CVE             string  `json:"cve_id"`
		Severity        string  `json:"severity"`
		URL             string  `json:"html_url"`
		WithdrawnAt     *string `json:"withdrawn_at"`
		Vulnerabilities []struct {
			Range string `json:"vulnerable_version_range"`
		} `json:"vulnerabilities"`
	}
	var found []SecurityAdvisory
	address := c.endpoint(paged(url.Values{"state": {"published"}}), repositoryEndpoint(upstream, "security-advisories")...)
	err := eachPage(ctx, c, credentialRepository, address, func(page []listed) bool {
		for _, entry := range page {
			if entry.WithdrawnAt != nil {
				continue
			}
			advisory := SecurityAdvisory{ID: entry.ID, CVE: entry.CVE, Severity: entry.Severity, URL: entry.URL}
			for _, vulnerability := range entry.Vulnerabilities {
				advisory.Ranges = append(advisory.Ranges, vulnerability.Range)
			}
			found = append(found, advisory)
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list advisories: %w", err)
	}
	return found, nil
}
