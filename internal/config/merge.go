package config

import (
	"fmt"
	"strings"
)

// Merge says where doorstep is and for which repositories peephole may ask it
// to merge. It does nothing unless Enabled is set and the mode is Approve.
type Merge struct {
	Enabled      bool     `yaml:"enabled"`
	URL          string   `yaml:"url"`
	TokenFile    string   `yaml:"token_file"`
	Repositories []string `yaml:"repositories"`
}

// Merges reports whether peephole asks for merges at all.
func (c *Config) Merges() bool {
	return c.Mode == Approve && c.Merge.Enabled
}

// MergingRepositories lists where peephole asks for merges, and nothing if it does not.
func (c *Config) MergingRepositories() []string {
	if !c.Merges() {
		return nil
	}
	return c.Merge.Repositories
}

// mergeProblems refuses a configuration that says only in one of two places
// that peephole may merge, so that neither can do it by accident.
func (c *Config) mergeProblems(watched map[string]bool) []string {
	var found []string
	require := func(valid bool, format string, values ...any) {
		if !valid {
			found = append(found, fmt.Sprintf(format, values...))
		}
	}
	require(c.Mode != Approve || c.Merge.Enabled, "mode: approve needs merge.enabled: true")
	require(c.Mode == Approve || !c.Merge.Enabled, "merge.enabled: true needs mode: approve")
	if c.Merge.URL != "" {
		require(validURL(c.Merge.URL) && !strings.ContainsAny(c.Merge.URL, "?#"), "merge.url must be an http or https URL without a query")
	}
	seen := map[string]bool{}
	for _, repository := range c.Merge.Repositories {
		name := strings.ToLower(repository)
		require(watched[name], "merge.repositories: %q is not listed in repositories", repository)
		require(!seen[name], "merge.repositories: %q is listed twice", repository)
		seen[name] = true
	}
	if !c.Merge.Enabled {
		return found
	}
	require(c.Merge.URL != "", "merge.enabled needs merge.url")
	require(c.Merge.TokenFile != "", "merge.enabled needs merge.token_file")
	require(len(c.Merge.Repositories) > 0, "merge.enabled needs merge.repositories")
	require(c.Reviews.Enabled, "merge.enabled needs reviews.enabled, because an approval needs a reviewer")
	require(c.Comments.Enabled, "merge.enabled needs comments.enabled, because the comment is the evidence of an approval")
	return found
}
