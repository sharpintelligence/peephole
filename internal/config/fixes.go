package config

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

// DefaultBranchPrefix begins the branches of peephole's fixes unless fixes.branch_prefix is set.
const DefaultBranchPrefix = "agent/peephole/"

const (
	defaultRepairTimeLimit = time.Hour
	maxRepairTimeLimit     = 2 * time.Hour
)

var botBranchPrefixes = []string{"renovate/", "dependabot/"}

// Fixes says in which repositories peephole opens pull requests that fix an
// update, on which branches, and with which credential. It does nothing
// unless Enabled is set. Hosts names, by host, the projects that publish
// their downloads outside GitHub. Keys names, by GitHub repository, the
// OpenPGP keys that sign the checksum files and downloads of a project.
type Fixes struct {
	Enabled      bool                          `yaml:"enabled"`
	Repositories []string                      `yaml:"repositories"`
	BranchPrefix string                        `yaml:"branch_prefix"`
	APIURL       string                        `yaml:"api_url"`
	GitHub       FixCredentials                `yaml:"github"`
	Pins         map[string][]pinfix.Rule      `yaml:"pins"`
	Hosts        map[string]pinfix.Host        `yaml:"hosts"`
	Keys         map[string]pinfix.SigningKeys `yaml:"keys"`
	Agents       *RepairAgents                 `yaml:"agents"`
}

// RepairAgents says where coding agents repair updates that fail their checks
// or that a reviewer objects to. They run in the job service of reviews.jobs.
type RepairAgents struct {
	Repositories []string             `yaml:"repositories"`
	Agent        string               `yaml:"agent"`
	TimeLimit    *strictyaml.Duration `yaml:"time_limit"`
	AtOnce       *int                 `yaml:"at_once"`
}

// FixCredentials are a second GitHub credential, which can write. They are
// used for nothing but the branches and pull requests of fixes.
type FixCredentials struct {
	TokenFile     string         `yaml:"token_file"`
	App           *App           `yaml:"app"`
	TokenEndpoint *TokenEndpoint `yaml:"token_endpoint"`
}

// FixAPIURL is where fixes are written: fixes.api_url, or else github.api_url.
func (c *Config) FixAPIURL() string {
	if c.Fixes.APIURL != "" {
		return c.Fixes.APIURL
	}
	return c.GitHub.APIURL
}

// FixingRepositories lists where peephole opens fixes, and nothing if it does not.
func (c *Config) FixingRepositories() []string {
	if !c.Fixes.Enabled {
		return nil
	}
	return c.Fixes.Repositories
}

// RepairingRepositories lists where coding agents repair updates.
func (c *Config) RepairingRepositories() []string {
	if !c.Fixes.Enabled || c.Fixes.Agents == nil {
		return nil
	}
	return c.Fixes.Agents.Repositories
}

func (f *Fixes) applyDefaults() {
	if f.BranchPrefix == "" {
		f.BranchPrefix = DefaultBranchPrefix
	}
	if f.Agents != nil {
		f.Agents.Agent = cmp.Or(f.Agents.Agent, defaultJobAgent)
		fillIn(&f.Agents.TimeLimit, strictyaml.Duration(defaultRepairTimeLimit))
		fillIn(&f.Agents.AtOnce, 1)
	}
}

func (f Fixes) problems(watched map[string]bool) []string {
	var found []string
	require := func(valid bool, format string, values ...any) {
		if !valid {
			found = append(found, fmt.Sprintf(format, values...))
		}
	}
	require(github.ValidBranchPrefix(f.BranchPrefix), "fixes.branch_prefix %q must be letters, digits, dots, dashes and underscores, ending in /", f.BranchPrefix)
	require(!slices.ContainsFunc(botBranchPrefixes, func(bot string) bool {
		return strings.HasPrefix(strings.ToLower(f.BranchPrefix), bot) || strings.HasPrefix(bot, strings.ToLower(f.BranchPrefix))
	}), "fixes.branch_prefix %q overlaps the branches of an update bot", f.BranchPrefix)
	require(f.APIURL == "" || validURL(f.APIURL), "fixes.api_url must be an http or https URL")
	seen := map[string]bool{}
	for _, repository := range f.Repositories {
		name := strings.ToLower(repository)
		require(watched[name], "fixes.repositories: %q is not listed in repositories", repository)
		require(!seen[name], "fixes.repositories: %q is listed twice", repository)
		seen[name] = true
	}
	found = append(found, f.agentProblems(seen)...)
	found = append(found, f.hostProblems()...)
	found = append(found, f.keyProblems()...)
	found = append(found, f.pinProblems(seen)...)
	credentials := f.GitHub
	configured := len(slices.DeleteFunc([]bool{credentials.TokenFile != "", credentials.App != nil, credentials.TokenEndpoint != nil}, func(set bool) bool { return !set }))
	require(configured <= 1, "fixes.github needs at most one of token_file, app and token_endpoint")
	require(credentials.App == nil || credentials.App.ID != "" && credentials.App.PrivateKeyFile != "", "fixes.github.app needs app_id and private_key_file")
	require(credentials.TokenEndpoint == nil || validURL(credentials.TokenEndpoint.URL) && credentials.TokenEndpoint.BearerFile != "", "fixes.github.token_endpoint needs url and bearer_file")
	if f.Enabled {
		require(len(f.Repositories) > 0, "fixes.enabled needs fixes.repositories")
		require(configured == 1, "fixes.enabled needs fixes.github, a credential of its own that can write")
	}
	return found
}

func (f Fixes) agentProblems(fixing map[string]bool) []string {
	if f.Agents == nil {
		return nil
	}
	var found []string
	if len(f.Agents.Repositories) == 0 {
		found = append(found, "fixes.agents needs repositories")
	}
	for _, repository := range f.Agents.Repositories {
		if !fixing[strings.ToLower(repository)] {
			found = append(found, fmt.Sprintf("fixes.agents: %q is not listed in fixes.repositories", repository))
		}
	}
	if limit := time.Duration(*f.Agents.TimeLimit); limit < time.Minute || limit > maxRepairTimeLimit {
		found = append(found, fmt.Sprintf("fixes.agents.time_limit must be between 1m and %s", maxRepairTimeLimit))
	}
	if *f.Agents.AtOnce < 1 {
		found = append(found, "fixes.agents.at_once must be at least 1")
	}
	return found
}

func (f Fixes) hostProblems() []string {
	var found []string
	for _, host := range slices.Sorted(maps.Keys(f.Hosts)) {
		if !pinfix.ValidHost(host) {
			found = append(found, fmt.Sprintf("fixes.hosts: %q must be a host name in lowercase, without a port, other than github.com", host))
		}
		if err := f.Hosts[host].Validate(); err != nil {
			found = append(found, fmt.Sprintf("fixes.hosts: %s: %v", host, err))
		}
	}
	return found
}

func (f Fixes) keyProblems() []string {
	var found []string
	seen := map[string]bool{}
	for _, repository := range slices.Sorted(maps.Keys(f.Keys)) {
		if !github.ValidRepository(repository) {
			found = append(found, fmt.Sprintf("fixes.keys: %q must be <owner>/<name>", repository))
		}
		if seen[strings.ToLower(repository)] {
			found = append(found, fmt.Sprintf("fixes.keys: %q is listed twice", repository))
		}
		seen[strings.ToLower(repository)] = true
		if err := f.Keys[repository].Validate(); err != nil {
			found = append(found, fmt.Sprintf("fixes.keys: %s: %v", repository, err))
		}
	}
	return found
}

func (f Fixes) pinProblems(fixing map[string]bool) []string {
	var found []string
	claimed := map[string]bool{}
	for _, repository := range slices.Sorted(maps.Keys(f.Pins)) {
		if !fixing[strings.ToLower(repository)] {
			found = append(found, fmt.Sprintf("fixes.pins: %q is not listed in fixes.repositories", repository))
		}
		for index, rule := range f.Pins[repository] {
			if err := rule.Validate(); err != nil {
				found = append(found, fmt.Sprintf("fixes.pins: %s: entry %d: %v", repository, index+1, err))
				continue
			}
			for _, host := range rule.Hosts() {
				if _, listed := f.Hosts[host]; !listed {
					found = append(found, fmt.Sprintf("fixes.pins: %s: entry %d: %s is not listed in fixes.hosts", repository, index+1, host))
				}
			}
			for _, key := range append([]string{rule.Version}, slices.Collect(maps.Keys(rule.Checksums))...) {
				name := strings.ToLower(repository) + " " + rule.File + " " + key
				if claimed[name] {
					found = append(found, fmt.Sprintf("fixes.pins: %s: entry %d: %s %s is named twice", repository, index+1, rule.File, key))
				}
				claimed[name] = true
			}
		}
	}
	return found
}
