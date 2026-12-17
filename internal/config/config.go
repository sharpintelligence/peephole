// Package config reads config.yaml: how peephole is wired to GitHub, its
// database and its policy file. It holds no secrets, only the files they are in.
package config

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/rendering"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

const (
	supportedVersion    = 1
	defaultListen       = ":8080"
	defaultAPIURL       = "https://api.github.com"
	defaultPollInterval = 5 * time.Minute
	minimumPollInterval = time.Minute
	maximumPollInterval = time.Hour
)

// ErrInvalid wraps every problem found in a configuration file.
var ErrInvalid = errors.New("invalid configuration")

// ErrModeUnsupported means this build cannot leave shadow mode.
var ErrModeUnsupported = errors.New("this build only supports mode: shadow")

// Mode says what peephole may do with its decisions.
type Mode string

// Modes. Approve is recognised so that asking for it fails with a clear reason.
const (
	Shadow  Mode = "shadow"
	Approve Mode = "approve"
)

// Config is a parsed configuration file.
type Config struct {
	Version      int                  `yaml:"version"`
	Mode         Mode                 `yaml:"mode"`
	Listen       string               `yaml:"listen"`
	PolicyFile   string               `yaml:"policy_file"`
	Repositories []string             `yaml:"repositories"`
	PollInterval *strictyaml.Duration `yaml:"poll_interval"`
	Comments     Comments             `yaml:"comments"`
	Database     Database             `yaml:"database"`
	GitHub       GitHub               `yaml:"github"`
	Reviews      Reviews              `yaml:"reviews"`
	Scan         *Scan                `yaml:"scan"`
	Go           Go                   `yaml:"go"`
	Rendering    *Rendering           `yaml:"rendering"`
}

// Rendering connects a render worker and says what it can render.
type Rendering struct {
	WorkerURL          string                      `yaml:"worker_url"`
	NotReversibleLabel string                      `yaml:"not_reversible_label"`
	Repositories       map[string][]rendering.Rule `yaml:"repositories"`
}

// Go lists module paths that no public service may be asked about.
type Go struct {
	PrivateModules []string `yaml:"private_modules"`
}

// Comments controls the comment on each pull request.
type Comments struct {
	Enabled bool `yaml:"enabled"`
}

// Database names the file that holds the Postgres URL.
type Database struct {
	URLFile string `yaml:"url_file"`
}

// GitHub selects the API and exactly one way to authenticate.
type GitHub struct {
	APIURL        string         `yaml:"api_url"`
	TokenFile     string         `yaml:"token_file"`
	App           *App           `yaml:"app"`
	TokenEndpoint *TokenEndpoint `yaml:"token_endpoint"`
}

// App authenticates as a GitHub App.
type App struct {
	ID             string `yaml:"app_id"`
	PrivateKeyFile string `yaml:"private_key_file"`
}

// TokenEndpoint gets short-lived tokens from another service.
type TokenEndpoint struct {
	URL        string `yaml:"url"`
	BearerFile string `yaml:"bearer_file"`
}

// Load reads the configuration at path and the policy it names. A relative
// policy_file is relative to the configuration file.
func Load(path string) (*Config, *policy.Policy, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	parsed, err := Parse(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	policyPath := parsed.PolicyFile
	if !filepath.IsAbs(policyPath) {
		policyPath = filepath.Join(filepath.Dir(path), policyPath)
	}
	rules, err := os.ReadFile(filepath.Clean(policyPath))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", policy.ErrInvalid, err)
	}
	parsedPolicy, err := policy.Parse(rules)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", policyPath, err)
	}
	if parsed.Mode != Shadow {
		return nil, nil, ErrModeUnsupported
	}
	return parsed, parsedPolicy, nil
}

// Parse reads a configuration file, fills in defaults and refuses anything missing or unknown.
func Parse(data []byte) (*Config, error) {
	var parsed Config
	if err := strictyaml.Decode(data, &parsed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	parsed.applyDefaults()
	if problems := parsed.problems(); len(problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(problems, "; "))
	}
	return &parsed, nil
}

// Interval is the time between two polls.
func (c *Config) Interval() time.Duration {
	return time.Duration(*c.PollInterval)
}

func (c *Config) applyDefaults() {
	if c.Mode == "" {
		c.Mode = Shadow
	}
	if c.Listen == "" {
		c.Listen = defaultListen
	}
	if c.PollInterval == nil {
		interval := strictyaml.Duration(defaultPollInterval)
		c.PollInterval = &interval
	}
	if c.GitHub.APIURL == "" {
		c.GitHub.APIURL = defaultAPIURL
	}
	c.Reviews.applyDefaults()
	c.Scan.applyDefaults()
}

func (c *Config) problems() []string {
	var found []string
	require := func(valid bool, format string, values ...any) {
		if !valid {
			found = append(found, fmt.Sprintf(format, values...))
		}
	}
	require(c.Version == supportedVersion, "version must be %d", supportedVersion)
	require(c.Mode == Shadow || c.Mode == Approve, "unknown mode %q", c.Mode)
	require(c.PolicyFile != "", "policy_file is required")
	require(c.Database.URLFile != "", "database.url_file is required")
	require(len(c.Repositories) > 0, "repositories is required")
	require(c.Interval() >= minimumPollInterval && c.Interval() <= maximumPollInterval, "poll_interval must be between %s and %s", minimumPollInterval, maximumPollInterval)
	seen := map[string]bool{}
	for _, repository := range c.Repositories {
		require(github.ValidRepository(repository), "repositories: %q is not owner/name", repository)
		require(!seen[strings.ToLower(repository)], "repositories: %q is listed twice", repository)
		seen[strings.ToLower(repository)] = true
	}
	for _, pattern := range c.Go.PrivateModules {
		err := gomodule.ValidatePattern(pattern)
		require(err == nil, "go.private_modules: %v", err)
	}
	return slices.Concat(found, c.GitHub.problems(), c.Reviews.problems(), c.Scan.problems(), c.Rendering.problems(seen))
}

func (r *Rendering) problems(watched map[string]bool) []string {
	if r == nil {
		return nil
	}
	var found []string
	if !validURL(r.WorkerURL) {
		found = append(found, "rendering.worker_url must be an http or https URL")
	}
	for _, repository := range slices.Sorted(maps.Keys(r.Repositories)) {
		if !watched[strings.ToLower(repository)] {
			found = append(found, fmt.Sprintf("rendering.repositories: %q is not listed in repositories", repository))
		}
		for index, rule := range r.Repositories[repository] {
			if err := rule.Validate(); err != nil {
				found = append(found, fmt.Sprintf("rendering.repositories: %s: entry %d: %v", repository, index+1, err))
			}
		}
	}
	return found
}

func (g GitHub) problems() []string {
	var found []string
	if !validURL(g.APIURL) {
		found = append(found, "github.api_url must be an http or https URL")
	}
	configured := []bool{g.TokenFile != "", g.App != nil, g.TokenEndpoint != nil}
	if count := len(slices.DeleteFunc(configured, func(set bool) bool { return !set })); count != 1 {
		found = append(found, "github needs exactly one of token_file, app and token_endpoint")
	}
	if g.App != nil && (g.App.ID == "" || g.App.PrivateKeyFile == "") {
		found = append(found, "github.app needs app_id and private_key_file")
	}
	if g.TokenEndpoint != nil && (!validURL(g.TokenEndpoint.URL) || g.TokenEndpoint.BearerFile == "") {
		found = append(found, "github.token_endpoint needs url and bearer_file")
	}
	return found
}

func validURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Host != "" && parsed.User == nil && (parsed.Scheme == "https" || parsed.Scheme == "http")
}
