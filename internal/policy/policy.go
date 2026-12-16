// Package policy decides whether an update may merge. Checks that protect the
// approval itself are compiled in; the policy file can add to them and cannot
// remove any.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/pathglob"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	supportedVersion = 1
	minimumSoak      = 24 * time.Hour
	versionPrefix    = "sha256:"
)

// ErrInvalid wraps every problem found in a policy file.
var ErrInvalid = errors.New("invalid policy")

// ErrUnprotected means the installation has not named what must always need a person.
var ErrUnprotected = errors.New("shadow mode cannot end until protected is complete")

// Policy is a parsed policy file.
type Policy struct {
	Version        int                        `yaml:"version"`
	UpdateBot      Bot                        `yaml:"update_bot"`
	RequiredChecks map[string][]RequiredCheck `yaml:"required_checks"`
	NeverApprove   []string                   `yaml:"never_approve_paths"`
	Protected      Protected                  `yaml:"protected"`
	SecuritySoak   *SecuritySoak              `yaml:"security_soak"`
	Advisories     Advisories                 `yaml:"advisories"`
	Rules          []Rule                     `yaml:"rules"`

	digest string
}

// Bot is the only account whose pull requests qualify. ID is compared; Login is for people.
type Bot struct {
	ID    int64  `yaml:"id"`
	Login string `yaml:"login"`
}

// RequiredCheck must have passed and must have been reported by the App with
// this ID. With Paths, it is required only when one of them changed.
type RequiredCheck struct {
	Name  string   `yaml:"name"`
	AppID int64    `yaml:"app_id"`
	Paths []string `yaml:"paths"`
}

// Protected names what always needs a person in this installation.
type Protected struct {
	Peephole Component `yaml:"peephole"`
	Merger   Component `yaml:"merger"`
	Reviewer Component `yaml:"reviewer"`
}

// Component is a set of packages and the paths of its configuration.
type Component struct {
	Packages []string `yaml:"packages"`
	Paths    []string `yaml:"paths"`
}

// SecuritySoak replaces a rule's soak for a package in which the update fixes
// an advisory of one of these severities.
type SecuritySoak struct {
	Severities []facts.Severity     `yaml:"severities"`
	Soak       *strictyaml.Duration `yaml:"soak"`
}

// Rule allows updates. Everything in it must match.
type Rule struct {
	Name         string               `yaml:"name"`
	Repositories []string             `yaml:"repositories"`
	Datasources  []facts.Datasource   `yaml:"datasources"`
	Packages     []string             `yaml:"packages"`
	Paths        []string             `yaml:"paths"`
	Kinds        []version.Kind       `yaml:"kinds"`
	Soak         *strictyaml.Duration `yaml:"soak"`
}

// Parse reads a policy file and refuses anything missing, unknown or unsafe.
func Parse(data []byte) (*Policy, error) {
	var parsed Policy
	if err := strictyaml.Decode(data, &parsed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	parsed.Advisories.applyDefaults()
	if problems := parsed.problems(); len(problems) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(problems, "; "))
	}
	sum := sha256.Sum256(data)
	parsed.digest = versionPrefix + hex.EncodeToString(sum[:])
	return &parsed, nil
}

// Digest identifies the exact policy text a decision was made with.
func (p *Policy) Digest() string {
	return p.digest
}

// ReadyToApprove returns ErrUnprotected, naming the gaps, until every
// protected component is listed. Nothing may leave shadow mode before it
// returns nil.
func (p *Policy) ReadyToApprove() error {
	var missing []string
	for _, component := range p.Protected.components() {
		if len(component.Packages) == 0 {
			missing = append(missing, component.name+".packages")
		}
		if len(component.Paths) == 0 {
			missing = append(missing, component.name+".paths")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing %s", ErrUnprotected, strings.Join(missing, ", "))
	}
	return nil
}

type namedComponent struct {
	Component
	name string
}

func (p Protected) components() []namedComponent {
	return []namedComponent{
		{Component: p.Peephole, name: "protected.peephole"},
		{Component: p.Merger, name: "protected.merger"},
		{Component: p.Reviewer, name: "protected.reviewer"},
	}
}

type problemList []string

func (l *problemList) add(format string, values ...any) {
	*l = append(*l, fmt.Sprintf(format, values...))
}

func (l *problemList) patterns(field string, patterns []string) {
	for _, pattern := range patterns {
		if err := pathglob.Validate(pattern); err != nil {
			l.add("%s: %v", field, err)
		}
	}
}

func (p *Policy) problems() []string {
	var found problemList
	if p.Version != supportedVersion {
		found.add("version must be %d", supportedVersion)
	}
	if p.UpdateBot.ID <= 0 || p.UpdateBot.Login == "" {
		found.add("update_bot needs id and login")
	}
	seen := map[string]bool{}
	for repository, checks := range p.RequiredChecks {
		if seen[strings.ToLower(repository)] {
			found.add("required_checks: %s is listed twice in different case", strings.ToLower(repository))
		}
		seen[strings.ToLower(repository)] = true
		if !github.ValidRepository(repository) {
			found.add("required_checks: %q is not owner/name", repository)
		}
		for _, check := range checks {
			if check.Name == "" || check.AppID <= 0 {
				found.add("required_checks of %s: each check needs name and app_id", repository)
			}
			found.patterns("required_checks of "+repository, check.Paths)
		}
	}
	found.patterns("never_approve_paths", p.NeverApprove)
	for _, component := range p.Protected.components() {
		found.patterns(component.name+".packages", component.Packages)
		found.patterns(component.name+".paths", component.Paths)
	}
	if p.SecuritySoak != nil {
		p.SecuritySoak.problems(&found)
	}
	p.Advisories.problems(&found)
	names := map[string]bool{}
	for index, rule := range p.Rules {
		if rule.Name == "" || names[rule.Name] {
			found.add("rule %d needs a unique name", index+1)
		}
		names[rule.Name] = true
		rule.problems(&found)
	}
	slices.Sort(found)
	return found
}

func (s *SecuritySoak) problems(found *problemList) {
	if len(s.Severities) == 0 || s.Soak == nil || *s.Soak < 0 {
		found.add("security_soak needs severities and soak")
	}
	for _, severity := range s.Severities {
		if !slices.Contains([]facts.Severity{facts.Critical, facts.High, facts.Moderate, facts.Low}, severity) {
			found.add("security_soak: unknown severity %q", severity)
		}
	}
}

func (r Rule) problems(found *problemList) {
	field := fmt.Sprintf("rule %q", r.Name)
	if len(r.Datasources) == 0 || len(r.Packages) == 0 || len(r.Paths) == 0 || len(r.Kinds) == 0 {
		found.add("%s needs datasources, packages, paths and kinds", field)
	}
	if r.Soak == nil || time.Duration(*r.Soak) < minimumSoak {
		found.add("%s needs a soak of at least %s", field, minimumSoak)
	}
	for _, repository := range r.Repositories {
		if !github.ValidRepository(repository) {
			found.add("%s: %q is not owner/name", field, repository)
		}
	}
	for _, datasource := range r.Datasources {
		if !slices.Contains([]facts.Datasource{facts.Container, facts.GitHub, facts.Go, facts.Helm, facts.NPM, facts.PyPI, facts.Crates}, datasource) {
			found.add("%s: unknown datasource %q", field, datasource)
		}
	}
	for _, kind := range r.Kinds {
		if !slices.Contains([]version.Kind{version.Digest, version.Patch, version.Minor, version.Major}, kind) {
			found.add("%s: unknown kind %q", field, kind)
		}
	}
	found.patterns(field+" packages", r.Packages)
	found.patterns(field+" paths", r.Paths)
}

func (r Rule) allows(repository string, update facts.Update) bool {
	covered := !slices.ContainsFunc(update.Files, func(file string) bool { return !pathglob.MatchAny(r.Paths, file) })
	inRepository := len(r.Repositories) == 0 || slices.ContainsFunc(r.Repositories, func(name string) bool { return strings.EqualFold(name, repository) })
	return inRepository && covered && slices.Contains(r.Datasources, update.Datasource) && slices.Contains(r.Kinds, update.Kind) &&
		matchesPackage(r.Packages, update)
}

// matchesPackage compares canonical names, so that every spelling of a package is the same package.
func matchesPackage(patterns []string, update facts.Update) bool {
	name := update.Datasource.Canonical(update.Package)
	return slices.ContainsFunc(patterns, func(pattern string) bool { return pathglob.Match(update.Datasource.Canonical(pattern), name) })
}

func (p *Policy) ruleFor(repository string, update facts.Update) (Rule, bool) {
	for _, rule := range p.Rules {
		if rule.allows(repository, update) {
			return rule, true
		}
	}
	return Rule{}, false
}

func (p *Policy) requiredChecks(repository string) []RequiredCheck {
	for name, checks := range p.RequiredChecks {
		if strings.EqualFold(name, repository) {
			return checks
		}
	}
	return nil
}
