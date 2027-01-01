// Package policy decides whether an update may merge. What can be approved is
// compiled in as a list of what the checks can judge. The policy file can
// narrow it and cannot widen it.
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
	longestBotWait   = 60 * 24 * time.Hour
	versionPrefix    = "sha256:"
)

// ErrInvalid wraps every problem found in a policy file.
var ErrInvalid = errors.New("invalid policy")

// Policy is a parsed policy file.
type Policy struct {
	Version        int                        `yaml:"version"`
	UpdateBot      *Bot                       `yaml:"update_bot"`
	UpdateBots     []Bot                      `yaml:"update_bots"`
	RequiredChecks map[string][]RequiredCheck `yaml:"required_checks"`
	Ignored        []IgnoredStatus            `yaml:"ignored_statuses"`
	NeverPaths     []string                   `yaml:"never_approve_paths"`
	NeverPackages  []string                   `yaml:"never_approve_packages"`
	Advisories     Advisories                 `yaml:"advisories"`
	Rules          []Rule                     `yaml:"rules"`
	UnbuiltPass    []string                   `yaml:"unbuilt_modules_need_no_rule"`
	AgentsJudge    []JudgedRepository         `yaml:"reviewers_judge_unread_changes"`
	MovingTags     []string                   `yaml:"two_number_tags_move"`
	BotWaits       *strictyaml.Duration       `yaml:"update_bot_waits"`
	ReleaseSources []ReleaseSource            `yaml:"release_sources"`
	ToolInputs     []ToolInput                `yaml:"tool_inputs"`
	MiseTools      []MiseTool                 `yaml:"mise_tools"`
	DockerfileArgs []DockerfileArg            `yaml:"dockerfile_args"`
	ModuleSources  []ModuleSource             `yaml:"module_sources"`
	PackageSources []PackageSource            `yaml:"package_sources"`

	digest string
}

// Bot is an account whose pull requests qualify. ID is compared; Login is for people.
type Bot struct {
	ID    int64  `yaml:"id"`
	Login string `yaml:"login"`
}

// IgnoredStatus is a commit status that does not hold a pull request while it
// is pending, because it only repeats what peephole measures itself. It must
// have exactly this context and have been set by this account. GitHub names
// the account that set a status, and an App appears as its bot account.
type IgnoredStatus struct {
	Context string `yaml:"context"`
	SetBy   Bot    `yaml:"set_by"`
}

// RequiredCheck must have passed and must have been reported by the App with
// this ID. With Paths, it is required only when one of them changed.
type RequiredCheck struct {
	Name  string   `yaml:"name"`
	AppID int64    `yaml:"app_id"`
	Paths []string `yaml:"paths"`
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

	// DeploysNothing says that no running program comes from the files the rule
	// covers, so that there is nothing to roll back.
	DeploysNothing bool `yaml:"deploys_nothing"`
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

// Bots lists the accounts whose pull requests qualify, each for its own only.
func (p *Policy) Bots() []Bot {
	if p.UpdateBot != nil {
		return []Bot{*p.UpdateBot}
	}
	return p.UpdateBots
}

// IsBot reports whether the account with this ID is one of Bots.
func (p *Policy) IsBot(id int64) bool {
	return slices.ContainsFunc(p.Bots(), func(bot Bot) bool { return bot.ID == id })
}

func (p *Policy) botProblems(found *problemList) {
	if (p.UpdateBot == nil) == (len(p.UpdateBots) == 0) {
		found.add("the policy needs either update_bot or update_bots")
	}
	seen := map[int64]bool{}
	for _, bot := range p.Bots() {
		if bot.ID <= 0 || bot.Login == "" {
			found.add("an update bot needs id and login")
		}
		if seen[bot.ID] {
			found.add("update_bots: %d is listed twice", bot.ID)
		}
		seen[bot.ID] = true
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
	p.botProblems(&found)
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
	p.ignoredStatusProblems(&found)
	found.patterns("never_approve_paths", p.NeverPaths)
	found.patterns("never_approve_packages", p.NeverPackages)
	found.patterns("two_number_tags_move", p.MovingTags)
	if p.BotWaits != nil && (time.Duration(*p.BotWaits) < 0 || time.Duration(*p.BotWaits) > longestBotWait) {
		found.add("update_bot_waits must be between 0 and %s", longestBotWait)
	}
	p.releaseSourceProblems(&found)
	p.toolProblems(&found)
	p.moduleSourceProblems(&found)
	p.packageSourceProblems(&found)
	p.Advisories.problems(&found)
	p.judgedProblems(&found)
	for _, repository := range p.UnbuiltPass {
		if !github.ValidRepository(repository) {
			found.add("unbuilt_modules_need_no_rule: %q is not owner/name", repository)
		}
	}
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
		if _, covered := approvable[datasource]; !covered {
			found.add("%s: datasource %q cannot be approved, only %s can", field, datasource, approvableNames())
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

func (r Rule) appliesTo(repository string) bool {
	return len(r.Repositories) == 0 || slices.ContainsFunc(r.Repositories, func(name string) bool { return strings.EqualFold(name, repository) })
}

func (r Rule) allows(repository string, update facts.Update) bool {
	covered := !slices.ContainsFunc(update.Files, func(file string) bool { return !pathglob.MatchAny(r.Paths, file) })
	return r.appliesTo(repository) && covered && slices.Contains(r.Datasources, update.Datasource) && slices.Contains(r.Kinds, update.Kind) &&
		matchesPackage(r.Packages, update)
}

// matchesPackage compares canonical names, so that every spelling of a package is the same package.
func matchesPackage(patterns []string, update facts.Update) bool {
	name := update.Datasource.Canonical(update.Package)
	return slices.ContainsFunc(patterns, func(pattern string) bool { return pathglob.Match(update.Datasource.Canonical(pattern), name) })
}

// Names reports whether a rule could allow updates from a datasource in a
// repository. If none does, nobody needs to be asked about its packages.
func (p *Policy) Names(repository string, datasource facts.Datasource) bool {
	return slices.ContainsFunc(p.Rules, func(rule Rule) bool {
		return rule.appliesTo(repository) && slices.Contains(rule.Datasources, datasource)
	})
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

func (p *Policy) ignoredStatusProblems(found *problemList) {
	required := map[string]bool{}
	for _, checks := range p.RequiredChecks {
		for _, check := range checks {
			required[check.Name] = true
		}
	}
	listed := map[string]bool{}
	for _, status := range p.Ignored {
		switch {
		case status.Context == "" || status.SetBy.ID <= 0 || status.SetBy.Login == "":
			found.add("ignored_statuses: each needs context and set_by with id and login")
		case required[status.Context]:
			found.add("ignored_statuses: %s is a required check and can never be ignored", status.Context)
		case listed[status.Context]:
			found.add("ignored_statuses: %s is listed twice", status.Context)
		}
		if strings.ContainsAny(status.Context, "*?[") {
			found.add("ignored_statuses: %s must be an exact context, not a pattern", status.Context)
		}
		listed[status.Context] = true
	}
}

// ignoredWhilePending returns the policy entry that lets a pending status
// pass: the exact context, set by the named account, which GitHub must have
// reported (an unknown account is 0 and never matches, as a listed account
// has a positive id). A required check never qualifies, because the policy
// refuses to list one.
func (p *Policy) ignoredWhilePending(check facts.Check) (IgnoredStatus, bool) {
	if check.State != facts.CheckPending {
		return IgnoredStatus{}, false
	}
	for _, status := range p.Ignored {
		if status.Context == check.Name && status.SetBy.ID == check.CreatorID {
			return status, true
		}
	}
	return IgnoredStatus{}, false
}
