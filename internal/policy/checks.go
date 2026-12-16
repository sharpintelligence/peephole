package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/pathglob"
	"github.com/sharpintelligence/peephole/internal/version"
)

// Code names a compiled reason to refuse. Codes are stable: the decision log and reports use them.
type Code string

// Codes of the compiled checks.
const (
	IncompleteData      Code = "incomplete-data"
	NotOpen             Code = "not-open"
	MergeConflict       Code = "merge-conflict"
	ForeignAuthor       Code = "foreign-author"
	ForeignRepository   Code = "foreign-repository"
	UnexpectedBase      Code = "unexpected-base"
	ForeignPush         Code = "foreign-push"
	PushHistoryBehind   Code = "push-history-behind"
	UnverifiedCommit    Code = "unverified-commit"
	WorkflowChange      Code = "workflow-change"
	SecretChange        Code = "secret-change"
	ProtectedPath       Code = "protected-path"
	ProtectedPackage    Code = "protected-package"
	PackageFile         Code = "package-file"
	UnexpectedChange    Code = "unexpected-change"
	NoUpdate            Code = "no-update"
	TitleMismatch       Code = "title-mismatch"
	UnknownKind         Code = "unknown-kind"
	NotAllowed          Code = "not-allowed"
	ChecksUnconfigured  Code = "checks-unconfigured"
	CheckMissing        Code = "check-missing"
	CheckPending        Code = "check-pending"
	CheckFailed         Code = "check-failed"
	RegistryUnreachable Code = "registry-unreachable"
	ReleaseMissing      Code = "release-missing"
	ReleaseWithdrawn    Code = "release-withdrawn"
	ReleaseSuperseded   Code = "release-superseded"
	ContentMismatch     Code = "content-mismatch"
	ContentUnverified   Code = "content-unverified"
	Soaking             Code = "soaking"
	AdvisoriesUnscanned Code = "advisories-unscanned"
	AdvisoryIntroduced  Code = "advisory-introduced"
)

// Codes of the checks on a reviewer's verdict.
const (
	VerdictMissing   Code = "verdict-missing"
	VerdictStale     Code = "verdict-stale"
	VerdictMalformed Code = "verdict-malformed"
	VerdictExpired   Code = "verdict-expired"
	VerdictHolds     Code = "verdict-holds"
)

type examination struct {
	policy   *Policy
	snapshot facts.Snapshot
	now      time.Time
}

type compiledCheck struct {
	code    Code
	outcome Outcome
	find    func(examination) []string
}

var compiledChecks = []compiledCheck{
	{IncompleteData, Hold, examination.incomplete},
	{NotOpen, Hold, examination.notOpen},
	{MergeConflict, Hold, examination.conflict},
	{ForeignAuthor, NeedsPerson, examination.foreignAuthor},
	{ForeignRepository, NeedsPerson, examination.foreignRepository},
	{UnexpectedBase, NeedsPerson, examination.unexpectedBase},
	{ForeignPush, NeedsPerson, examination.foreignPush},
	{PushHistoryBehind, Hold, examination.pushHistoryBehind},
	{UnverifiedCommit, NeedsPerson, examination.unverifiedCommit},
	{WorkflowChange, NeedsPerson, examination.workflowChange},
	{SecretChange, NeedsPerson, examination.secretChange},
	{ProtectedPath, NeedsPerson, examination.protectedPath},
	{ProtectedPackage, NeedsPerson, examination.protectedPackage},
	{PackageFile, NeedsPerson, examination.packageFile},
	{UnexpectedChange, NeedsPerson, examination.unexpectedChange},
	{NoUpdate, NeedsPerson, examination.noUpdate},
	{TitleMismatch, NeedsPerson, examination.titleMismatch},
	{UnknownKind, NeedsPerson, examination.unknownKind},
	{NotAllowed, NeedsPerson, examination.notAllowed},
	{ChecksUnconfigured, Hold, examination.checksUnconfigured},
	{CheckMissing, Hold, examination.checkMissing},
	{CheckPending, Hold, checksIn(facts.CheckPending)},
	{CheckFailed, Hold, checksIn(facts.CheckFailed)},
	{RegistryUnreachable, Hold, releasesThat(unreachable)},
	{ReleaseMissing, Hold, releasesThat(missing)},
	{ReleaseWithdrawn, Hold, releasesThat(withdrawn)},
	{ReleaseSuperseded, Hold, releasesThat(superseded)},
	{ContentMismatch, NeedsPerson, releasesThat(contentDiffers)},
	{ContentUnverified, NeedsPerson, releasesThat(contentUnverified)},
	{Soaking, Hold, examination.soaking},
	{AdvisoriesUnscanned, Hold, examination.advisoriesUnscanned},
	{AdvisoryIntroduced, Hold, examination.advisoryIntroduced},
}

var (
	workflowPaths = []string{
		".github/**", "**/.github/workflows/**", "**/.github/actions/**", "**/action.yml", "**/action.yaml",
		".gitlab-ci.yml", ".gitlab/**", ".forgejo/**", ".gitea/**", ".circleci/**", ".buildkite/**", ".tekton/**", ".woodpecker/**",
		".woodpecker.yml", ".drone.yml", ".travis.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", "**/jenkinsfile",
	}
	secretPaths = []string{
		"**/*.sops.*", "**/*.sops", "**/.sops.yaml", "**/.sops.yml", "**/*.enc", "**/*.enc.*", "**/*.encrypted", "**/*.age", "**/*.gpg",
		"**/*.asc", "**/*.pem", "**/*.key", "**/*sealedsecret*", "**/*sealed-secret*", "**/*vault.yml", "**/*vault.yaml", "**/.env", "**/.env.*",
	}
	// packageFiles name what package managers read. Every other file that is
	// not YAML or a Dockerfile needs a person as well; this list gives these
	// a clear reason and covers those that are YAML.
	packageFiles = []string{
		"**/package.json", "**/package-lock.json", "**/npm-shrinkwrap.json", "**/pnpm-lock.yaml", "**/pnpm-workspace.yaml", "**/.pnpmfile.cjs", "**/yarn.lock", "**/.yarnrc*",
		"**/bun.lock*", "**/deno.json*", "**/deno.lock", "**/go.mod", "**/go.sum", "**/go.work", "**/go.work.sum", "**/cargo.toml", "**/cargo.lock",
		"**/pyproject.toml", "**/uv.lock", "**/poetry.lock", "**/pdm.lock", "**/pipfile", "**/pipfile.lock", "**/*requirements*.txt", "**/*requirements*.in", "**/requirements/**",
		"**/*constraints*.txt", "**/setup.py", "**/setup.cfg", "**/environment.yml", "**/environment.yaml", "**/conda*.yml", "**/conda*.yaml", "**/pixi.toml", "**/pixi.lock", "**/meta.yaml",
		"**/gemfile", "**/gemfile.lock", "**/*.gemspec", "**/composer.json", "**/composer.lock", "**/pom.xml", "**/*.gradle", "**/*.gradle.kts", "**/*.versions.toml", "**/gradle.lockfile",
		"**/gradle-wrapper.properties", "**/*.csproj", "**/*.fsproj", "**/packages.config", "**/packages.lock.json", "**/directory.packages.props", "**/mix.exs", "**/mix.lock",
		"**/pubspec.yaml", "**/pubspec.lock", "**/package.swift", "**/package.resolved", "**/podfile", "**/podfile.lock", "**/cabal.project*", "**/stack.yaml.lock",
		"**/galaxy.yml", "**/galaxy.yaml", "**/requirements.yml", "**/requirements.yaml", "**/.pre-commit-config.yaml", "**/prek.toml", "**/mise.toml", "**/.mise.toml", "**/mise.lock", "**/.tool-versions",
		"**/flake.nix", "**/flake.lock", "**/.terraform.lock.hcl", "**/*.tf", "**/*.tofu", "**/conanfile*", "**/vcpkg.json",
	}
	protectedPackages = []string{
		"**/sharpintelligence/peephole", "sharpintelligence/peephole", "**/sharpintelligence/doorstep", "sharpintelligence/doorstep",
	}
)

func one(failed bool, format string, values ...any) []string {
	if !failed {
		return nil
	}
	return []string{fmt.Sprintf(format, values...)}
}

func matchingPaths(names, patterns []string) []string {
	lowered := make([]string, len(patterns))
	for index, pattern := range patterns {
		lowered[index] = strings.ToLower(pattern)
	}
	var matches []string
	for _, name := range names {
		if pathglob.MatchAny(lowered, strings.ToLower(name)) {
			matches = append(matches, name)
		}
	}
	return matches
}

func (e examination) incomplete() []string {
	return e.snapshot.Incomplete
}

func (e examination) notOpen() []string {
	return one(!e.snapshot.Open || e.snapshot.Draft, "the pull request is closed or a draft")
}

func (e examination) conflict() []string {
	if e.snapshot.Mergeable == nil {
		return []string{"GitHub has not yet worked out whether the branch merges cleanly"}
	}
	return one(!*e.snapshot.Mergeable, "the branch conflicts with its base")
}

func (e examination) isBot(id int64) bool {
	return id != 0 && id == e.policy.UpdateBot.ID
}

func (e examination) foreignAuthor() []string {
	return one(!e.isBot(e.snapshot.Author.ID), "opened by %s, not by %s", e.snapshot.Author.Login, e.policy.UpdateBot.Login)
}

func (e examination) foreignRepository() []string {
	return one(!strings.EqualFold(e.snapshot.HeadRepository, e.snapshot.Subject.Repository), "the branch is in %s", e.snapshot.HeadRepository)
}

func (e examination) unexpectedBase() []string {
	base := e.snapshot.Subject.BaseBranch
	return one(base == "" || base != e.snapshot.DefaultBranch, "merges into %s, not into %s", base, e.snapshot.DefaultBranch)
}

func (e examination) foreignPush() []string {
	var found []string
	for _, push := range e.snapshot.Pushes {
		if !e.isBot(push.Actor.ID) {
			found = append(found, fmt.Sprintf("%s changed the branch at %s", push.Actor.Login, push.At.UTC().Format(time.RFC3339)))
		}
	}
	return found
}

func (e examination) pushHistoryBehind() []string {
	return one(len(e.snapshot.Pushes) == 0 || e.snapshot.Pushes[0].After != e.snapshot.Subject.HeadSHA, "GitHub's push history does not end at this commit")
}

func (e examination) unverifiedCommit() []string {
	var found []string
	for _, commit := range e.snapshot.Commits {
		if !commit.Verified || commit.Origin == facts.OriginNone || !e.isBot(commit.Author) {
			found = append(found, fmt.Sprintf("commit %s is not verifiably from %s", commit.SHA, e.policy.UpdateBot.Login))
		}
	}
	if len(e.snapshot.Commits) == 0 {
		found = append(found, "no commit is known")
	}
	return found
}

func (e examination) workflowChange() []string {
	return matchingPaths(e.snapshot.Files, workflowPaths)
}

func (e examination) secretChange() []string {
	found := matchingPaths(e.snapshot.Files, secretPaths)
	for _, file := range e.snapshot.SecretFiles {
		if !slices.Contains(found, file) {
			found = append(found, file)
		}
	}
	return found
}

func (e examination) protectedPath() []string {
	patterns := slices.Clone(e.policy.NeverApprove)
	for _, component := range e.policy.Protected.components() {
		patterns = append(patterns, component.Paths...)
	}
	return matchingPaths(e.snapshot.Files, patterns)
}

func (e examination) protectedPackage() []string {
	patterns := slices.Clone(protectedPackages)
	for _, component := range e.policy.Protected.components() {
		patterns = append(patterns, component.Packages...)
	}
	var found []string
	for _, update := range e.snapshot.Updates {
		if matchesPackage(patterns, update) || len(matchingPaths([]string{update.Package}, patterns)) > 0 {
			found = append(found, update.Package)
		}
	}
	return found
}

func (e examination) packageFile() []string {
	return matchingPaths(e.snapshot.Files, packageFiles)
}

func (e examination) unexpectedChange() []string {
	var found []string
	for _, changed := range e.snapshot.Unexpected {
		found = append(found, changed.Path+": "+changed.Text)
	}
	return found
}

func (e examination) noUpdate() []string {
	return one(len(e.snapshot.Updates) == 0, "no image or chart update was recognised")
}

func (e examination) titleMismatch() []string {
	return one(e.snapshot.TitleMismatch != "", "%s", e.snapshot.TitleMismatch)
}

func (e examination) unknownKind() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if update.Kind == version.Unknown || update.Kind == "" {
			found = append(found, fmt.Sprintf("%s is not provably newer than %s", describe(update), orNone(update.OldVersion)))
		}
	}
	return found
}

func (e examination) notAllowed() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if _, allowed := e.policy.ruleFor(e.snapshot.Subject.Repository, update); !allowed {
			found = append(found, fmt.Sprintf("no rule allows %s in %s", describe(update), strings.Join(update.Files, ", ")))
		}
	}
	return found
}

func (e examination) applicableChecks() []RequiredCheck {
	return slices.DeleteFunc(slices.Clone(e.policy.requiredChecks(e.snapshot.Subject.Repository)), func(required RequiredCheck) bool {
		return len(required.Paths) > 0 && !slices.ContainsFunc(e.snapshot.Files, func(file string) bool { return pathglob.MatchAny(required.Paths, file) })
	})
}

func (e examination) checksUnconfigured() []string {
	return one(len(e.applicableChecks()) == 0, "the policy names no required check for what this change touches")
}

func (e examination) checkMissing() []string {
	var found []string
	if !slices.ContainsFunc(e.snapshot.Checks, func(check facts.Check) bool { return check.State == facts.CheckPassed }) {
		found = append(found, "no check has passed for this commit")
	}
	for _, required := range e.applicableChecks() {
		passed := slices.ContainsFunc(e.snapshot.Checks, func(check facts.Check) bool {
			return check.Name == required.Name && check.AppID == required.AppID && check.State == facts.CheckPassed
		})
		if !passed {
			found = append(found, fmt.Sprintf("%s has not passed, or was not reported by App %d", required.Name, required.AppID))
		}
	}
	return found
}

func checksIn(state facts.CheckState) func(examination) []string {
	return func(e examination) []string {
		var found []string
		for _, check := range e.snapshot.Checks {
			if check.State == state {
				found = append(found, check.Name)
			}
		}
		return found
	}
}

type releaseProblem func(facts.Release) (detail string, found bool)

func unreachable(release facts.Release) (string, bool) {
	return "the registry did not answer", release.Availability == facts.Unreachable || release.Availability == ""
}

func missing(release facts.Release) (string, bool) {
	return "the registry does not have this version", release.Availability == facts.Missing
}

func withdrawn(release facts.Release) (string, bool) {
	return release.Withdrawn, release.Withdrawn != ""
}

func superseded(release facts.Release) (string, bool) {
	return release.SupersededBy + " followed within days", release.SupersededBy != ""
}

func contentDiffers(release facts.Release) (string, bool) {
	return "the pinned content is not what the registry serves for this version", release.Content == facts.ContentDiffers
}

func contentUnverified(release facts.Release) (string, bool) {
	answered := release.Availability == facts.Available || release.Availability == facts.Unsupported
	return "nothing to compare the pinned content with", answered && release.Content != facts.ContentMatches && release.Content != facts.ContentDiffers
}

func releasesThat(problem releaseProblem) func(examination) []string {
	return func(e examination) []string {
		var found []string
		for _, update := range e.snapshot.Updates {
			if detail, bad := problem(update.Release); bad {
				found = append(found, describe(update)+": "+detail)
			}
		}
		return found
	}
}

func (e examination) soaking() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		start, started := update.Release.SoakStart()
		if !started {
			found = append(found, describe(update)+": starts when the registry serves this content")
			continue
		}
		if end := start.Add(e.soakFor(update)); e.now.Before(end) {
			found = append(found, fmt.Sprintf("%s until %s", describe(update), end.UTC().Format(time.RFC3339)))
		}
	}
	return found
}

func (e examination) soakFor(update facts.Update) time.Duration {
	if e.fixesNamedSeverity(update) {
		return time.Duration(*e.policy.SecuritySoak.Soak)
	}
	if rule, allowed := e.policy.ruleFor(e.snapshot.Subject.Repository, update); allowed {
		return time.Duration(*rule.Soak)
	}
	longest := minimumSoak
	for _, rule := range e.policy.Rules {
		longest = max(longest, time.Duration(*rule.Soak))
	}
	return longest
}

func (e examination) fixesNamedSeverity(update facts.Update) bool {
	if e.policy.SecuritySoak == nil || e.snapshot.Advisories == nil {
		return false
	}
	return slices.ContainsFunc(e.snapshot.Advisories.Fixed, func(advisory facts.Advisory) bool {
		return update.Datasource.SamePackage(advisory.Package, update.Package) && slices.Contains(e.policy.SecuritySoak.Severities, advisory.Severity)
	})
}

func (e examination) advisoriesUnscanned() []string {
	return one(e.snapshot.Advisories == nil, "no advisory scan covers this update")
}

func (e examination) advisoryIntroduced() []string {
	if e.snapshot.Advisories == nil {
		return nil
	}
	var found []string
	for _, advisory := range e.snapshot.Advisories.Introduced {
		found = append(found, fmt.Sprintf("%s (%s) in %s", advisory.ID, advisory.Severity, advisory.Package))
	}
	return found
}

func orNone(text string) string {
	if text == "" {
		return "nothing"
	}
	return text
}

func describe(update facts.Update) string {
	text := update.Package
	if update.NewVersion != "" {
		text += " " + update.NewVersion
	}
	if update.NewDigest != "" && update.Kind == version.Digest {
		text += "@" + update.NewDigest
	}
	return text
}
