package policy

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/pathglob"
	"github.com/sharpintelligence/peephole/internal/safetext"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	leftBehindValueLimit = 80
	lockProblemLimit     = 300
	maxLeftBehindLines   = 10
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
	RepairOutdated      Code = "repair-outdated"
	PushHistoryBehind   Code = "push-history-behind"
	UnverifiedCommit    Code = "unverified-commit"
	WorkflowChange      Code = "workflow-change"
	SecretChange        Code = "secret-change"
	NeverApprovePath    Code = "never-approve-path"
	NeverApprovePackage Code = "never-approve-package"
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
	ContentGone         Code = "content-gone"
	TagWentBack         Code = "tag-went-back"
	TagWasMissing       Code = "tag-was-missing"
	QuicklyReplaced     Code = "quickly-replaced"
	NewerRelease        Code = "newer-release"
	TagsUnlisted        Code = "tags-unlisted"
	Soaking             Code = "soaking"
	AdvisoriesUnscanned Code = "advisories-unscanned"
	ScanImpossible      Code = "scan-impossible"
	AdvisoryIntroduced  Code = "advisory-introduced"
	MoreVulnerable      Code = "more-vulnerable"
	PackagesUnjudged    Code = "packages-unjudged"
	ProgramMissing      Code = "program-missing"
	NotCovered          Code = "not-covered"
	PinLeftBehind       Code = "pin-left-behind"
	EvidenceMissing     Code = "evidence-missing"
	TagMoved            Code = "tag-moved"
	CommitNotOnBranch   Code = "commit-not-on-branch"
	OldVersionWrong     Code = "old-version-wrong"
	ActionUnreadable    Code = "action-unreadable"
	ActionDiffers       Code = "action-differs"
	RepositoryReplaced  Code = "repository-replaced"
)

// Codes of the checks on a reviewer's verdict, or on whether one is needed.
// InternalError stands for a decision that could not be worked out at all, and
// Recovering for an approval right after one. MergeRefused,
// MergeUnsettled and MergedBefore stand for what came of asking for the merge of
// this or of the same update. KeepsFailing stands for facts that could not be
// gathered for longer than FailuresPass.
const (
	VerdictMissing   Code = "verdict-missing"
	VerdictStale     Code = "verdict-stale"
	VerdictMalformed Code = "verdict-malformed"
	VerdictExpired   Code = "verdict-expired"
	VerdictHolds     Code = "verdict-holds"
	VerdictHighRisk  Code = "verdict-high-risk"
	ReviewImpossible Code = "review-impossible"
	BaseChanged      Code = "base-changed"
	SourceTagMoved   Code = "source-tag-moved"
	InternalError    Code = "internal-error"
	Recovering       Code = "recovering"
	MergeRefused     Code = "merge-refused"
	MergeUnsettled   Code = "merge-unsettled"
	MergedBefore     Code = "merged-before"
	KeepsFailing     Code = "keeps-failing"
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
	{RepairOutdated, Hold, examination.repairOutdated},
	{PushHistoryBehind, Hold, examination.pushHistoryBehind},
	{UnverifiedCommit, NeedsPerson, examination.unverifiedCommit},
	{WorkflowChange, NeedsPerson, examination.workflowChange},
	{SecretChange, NeedsPerson, examination.secretChange},
	{NeverApprovePath, NeedsPerson, examination.neverApprovePath},
	{NeverApprovePackage, NeedsPerson, examination.neverApprovePackage},
	{PackageFile, NeedsPerson, examination.packageFile},
	{UnexpectedChange, NeedsPerson, examination.unexpectedChange},
	{NoUpdate, NeedsPerson, examination.noUpdate},
	{TitleMismatch, NeedsPerson, examination.titleMismatch},
	{UnknownKind, NeedsPerson, examination.unknownKind},
	{NotAllowed, NeedsPerson, examination.notAllowed},
	{ChecksUnconfigured, Hold, examination.checksUnconfigured},
	{CheckMissing, Hold, examination.checkMissing},
	{CheckPending, Hold, examination.pendingChecks},
	{CheckFailed, Hold, checksIn(facts.CheckFailed)},
	{RegistryUnreachable, Hold, releasesThat(unreachable)},
	{ReleaseMissing, Hold, releasesThat(missing)},
	{ReleaseWithdrawn, Hold, releasesThat(withdrawn)},
	{ReleaseSuperseded, Hold, examination.superseded},
	{ContentMismatch, NeedsPerson, examination.contentDiffers},
	{ContentUnverified, NeedsPerson, releasesThat(contentUnverified)},
	{ContentGone, Hold, releasesThat(contentGone)},
	{TagWentBack, Hold, releasesThat(tagWentBack)},
	{TagWasMissing, NeedsPerson, releasesThat(tagWasMissing)},
	{QuicklyReplaced, NeedsPerson, examination.replaced},
	{NewerRelease, Hold, examination.newerRelease},
	{TagsUnlisted, Hold, tagsUnlisted},
	{Soaking, Hold, examination.soaking},
	{AdvisoriesUnscanned, Hold, examination.advisoriesUnscanned},
	{ScanImpossible, NeedsPerson, examination.scanImpossible},
	{AdvisoryIntroduced, Hold, examination.advisoryIntroduced},
	{MoreVulnerable, Hold, examination.moreVulnerable},
	{PackagesUnjudged, Hold, examination.packagesUnjudged},
	{ProgramMissing, Hold, examination.programMissing},
	{NotCovered, NeedsPerson, examination.notCovered},
	{PinLeftBehind, NeedsPerson, examination.staleImages},
	{EvidenceMissing, Hold, examination.evidenceMissing},
	{TagMoved, NeedsPerson, examination.tagMoved},
	{CommitNotOnBranch, NeedsPerson, actionsThat(notOnBranch)},
	{OldVersionWrong, NeedsPerson, actionsThat(oldVersionWrong)},
	{ActionUnreadable, NeedsPerson, actionsThat(actionUnreadable)},
	{ActionDiffers, NeedsPerson, actionsThat(actionDiffers)},
	{RepositoryReplaced, NeedsPerson, releasesThat(repositoryReplaced)},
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
	// packageFiles and lockFiles name what package managers read. Every other
	// file that is not YAML or a Dockerfile needs a person as well; these lists
	// give them a clear reason and cover those that are YAML. lockFiles holds
	// the lock files that no check reads unasked; go.sum has a check and is not
	// among them, and uv.lock is read where a rule names pypi.
	packageFiles = []string{
		"**/package.json", "**/pnpm-workspace.yaml", "**/.pnpmfile.cjs", "**/.yarnrc*",
		"**/deno.json*", "**/go.mod", "**/go.sum", "**/go.work", "**/go.work.sum", "**/cargo.toml",
		"**/pyproject.toml", "**/pipfile", "**/*requirements*.txt", "**/*requirements*.in", "**/requirements/**",
		"**/*constraints*.txt", "**/setup.py", "**/setup.cfg", "**/environment.yml", "**/environment.yaml", "**/conda*.yml", "**/conda*.yaml", "**/pixi.toml", "**/meta.yaml",
		"**/gemfile", "**/*.gemspec", "**/composer.json", "**/pom.xml", "**/*.gradle", "**/*.gradle.kts", "**/*.versions.toml",
		"**/gradle-wrapper.properties", "**/*.csproj", "**/*.fsproj", "**/packages.config", "**/directory.packages.props", "**/mix.exs",
		"**/pubspec.yaml", "**/package.swift", "**/podfile", "**/cabal.project*",
		"**/galaxy.yml", "**/galaxy.yaml", "**/requirements.yml", "**/requirements.yaml", "**/.pre-commit-config.yaml", "**/prek.toml", "**/mise.toml", "**/.mise.toml", "**/.tool-versions",
		"**/vendor/modules.txt", "**/flake.nix", "**/*.tf", "**/*.tofu", "**/conanfile*", "**/vcpkg.json",
	}
	lockFiles = []string{
		"**/package-lock.json", "**/npm-shrinkwrap.json", "**/pnpm-lock.yaml", "**/yarn.lock", "**/bun.lock*", "**/deno.lock", "**/cargo.lock",
		"**/uv.lock", "**/poetry.lock", "**/pdm.lock", "**/pipfile.lock", "**/pixi.lock", "**/gemfile.lock", "**/composer.lock", "**/gradle.lockfile", "**/packages.lock.json",
		"**/mix.lock", "**/pubspec.lock", "**/package.resolved", "**/podfile.lock", "**/stack.yaml.lock", "**/mise.lock", "**/flake.lock", "**/.terraform.lock.hcl",
	}
)

const (
	lockFileQuestions = "a person has to see which packages it moves, where each comes from, how old each release is and whether it has known vulnerabilities"
	miseCheck         = "and an entry of mise_tools for each tool turn on the check of mise.toml and mise.lock"
	goCheck           = "turns on the check of go.mod and go.sum; list private modules in go.private_modules first"
)

// checksByRule has the files whose check runs only where a rule names the
// datasource, and what such a rule brings.
var checksByRule = map[string]struct {
	datasource facts.Datasource
	effect     string
}{
	"go.mod":      {facts.Go, goCheck},
	"go.sum":      {facts.Go, goCheck},
	"go.work":     {facts.Go, goCheck + "; a repository with a go.work file needs a person all the same"},
	"go.work.sum": {facts.Go, goCheck + "; a repository with a go.work file needs a person all the same"},
	"uv.lock":     {facts.PyPI, "turns its check on. Until then " + lockFileQuestions},

	facts.MiseConfig: {facts.GitHubReleases, miseCheck},
	facts.MiseLock:   {facts.GitHubReleases, miseCheck + ". Until then " + lockFileQuestions},
}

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

// isBot reports whether an account is the bot that opened the pull request. The
// work of another bot on it is as foreign as that of anyone else. Where the head
// is a commit that peephole recorded as its repair of an update, the account
// that opened the pull request is peephole's own and counts in the bot's place.
func (e examination) isBot(id int64) bool {
	return id == e.snapshot.Author.ID && (e.policy.IsBot(id) || e.snapshot.Repair != nil)
}

func (e examination) repairOutdated() []string {
	carried := e.snapshot.Repair
	return one(carried != nil && !carried.Current, "#%d, which this repairs, is no longer open", cmp.Or(carried, &facts.Repair{}).Number)
}

func (e examination) botNames() string {
	var names []string
	for _, bot := range e.policy.Bots() {
		if bot.ID == e.snapshot.Author.ID {
			return bot.Login
		}
		names = append(names, bot.Login)
	}
	return strings.Join(names, " or ")
}

func (e examination) foreignAuthor() []string {
	return one(!e.isBot(e.snapshot.Author.ID), "opened by %s, not by %s", e.snapshot.Author.Login, e.botNames())
}

func (e examination) foreignRepository() []string {
	return one(!strings.EqualFold(e.snapshot.HeadRepository, e.snapshot.Subject.Repository), "the branch is in %s", e.snapshot.HeadRepository)
}

func (e examination) unexpectedBase() []string {
	base := e.snapshot.Subject.BaseBranch
	return one(base != e.snapshot.DefaultBranch, "merges into %s, not into %s", base, e.snapshot.DefaultBranch)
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
			found = append(found, fmt.Sprintf("commit %s is not verifiably from %s", commit.SHA, e.botNames()))
		}
	}
	if len(e.snapshot.Commits) == 0 {
		found = append(found, "no commit is known")
	}
	return found
}

// uncovered says why a file needs a person: there is no check that could judge it yet.
func uncovered(files []string, what string) []string {
	var found []string
	for _, file := range files {
		found = append(found, file+": no check covers "+what+" yet")
	}
	return found
}

func (e examination) workflowChange() []string {
	unread := slices.DeleteFunc(slices.Clone(e.snapshot.Files), func(file string) bool { return slices.Contains(e.snapshot.WorkflowFiles, file) })
	return uncovered(matchingPaths(unread, workflowPaths), "CI workflows")
}

func (e examination) secretChange() []string {
	files := append(matchingPaths(e.snapshot.Files, secretPaths), e.snapshot.SecretFiles...)
	return uncovered(files, "secrets")
}

func (e examination) packageFile() []string {
	unread := slices.DeleteFunc(slices.Clone(e.snapshot.Files), func(file string) bool { return slices.Contains(e.snapshot.PackageFiles, file) })
	var found []string
	for _, file := range matchingPaths(unread, slices.Concat(packageFiles, lockFiles)) {
		if miselock.Reads(file) && e.policy.Names(e.snapshot.Subject.Repository, facts.GitHubReleases) && len(e.policy.MiseTools) == 0 {
			found = append(found, file+": not checked, because mise_tools of the policy names no tool")
			continue
		}
		if check, exists := checksByRule[path.Base(file)]; exists && !e.policy.Names(e.snapshot.Subject.Repository, check.datasource) {
			found = append(found, fmt.Sprintf("%s: not checked, because no rule for this repository names %s: a rule with datasources: [%s] %s", file, check.datasource, check.datasource, check.effect))
			continue
		}
		if len(matchingPaths([]string{file}, lockFiles)) == 0 {
			found = append(found, uncovered([]string{file}, "package manifests and lock files")...)
			continue
		}
		for _, reason := range uncovered([]string{file}, "this lock file") {
			found = append(found, reason+": "+lockFileQuestions)
		}
	}
	return found
}

func (e examination) neverApprovePath() []string {
	return matchingPaths(e.snapshot.Files, e.policy.NeverPaths)
}

func (e examination) neverApprovePackage() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if matchesPackage(e.policy.NeverPackages, update) {
			found = append(found, update.Package)
		}
	}
	return found
}

func (e examination) unexpectedChange() []string {
	var found []string
	for _, changed := range e.snapshot.Unexpected {
		found = append(found, changed.Path+": no check covers this change yet: "+changed.Text)
	}
	for _, left := range e.snapshot.LeftBehind {
		unexpected := slices.ContainsFunc(e.snapshot.Unexpected, func(changed facts.Line) bool { return changed.Path == left.Path })
		if unexpected && len(left.Lines) > 0 {
			found = append(found, fmt.Sprintf("%s: %s went from %s to %s, and the SHA-256 paired with it on %s did not change",
				left.Path, safetext.Line(left.Variable, leftBehindValueLimit), safetext.Line(left.From, leftBehindValueLimit), safetext.Line(left.To, leftBehindValueLimit), lineNumbers(left.Lines)))
		}
	}
	return found
}

func lineNumbers(lines []int) string {
	listed := make([]string, min(len(lines), maxLeftBehindLines))
	for index := range listed {
		listed[index] = strconv.Itoa(lines[index])
	}
	switch more := len(lines) - len(listed); {
	case more > 0:
		return fmt.Sprintf("lines %s and %d more", strings.Join(listed, ", "), more)
	case len(listed) == 1:
		return "line " + listed[0]
	default:
		return "lines " + strings.Join(listed[:len(listed)-1], ", ") + " and " + listed[len(listed)-1]
	}
}

func (e examination) noUpdate() []string {
	return one(len(e.snapshot.Updates) == 0 && len(e.snapshot.Incomplete) == 0, "no image, chart, module, action, tool or package update was recognised")
}

func (e examination) titleMismatch() []string {
	return one(e.snapshot.TitleMismatch != "", "%s", e.snapshot.TitleMismatch)
}

func (e examination) unknownKind() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		if update.Kind == version.Unknown {
			found = append(found, fmt.Sprintf("%s is not provably newer than %q", describe(update), update.OldVersion))
		}
	}
	return found
}

func (e examination) notAllowed() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		_, allowed := e.policy.ruleFor(e.snapshot.Subject.Repository, update)
		if !allowed && (!e.neverBuilt(update) || update.Kind == version.Unknown) {
			found = append(found, fmt.Sprintf("no rule allows %s in %s", describe(update), strings.Join(update.Files, ", ")))
		}
	}
	return found
}

func (e examination) neverBuilt(update facts.Update) bool {
	return e.policy.NeverBuilt(e.snapshot.Subject.Repository, update)
}

// NeverBuilt reports whether no code of the update can get into the build of
// a repository. Only the operator knows that its build does not add missing
// hashes, so the repository must be listed.
func (p *Policy) NeverBuilt(repository string, update facts.Update) bool {
	return update.NotBuilt && slices.ContainsFunc(p.UnbuiltPass, func(name string) bool { return strings.EqualFold(name, repository) })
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

func (e examination) pendingChecks() []string {
	var found []string
	for _, check := range e.snapshot.Checks {
		if _, ignored := e.policy.ignoredWhilePending(check); check.State == facts.CheckPending && !ignored {
			found = append(found, check.Name)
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

// contentDiffers also refuses a lock file that names anything but the files of
// the release, because these are what is downloaded. It also says that peephole
// never saw the pinned content. Of a package of pypi.org it does not know that,
// because it remembers the version and not what each lock file says about the
// files.
func (e examination) contentDiffers() []string {
	var found []string
	for _, update := range e.snapshot.Updates {
		release := update.Release
		switch {
		case release.Lock == facts.ContentDiffers:
			differs := " names an address or a checksum that the release does not have: "
			if len(update.HostedArtifacts()) > 0 {
				differs = " names an address or a checksum that was not confirmed: "
			}
			found = append(found, describe(update)+": "+update.LockedBy()+differs+safetext.Line(release.LockProblem, lockProblemLimit))
		case release.Content == facts.ContentDiffers:
			text := describe(update) + ": the pinned content is not what the registry serves for this version"
			if !release.OtherContent && update.Datasource != facts.PyPI {
				text += ", and peephole never saw it there"
			}
			found = append(found, text)
		}
	}
	return found
}

func contentUnverified(release facts.Release) (string, bool) {
	answered := release.Availability == facts.Available || release.Availability == facts.Unsupported
	return "nothing to compare the pinned content with", answered && !slices.Contains(comparedStates, release.Content)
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
		if e.soaks(update) {
			found = append(found, fmt.Sprintf("%s until %s", describe(update), timestamp(start.Add(e.soakFor(update)))))
		}
	}
	return found
}

func (e examination) soaks(update facts.Update) bool {
	start, started := update.Release.SoakStart()
	return !started || e.now.Before(start.Add(e.soakFor(update)))
}

// soakFor returns the soak of the matching rule. Without one it is the longest
// there is, for an update that needs a person anyway and for one that needs no
// rule because it is not built.
func (e examination) soakFor(update facts.Update) time.Duration {
	if rule, allowed := e.policy.ruleFor(e.snapshot.Subject.Repository, update); allowed {
		return time.Duration(*rule.Soak)
	}
	return e.longestSoak()
}

func (e examination) longestSoak() time.Duration {
	longest := minimumSoak
	for _, rule := range e.policy.Rules {
		longest = max(longest, time.Duration(*rule.Soak))
	}
	return longest
}

// describe names an update. An action that no file of the repository names is
// told apart by the action that pins it inside, and the version of a tool by
// every place that carries it: its name in mise.toml, an argument of a
// Dockerfile or the input of an action.
func describe(update facts.Update) string {
	name := strings.TrimSpace(update.Package + " " + update.NewVersion)
	if update.Inside != nil {
		name += " inside " + update.Inside.Action
	}
	if update.Tool == nil {
		return name
	}
	var places []string
	if update.Tool.Managed() {
		places = append(places, fmt.Sprintf("is %s in %s", update.Tool.Name, facts.MiseConfig))
	}
	if update.Tool.Built() {
		places = append(places, fmt.Sprintf("is the argument %s of %s", update.Tool.Argument, cmp.Or(update.Dockerfile(), "a Dockerfile")))
	}
	passed := fmt.Sprintf("passed to %s as %s", update.Tool.Action, update.Tool.Input)
	if len(places) == 0 {
		return name + ", " + passed
	}
	if update.Tool.Passed() {
		places = append(places, "is "+passed)
	}
	return name + ", which " + strings.Join(places, " and ")
}
