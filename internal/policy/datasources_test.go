package policy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	oldCommit    = "924e7c586e33d7d4bae9c14e26c5d22e2beb6e78"
	newCommit    = "138657d3802327733c2c415677eb495ff96a46ca"
	workflowFile = ".github/workflows/ci.yml"
	actionPolicy = moduleRules + `
  - name: actions
    datasources: [github-actions]
    packages: ["**"]
    paths: [".github/workflows/*"]
    kinds: [digest, patch, minor]
    soak: 7d
` + lockRule
	toolPolicy = actionPolicy + `
  - name: tools
    datasources: [github-releases]
    packages: ["acme/*"]
    paths: [".github/workflows/*"]
    kinds: [patch, minor]
    soak: 7d
tool_inputs:
  - {action: acme/setup-tool, input: tool-version, repository: acme/tool}
`
)

func goodAction() facts.Snapshot {
	snapshot := goodSnapshot()
	snapshot.Title, snapshot.Files, snapshot.WorkflowFiles = "Bump acme/tools from 1.2.3 to 1.2.4", []string{workflowFile}, []string{workflowFile}
	update := &snapshot.Updates[0]
	update.Datasource, update.Package, update.Files = facts.GitHubActions, "acme/tools", []string{workflowFile}
	update.OldVersion, update.NewVersion, update.OldDigest, update.NewDigest = "v1.2.3", "v1.2.4", oldCommit, newCommit
	update.Uses = []facts.ActionUse{{Path: workflowFile, Line: 12}}
	update.Release.RepositoryID = 7
	update.Action = &facts.ActionChange{Branch: "main", ReplacedCommit: oldCommit}
	scanned(&snapshot)
	return snapshot
}

func goodTool() facts.Snapshot {
	snapshot := goodSnapshot()
	snapshot.Title, snapshot.Files, snapshot.WorkflowFiles = "Update dependency acme/tool to v1.2.4", []string{workflowFile}, []string{workflowFile}
	update := &snapshot.Updates[0]
	update.Datasource, update.Package, update.Files = facts.GitHubReleases, "acme/tool", []string{workflowFile}
	update.OldVersion, update.NewVersion, update.OldDigest, update.NewDigest = "v1.2.3", "v1.2.4", "", ""
	update.Uses = []facts.ActionUse{{Path: workflowFile, Line: 14}}
	update.Tool = &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: facts.DefaultToolTag}
	update.Release.RepositoryID, update.Release.ServedDigest = 9, "sha256:release"
	scanned(&snapshot)
	return snapshot
}

// goodSnapshots has one change for every datasource that can be approved.
func goodSnapshots() map[facts.Datasource]func() facts.Snapshot {
	return map[facts.Datasource]func() facts.Snapshot{facts.Container: goodSnapshot, facts.Go: moduleSnapshot, facts.GitHubActions: goodAction, facts.GitHubReleases: goodTool, facts.PyPI: lockSnapshot}
}

func decide(t *testing.T, snapshot facts.Snapshot) policy.Decision {
	t.Helper()
	verdict := goodVerdict()
	verdict.Subject = snapshot.Subject
	return parse(t, toolPolicy).Evaluate(snapshot, verdict, now)
}

// spoiled says for one check how to make each datasource fail it, or why it
// has nothing to say about one. An empty datasource stands for all of them.
type spoiled map[facts.Datasource]any

const every facts.Datasource = ""

func everyCheck() map[policy.Code]spoiled {
	release := func(edit func(*facts.Release)) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { edit(&s.Updates[0].Release) }
	}
	scan := func(edit func(*facts.UpdateAdvisories)) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { edit(&s.Advisories.Updates[0]) }
	}
	act := func(edit func(*facts.ActionChange)) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { edit(s.Updates[0].Action) }
	}
	const (
		noPlatforms = "an action is one program for all platforms, and every new advisory about it counts on its own"
		noAction    = "every module is an update of its own, with its content checked against the checksum log"
		noImage     = "an image has a scan of its contents instead"
		tagMoves    = "image tags are rebuilt as a matter of course, so other checks judge a moved one"
		noPackage   = "every package is an update of its own, with its files compared with what pypi.org states"
		noCommit    = "a tool version pins no commit: the release is asked for by its tag in the repository that the policy names"
		noPin       = "nothing is pinned beside the version, so only the two versions as the workflow writes them are compared"
		noFiles     = "peephole does not read the files of a tool; a release whose files changed is tag-moved"
	)
	return map[policy.Code]spoiled{
		policy.IncompleteData:      {every: func(s *facts.Snapshot) { s.Incomplete = []string{"checks"} }},
		policy.NotOpen:             {every: func(s *facts.Snapshot) { s.Open = false }},
		policy.MergeConflict:       {every: func(s *facts.Snapshot) { s.Mergeable = nil }},
		policy.ForeignAuthor:       {every: func(s *facts.Snapshot) { s.Author.ID = strangerID }},
		policy.ForeignRepository:   {every: func(s *facts.Snapshot) { s.HeadRepository = "mallory/shop" }},
		policy.UnexpectedBase:      {every: func(s *facts.Snapshot) { s.DefaultBranch = "trunk" }},
		policy.ForeignPush:         {every: func(s *facts.Snapshot) { s.Pushes[0].Actor.ID = strangerID }},
		policy.RepairOutdated:      {every: func(s *facts.Snapshot) { s.Repair = &facts.Repair{Number: 3} }},
		policy.PushHistoryBehind:   {every: func(s *facts.Snapshot) { s.Pushes = nil }},
		policy.UnverifiedCommit:    {every: func(s *facts.Snapshot) { s.Commits[0].Verified = false }},
		policy.WorkflowChange:      {every: func(s *facts.Snapshot) { s.Files = append(s.Files, ".github/workflows/other.yml") }},
		policy.SecretChange:        {every: func(s *facts.Snapshot) { s.SecretFiles = []string{workflowFile} }},
		policy.NeverApprovePath:    {every: func(s *facts.Snapshot) { s.Files = append(s.Files, "deploy/payments/a.yaml") }},
		policy.NeverApprovePackage: {facts.Container: func(s *facts.Snapshot) { s.Updates[0].Package = "guard" }, facts.GitHubActions: func(s *facts.Snapshot) { s.Updates[0].Package = "registry.example/Models/x" }, facts.Go: func(s *facts.Snapshot) { s.Updates[0].Package = "registry.example/models/x" }, facts.PyPI: func(s *facts.Snapshot) { s.Updates[0].Package = "Guard" }, facts.GitHubReleases: func(s *facts.Snapshot) { s.Updates[0].Package = "registry.example/Models/x" }},
		policy.PackageFile:         {every: func(s *facts.Snapshot) { s.Files = append(s.Files, "package-lock.json") }},
		policy.UnexpectedChange: {every: func(s *facts.Snapshot) {
			s.Unexpected = []facts.Line{{Path: workflowFile, Text: "permissions: write-all"}}
		}},
		policy.NoUpdate:            {every: func(s *facts.Snapshot) { s.Updates = nil }},
		policy.TitleMismatch:       {every: func(s *facts.Snapshot) { s.TitleMismatch = "title says v2" }},
		policy.UnknownKind:         {every: func(s *facts.Snapshot) { s.Updates[0].Kind = version.Unknown }},
		policy.NotAllowed:          {every: func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }},
		policy.ChecksUnconfigured:  {every: func(s *facts.Snapshot) { s.Subject.Repository, s.HeadRepository = "acme/other", "acme/other" }},
		policy.CheckMissing:        {every: func(s *facts.Snapshot) { s.Checks = nil }},
		policy.CheckPending:        {every: func(s *facts.Snapshot) { s.Checks[1].State = facts.CheckPending }},
		policy.CheckFailed:         {every: func(s *facts.Snapshot) { s.Checks[1].State = facts.CheckFailed }},
		policy.RegistryUnreachable: {every: release(func(r *facts.Release) { r.Availability = facts.Unreachable })},
		policy.ReleaseMissing:      {every: release(func(r *facts.Release) { r.Availability = facts.Missing })},
		policy.ReleaseWithdrawn:    {every: release(func(r *facts.Release) { r.Withdrawn = "pre-release" })},
		policy.ReleaseSuperseded: {
			every:      release(func(r *facts.Release) { r.SupersededBy, r.FirstSeenAt = "v1.2.5", now.Add(-day) }),
			facts.PyPI: release(func(r *facts.Release) { r.SupersededBy, r.UploadedAt = "3.4.2", pointer(now.Add(-day)) }),
		},
		policy.ContentMismatch:   {every: release(func(r *facts.Release) { r.Content = facts.ContentDiffers })},
		policy.ContentUnverified: {every: release(func(r *facts.Release) { r.Availability, r.Content = facts.Unsupported, facts.ContentUnverified })},
		policy.ContentGone:       {facts.Container: release(func(r *facts.Release) { r.Gone = "gone" }), facts.GitHubActions: "a moved tag already needs a person, wherever its commit is now", facts.Go: "the module proxy keeps every version it ever served", facts.PyPI: "a file that pypi.org no longer has is not among its files, which is a content-mismatch", facts.GitHubReleases: "a changed release already needs a person, whatever became of its files"},
		policy.TagWentBack:       {every: moved(func(r *facts.Release) { r.WentBack = true })},
		policy.TagWasMissing:     {every: moved(func(r *facts.Release) { r.MissingAt = now })},
		policy.QuicklyReplaced:   {every: moved(func(r *facts.Release) { r.MovedAt = r.FirstSeenAt })},
		policy.NewerRelease: {
			every:      release(func(r *facts.Release) { r.Newer = []facts.NewerTag{{Version: "1.2.5"}} }),
			facts.PyPI: "a lock file takes the highest version that the ranges of the project and of its packages allow, and nobody lists what follows it",
		},
		policy.TagsUnlisted: {
			every:      release(func(r *facts.Release) { r.TagsListed = false }),
			facts.PyPI: "the later versions of its line are asked about one by one, and a line that is too long for that is evidence-missing",
		},
		policy.Soaking: {
			every:      release(func(r *facts.Release) { r.FirstSeenAt = now.Add(-day) }),
			facts.PyPI: release(func(r *facts.Release) { r.UploadedAt = pointer(now.Add(-day)) }),
		},
		policy.AdvisoriesUnscanned: {every: scan(func(a *facts.UpdateAdvisories) { a.Unscanned = "no answer" })},
		policy.ScanImpossible:      {every: scan(func(a *facts.UpdateAdvisories) { a.Unscanned, a.Final = "never", true })},
		policy.AdvisoryIntroduced: {
			facts.Container:      scan(func(a *facts.UpdateAdvisories) { a.Introduced = []facts.Advisory{{ID: "X", Severity: facts.Critical}} }),
			facts.GitHubActions:  scan(func(a *facts.UpdateAdvisories) { a.Introduced = []facts.Advisory{{ID: "X", Severity: facts.Low}} }),
			facts.Go:             scan(func(a *facts.UpdateAdvisories) { a.Introduced = []facts.Advisory{{ID: "X", Severity: facts.Unrated}} }),
			facts.GitHubReleases: scan(func(a *facts.UpdateAdvisories) { a.Introduced = []facts.Advisory{{ID: "X", Severity: facts.Unrated}} }),
			facts.PyPI:           scan(func(a *facts.UpdateAdvisories) { a.Introduced = []facts.Advisory{{ID: "X", Severity: facts.Unrated}} }),
		},
		policy.MoreVulnerable:   {facts.Container: scan(func(a *facts.UpdateAdvisories) { a.Balances = []facts.Balance{{After: facts.Counts{High: 1}}} }), facts.GitHubActions: noPlatforms, facts.Go: "every new entry of the Go vulnerability database counts on its own", facts.PyPI: "every new entry of the list of pypi.org counts on its own", facts.GitHubReleases: "every new advisory of the tool's repository counts on its own"},
		policy.PackagesUnjudged: {facts.Container: scan(func(a *facts.UpdateAdvisories) { a.Unreadable = []string{"deb"} }), facts.GitHubActions: "the definition stands in its place: one that cannot be read is action-unreadable", facts.Go: "a module whose files cannot be read is an unexpected change", facts.PyPI: "a lock file with a line that cannot be read is an unexpected change", facts.GitHubReleases: noFiles},
		policy.ProgramMissing:   {facts.Container: scan(func(a *facts.UpdateAdvisories) { a.Broken = []string{"curl"} }), facts.GitHubActions: "the definition stands in its place: any difference is action-differs", facts.Go: "the required checks compile the code that uses a module", facts.PyPI: "the required checks install and test what uses a package", facts.GitHubReleases: noFiles},
		policy.PinLeftBehind: {every: func(s *facts.Snapshot) {
			s.Updates = append(s.Updates, facts.Update{Datasource: facts.Helm, StaleImages: []facts.StaleImage{{Path: "deploy/values.yaml", Line: 2, Tag: "1.2.3", Of: facts.DefaultTag, Old: "1.2.3", New: "1.2.4"}}})
		}},
		policy.NotCovered:         {every: func(s *facts.Snapshot) { s.Updates[0].Datasource = facts.Helm }},
		policy.EvidenceMissing:    {every: func(s *facts.Snapshot) { s.Advisories = nil }},
		policy.TagMoved:           {facts.GitHubActions: release(func(r *facts.Release) { r.OtherContent = true }), facts.Container: tagMoves, facts.Go: "the signed checksum log keeps the first hash of a version for good", facts.PyPI: "a version of pypi.org has no tag, and files that differ from the named ones are a content-mismatch", facts.GitHubReleases: release(func(r *facts.Release) { r.OtherContent = true })},
		policy.CommitNotOnBranch:  {facts.GitHubActions: act(func(a *facts.ActionChange) { a.Branch, a.NotFoundOn = "", "the default branch" }), facts.Container: noImage, facts.Go: noAction, facts.PyPI: noPackage, facts.GitHubReleases: noCommit},
		policy.OldVersionWrong:    {facts.GitHubActions: act(func(a *facts.ActionChange) { a.ReplacedCommit = newCommit }), facts.Container: "the tag and digest of an image are read from one value, and a digest has no order of its own", facts.Go: noAction, facts.PyPI: noPackage, facts.GitHubReleases: noPin},
		policy.ActionUnreadable:   {facts.GitHubActions: act(func(a *facts.ActionChange) { a.Unreadable = "a link" }), facts.Container: noImage, facts.Go: noAction, facts.PyPI: noPackage, facts.GitHubReleases: noFiles},
		policy.ActionDiffers:      {facts.GitHubActions: act(func(a *facts.ActionChange) { a.Differs = []string{"runs/using changed"} }), facts.Container: noImage, facts.Go: noAction, facts.PyPI: noPackage, facts.GitHubReleases: noFiles},
		policy.RepositoryReplaced: {facts.GitHubActions: release(func(r *facts.Release) { r.AnotherRepository = true }), facts.Container: "a registry does not say whose a name was before", facts.Go: release(func(r *facts.Release) { r.AnotherRepository = true }), facts.PyPI: release(func(r *facts.Release) { r.AnotherRepository = true }), facts.GitHubReleases: release(func(r *facts.Release) { r.AnotherRepository = true })},
	}
}

// TestEveryDatasourceHasACompleteListOfChecks fails when a check or a
// datasource is added and nobody said what the one means for the other.
func TestEveryDatasourceHasACompleteListOfChecks(t *testing.T) {
	t.Parallel()

	checks, snapshots := everyCheck(), goodSnapshots()
	if len(checks) != len(policy.CompiledCodes()) {
		t.Errorf("%d checks are listed, %d are compiled in", len(checks), len(policy.CompiledCodes()))
	}
	for _, datasource := range policy.Approvable() {
		good, listed := snapshots[datasource]
		if !listed || policy.EvidenceFor(datasource) == 0 {
			t.Errorf("%s can be approved, and has no example or needs no evidence", datasource)
			continue
		}
		if decision := decide(t, good()); decision.Outcome != policy.Merge {
			t.Errorf("%s: a good update is refused: %+v", datasource, decision.Reasons)
		}
		for _, code := range policy.CompiledCodes() {
			entry := checks[code][datasource]
			if entry == nil {
				entry = checks[code][every]
			}
			switch spoil := entry.(type) {
			case func(*facts.Snapshot):
				snapshot := good()
				spoil(&snapshot)
				decision := decide(t, snapshot)
				if decision.Outcome == policy.Merge || !slices.Contains(codes(decision), code) {
					t.Errorf("%s: %s did not refuse: %v", datasource, code, codes(decision))
				}
			case string:
				if spoil == "" {
					t.Errorf("%s: nobody says why %s does not apply", datasource, code)
				}
			default:
				t.Errorf("%s: it is not said what %s means for it", datasource, code)
			}
		}
	}
}

func TestMissingEvidenceIsNotNothingWrong(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   string
	}{
		"action never compared":       {func(s *facts.Snapshot) { s.Updates[0].Action = nil }, "acme/tools v1.2.4: there is no comparison of the two versions of the action"},
		"repository without a number": {func(s *facts.Snapshot) { s.Updates[0].Release.RepositoryID = 0 }, "acme/tools v1.2.4: there is no number of its repository"},
		"no place is known":           {func(s *facts.Snapshot) { s.Updates[0].Uses = nil }, "acme/tools v1.2.4: there is no place that uses the action"},
		"never looked up":             {func(s *facts.Snapshot) { s.Advisories.Updates = nil }, "acme/tools v1.2.4: there is no lookup of its known vulnerabilities"},
		"never asked":                 {func(s *facts.Snapshot) { s.Updates[0].Release.Availability = "" }, "acme/tools v1.2.4: there is no answer of its registry"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodAction()
			test.change(&snapshot)
			decision := decide(t, snapshot)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.EvidenceMissing })
			if index < 0 || decision.Reasons[index].Detail != test.want || decision.Reasons[index].Outcome != policy.Hold || decision.CodeOutcome == policy.Merge {
				t.Errorf("reasons = %+v", decision.Reasons)
			}
		})
	}
}

func TestExactReasonsForActions(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   []string
	}{
		"nothing wrong": {func(*facts.Snapshot) {}, nil},
		"commit that only a fork has": {func(s *facts.Snapshot) {
			s.Updates[0].Action.Branch, s.Updates[0].Action.NotFoundOn = "", "the default branch and 2 release branches"
		}, []string{"commit-not-on-branch (needs-person): acme/tools v1.2.4: the commit is not on the default branch and 2 release branches of its repository. GitHub shows commits that exist only in a fork in the same way"}},
		"tag moved to this commit":         {func(s *facts.Snapshot) { s.Updates[0].Release.OtherContent = true }, []string{"tag-moved (needs-person): acme/tools v1.2.4: peephole saw the tag point to another commit as well, so it was moved"}},
		"tag moved away after a long time": {moved(func(*facts.Release) {}), []string{"tag-moved (needs-person): acme/tools v1.2.4: peephole saw the tag point to another commit as well, so it was moved"}},
		"tag moved away": {func(s *facts.Snapshot) {
			s.Updates[0].Release.Content, s.Updates[0].Release.OtherContent = facts.ContentDiffers, true
		}, []string{
			"content-mismatch (needs-person): acme/tools v1.2.4: the pinned content is not what the registry serves for this version",
			"soaking (hold): acme/tools v1.2.4: starts when the registry serves this content",
			"tag-moved (needs-person): acme/tools v1.2.4: peephole saw the tag point to another commit as well, so it was moved",
		}},
		"same version again": {func(s *facts.Snapshot) {
			s.Updates[0].Kind, s.Updates[0].OldVersion = version.Digest, "v1.2.4"
			scanned(s)
		}, []string{"tag-moved (needs-person): acme/tools v1.2.4: the version stays the same and its commit changes, so its tag was moved"}},
		"comment lies about what runs": {func(s *facts.Snapshot) { s.Updates[0].Action.ReplacedCommit = newCommit }, []string{"old-version-wrong (needs-person): acme/tools v1.2.4: the commit that is replaced is not what v1.2.3 points to, so it is not known which of the two is newer"}},
		"lesser advisory": {func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Introduced = []facts.Advisory{{ID: "GHSA-1", Severity: facts.Low, Package: "acme/tools"}}
		}, []string{"advisory-introduced (hold): acme/tools v1.2.4: new is GHSA-1 (low) in acme/tools"}},
		"advisory of both versions": {func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Unchanged = []facts.Advisory{{ID: "GHSA-1", Severity: facts.High, Package: "acme/tools"}}
		}, nil},
		"another workflow as well": {func(s *facts.Snapshot) { s.Files = append(s.Files, ".github/workflows/new.yml") }, []string{"workflow-change (needs-person): .github/workflows/new.yml: no check covers CI workflows yet"}},
		"datasource nobody covers": {func(s *facts.Snapshot) { s.Updates[0].Datasource = facts.Helm; scanned(s) }, []string{"not-allowed (needs-person): no rule allows acme/tools v1.2.4 in .github/workflows/ci.yml", "not-covered (needs-person): acme/tools v1.2.4: no check covers updates from helm yet"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodAction()
			test.change(&snapshot)
			var got []string
			for _, reason := range decide(t, snapshot).Reasons {
				got = append(got, string(reason.Code)+" ("+string(reason.Outcome)+"): "+reason.Detail)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

// TestActionsAreOffUntilARuleNamesThem uses a policy that allows every image.
func TestActionsAreOffUntilARuleNamesThem(t *testing.T) {
	t.Parallel()

	snapshot := goodAction()
	if decision := parse(t, policyText).Evaluate(snapshot, goodVerdict(), now); decision.Outcome != policy.NeedsPerson || !slices.Contains(codes(decision), policy.NotAllowed) {
		t.Errorf("reasons = %+v", decision.Reasons)
	}
	with, without := parse(t, actionPolicy), parse(t, policyText)
	if !with.Names("any/repository", facts.GitHubActions) || without.Names("acme/shop", facts.GitHubActions) {
		t.Error("the datasources of the rules are read wrongly")
	}
	if !without.Names("Acme/Shop", facts.Container) || !parse(t, policyText).Names("acme/elsewhere", facts.Container) {
		t.Error("a rule with or without repositories does not name its datasource")
	}
	limited := parse(t, "version: 1\nupdate_bot: {id: 1, login: bot}\nrules: [{name: a, repositories: [acme/shop], datasources: [github-actions], packages: ['**'], paths: ['**'], kinds: [patch], soak: 7d}]\n")
	if limited.Names("acme/other", facts.GitHubActions) || !limited.Names("acme/shop", facts.GitHubActions) {
		t.Error("a rule for one repository counts for another")
	}
}
