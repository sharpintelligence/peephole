package change_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const judgePolicy = `
version: 1
update_bot: {id: 1, login: bot}
required_checks: {acme/shop: [{name: test, app_id: 2}]}
rules:
  - {name: small, datasources: [docker, github-actions, github-releases], packages: ["**"], paths: ["**"], kinds: [digest, patch, minor], soak: 7d}
tool_inputs:
  - {action: acme/setup-tool, input: tool-version, repository: acme/tool}
  - {action: acme/setup-tool, input: other-version, repository: acme/other}
  - {action: acme/setup-all, input: version, repository: acme/other}
  - {action: sigstore/cosign-installer, input: cosign-release, repository: sigstore/cosign}
  - {action: jdx/mise-action, input: version, repository: jdx/mise}
  - {action: golangci/golangci-lint-action, input: version, repository: golangci/golangci-lint}
  - {action: anchore/sbom-action, input: syft-version, repository: anchore/syft}
dockerfile_args:
  - {arg: TOOL_VERSION, repository: acme/tool, hosts: [dl.example.org]}
  - {arg: CUTTER_VERSION, repository: acme/cutter}
`

var (
	placeholder       = regexp.MustCompile(`\{([^{}\s]+:[^{}\s]+)\}`)
	commitPlaceholder = regexp.MustCompile(`<([^<>\s]+:[^<>\s]+)>`)
	judgedAt          = time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC)
)

// genuineDigest is the registry the tests believe in: every image and tag has exactly one content.
func genuineDigest(image string) string {
	sum := sha256.Sum256([]byte(image))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// genuineCommit is the GitHub the tests believe in: every version of an action has exactly one commit.
func genuineCommit(action string) string {
	const commitLength = 40
	sum := sha256.Sum256([]byte(action))
	return hex.EncodeToString(sum[:])[:commitLength]
}

func fill(text string) string {
	text = commitPlaceholder.ReplaceAllStringFunc(text, func(found string) string { return genuineCommit(strings.Trim(found, "<>")) })
	return placeholder.ReplaceAllStringFunc(strings.TrimPrefix(text, "\n"), func(found string) string {
		image, bare := strings.CutPrefix(strings.Trim(found, "{}"), "bare|")
		if digest := genuineDigest(image); !bare {
			return digest
		}
		return strings.TrimPrefix(genuineDigest(image), "sha256:")
	})
}

// judgeTools are the inputs that the policy of the tests names, as a workflow
// is read with them.
func judgeTools() []change.ToolInput {
	rules, err := policy.Parse([]byte(judgePolicy))
	if err != nil {
		panic(err)
	}
	var tools []change.ToolInput
	for _, tool := range rules.Tools() {
		tools = append(tools, change.ToolInput(tool))
	}
	return tools
}

// judgeArguments are the arguments that the policy of the tests names.
func judgeArguments() []change.ToolArgument {
	rules, err := policy.Parse([]byte(judgePolicy))
	if err != nil {
		panic(err)
	}
	var arguments []change.ToolArgument
	for _, listed := range rules.ArgumentsOfDockerfiles() {
		arguments = append(arguments, change.ToolArgument{Argument: listed.Arg, Repository: listed.Repository, ReleaseTag: listed.ReleaseTag, AdvisoryPackages: listed.AdvisoryPackages, Hosts: listed.Hosts})
	}
	return arguments
}

func edited(path, before, after string) change.File {
	file := change.File{Path: path, Status: "modified", Regular: true, Workflow: change.IsWorkflow(path), Before: []byte(fill(before)), After: []byte(fill(after))}
	if file.Workflow {
		file.Tools = judgeTools()
	}
	if change.IsDockerfile(path) {
		file.Arguments = judgeArguments()
	}
	return file
}

// genuineRelease is the GitHub the tests believe in: these tags have a release.
func genuineRelease(tag string) bool {
	return slices.Contains([]string{"v1.2.3", "v1.2.4", "v3.1.7", "v2026.12.17", "v2.15.0", "v1.58.0"}, tag)
}

// genuineFiles is the same GitHub as it states checksums: every address has
// exactly one content.
func genuineFiles(artifacts []facts.LockedArtifact) facts.ContentState {
	if slices.ContainsFunc(artifacts, func(artifact facts.LockedArtifact) bool { return artifact.Checksum != genuineDigest(artifact.URL) }) {
		return facts.ContentDiffers
	}
	return facts.ContentMatches
}

func judge(t *testing.T, files []change.File) (policy.Decision, change.Result) {
	t.Helper()
	return judgeWith(t, files, func(*facts.Snapshot) {})
}

func judgeWith(t *testing.T, files []change.File, adjust func(*facts.Snapshot)) (policy.Decision, change.Result) {
	t.Helper()
	rules, err := policy.Parse([]byte(judgePolicy))
	if err != nil {
		t.Fatal(err)
	}
	long := judgedAt.AddDate(0, -2, 0)
	result := change.Analyze(files)
	advisories := &facts.AdvisoryReport{}
	for index := range result.Updates {
		update := &result.Updates[index]
		advisories.Updates = append(advisories.Updates, facts.UpdateAdvisories{Update: update.Key(), DataFrom: judgedAt})
		update.Release = facts.Release{Availability: facts.Available, FirstSeenAt: long, CheckedAt: judgedAt, Content: facts.ContentDiffers, TagsListed: update.NamesRelease()}
		if update.Datasource == facts.GitHubActions {
			update.Release.RepositoryID = 7
			update.Action = &facts.ActionChange{Branch: "main", ReplacedCommit: genuineCommit(update.Package + ":" + update.OldVersion)}
			if update.NewDigest == genuineCommit(update.Package+":"+update.NewVersion) {
				update.Release.Content = facts.ContentMatches
			}
			continue
		}
		if update.Datasource == facts.GitHubReleases {
			update.Release.RepositoryID, update.Release.Content = 7, facts.ContentUnverified
			if genuineRelease(update.Tool.Tag(update.NewVersion)) {
				update.Release.Content = facts.ContentMatches
			}
			if len(update.LockedArtifacts) > 0 {
				update.Release.Lock = genuineFiles(update.LockedArtifacts)
			}
			continue
		}
		if update.NewVersion == "" || update.NewDigest == "" || update.Datasource != facts.Container {
			update.Release.Content = facts.ContentUnverified
		} else if update.NewDigest == genuineDigest(update.Package+":"+update.NewVersion) {
			update.Release.Content = facts.ContentMatches
		}
	}
	mergeable := true
	bot := facts.Account{ID: 1, Login: "bot"}
	snapshot := facts.Snapshot{
		Subject: facts.Subject{Repository: "acme/shop", Number: 1, HeadSHA: "head", BaseBranch: "main"}, DefaultBranch: "main", HeadRepository: "acme/shop",
		CollectedAt: judgedAt, Open: true, Mergeable: &mergeable, Author: bot, Commits: []facts.Commit{{SHA: "head", Verified: true, Origin: facts.OriginForge, Author: 1}},
		Pushes: []facts.Push{{Actor: bot, After: "head"}}, Checks: []facts.Check{{Name: "test", AppID: 2, State: facts.CheckPassed}},
		Advisories: advisories, Updates: result.Updates, Unexpected: result.Unexpected, SecretFiles: result.SecretFiles, Incomplete: result.Incomplete, WorkflowFiles: result.Workflows,
	}
	for _, file := range files {
		snapshot.Files = append(snapshot.Files, file.Path)
	}
	adjust(&snapshot)
	return rules.Evaluate(snapshot, nil, judgedAt), result
}

func explain(result change.Result) string {
	var lines []string
	for _, update := range result.Updates {
		lines = append(lines, summarize(update))
	}
	return fmt.Sprintf("updates:\n  %s\nunexpected: %v\nincomplete: %v", strings.Join(lines, "\n  "), result.Unexpected, result.Incomplete)
}

func summarize(update facts.Update) string {
	text := fmt.Sprintf("%s %s %s->%s %s", update.Datasource, update.Package, update.OldVersion, update.NewVersion, update.Kind)
	if update.NewDigest != "" {
		text += " digest"
	}
	if update.Registry != "" {
		text += " from " + update.Registry
	}
	return text + " in " + strings.Join(update.Files, ",")
}

func replace(text string, pairs ...string) string {
	for index := range len(pairs) / 2 {
		before, after := pairs[2*index], pairs[2*index+1]
		if !strings.Contains(text, before) {
			panic("fixture does not contain " + before)
		}
		text = strings.ReplaceAll(text, before, after)
	}
	return text
}
