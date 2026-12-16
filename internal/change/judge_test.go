package change_test

import (
	"crypto/sha1" //nolint:gosec // npm still publishes SHA-1 checksums
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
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
  - name: everything small
    datasources: [docker, github, go, npm, pypi, crate]
    packages: ["**"]
    paths: ["**"]
    kinds: [digest, patch, minor]
    soak: 7d
`

var placeholder = regexp.MustCompile(`\{(\w+):([^}\s]+)\}`)

// published is the registry the tests believe in: every name and version has
// exactly one genuine content.
func published(format, name string) string {
	switch format {
	case "npm":
		sum := sha512.Sum512([]byte(name))
		return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	case "go":
		sum := sha256.Sum256([]byte(name))
		return "h1:" + base64.StdEncoding.EncodeToString(sum[:])
	case "sha1":
		sum := sha1.Sum([]byte(name)) //nolint:gosec // npm still publishes SHA-1 checksums
		return hex.EncodeToString(sum[:])
	case "commit":
		sum := sha256.Sum256([]byte(name))
		return hex.EncodeToString(sum[:20])
	default:
		sum := sha256.Sum256([]byte(name))
		return hex.EncodeToString(sum[:])
	}
}

func fill(text string) string {
	return placeholder.ReplaceAllStringFunc(strings.TrimPrefix(text, "\n"), func(found string) string {
		match := placeholder.FindStringSubmatch(found)
		return published(match[1], match[2])
	})
}

func edited(path, before, after string) change.File {
	before, after = fill(before), fill(after)
	file := change.File{Path: path, Status: "modified", Before: []byte(before), After: []byte(after)}
	file.Patch, file.Additions, file.Deletions = diff(strings.Split(strings.TrimSuffix(before, "\n"), "\n"), strings.Split(strings.TrimSuffix(after, "\n"), "\n"))
	return file
}

func diff(before, after []string) (patch string, added, removed int) {
	lengths := make([][]int, len(before)+1)
	for row := range lengths {
		lengths[row] = make([]int, len(after)+1)
	}
	for row := len(before) - 1; row >= 0; row-- {
		for column := len(after) - 1; column >= 0; column-- {
			if before[row] == after[column] {
				lengths[row][column] = lengths[row+1][column+1] + 1
			} else {
				lengths[row][column] = max(lengths[row+1][column], lengths[row][column+1])
			}
		}
	}
	var lines []string
	row, column := 0, 0
	for row < len(before) || column < len(after) {
		switch {
		case row < len(before) && column < len(after) && before[row] == after[column]:
			lines = append(lines, " "+before[row])
			row, column = row+1, column+1
		case row < len(before) && (column == len(after) || lengths[row+1][column] >= lengths[row][column+1]):
			lines = append(lines, "-"+before[row])
			row, removed = row+1, removed+1
		default:
			lines = append(lines, "+"+after[column])
			column, added = column+1, added+1
		}
	}
	const context = 3
	var kept []string
	open := false
	for index, text := range lines {
		near := slices.ContainsFunc(lines[max(0, index-context):min(len(lines), index+context+1)], func(other string) bool { return other[0] != ' ' })
		if near && !open {
			kept = append(kept, "@@ -1 +1 @@")
		}
		if near {
			kept = append(kept, text)
		}
		open = near
	}
	return strings.Join(kept, "\n"), added, removed
}

func genuine(update facts.Update) facts.ContentState {
	name := update.Package + "@" + update.NewVersion
	pinned := map[string]string{}
	if update.Datasource == facts.Container {
		pinned[update.NewDigest] = "sha256:" + published("hex", name)
	}
	if update.Datasource == facts.GitHub {
		pinned[update.NewDigest] = published("commit", name)
	}
	for _, hash := range update.Hashes {
		switch {
		case update.Datasource == facts.NPM:
			pinned[hash.Value] = published("npm", name)
			if strings.HasPrefix(hash.Value, "sha1-") {
				raw, _ := hex.DecodeString(published("sha1", name))
				pinned[hash.Value] = "sha1-" + base64.StdEncoding.EncodeToString(raw)
			}
		case update.Datasource == facts.Go && hash.Label == "go.mod":
			pinned[hash.Value] = published("go", name+"/go.mod")
		case update.Datasource == facts.Go:
			pinned[hash.Value] = published("go", name)
		default:
			pinned[hash.Value] = published("hex", name)
		}
	}
	delete(pinned, "")
	if len(pinned) == 0 {
		return facts.ContentUnverified
	}
	for value, want := range pinned {
		if value != want {
			return facts.ContentDiffers
		}
	}
	return facts.ContentMatches
}

func judge(t *testing.T, files []change.File) (policy.Decision, change.Result) {
	t.Helper()
	return judgeWith(t, judgePolicy, files, func(*facts.Snapshot) {})
}

var judgedAt = time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC)

func judgeWith(t *testing.T, policyText string, files []change.File, adjust func(*facts.Snapshot)) (policy.Decision, change.Result) {
	t.Helper()
	rules, err := policy.Parse([]byte(policyText))
	if err != nil {
		t.Fatal(err)
	}
	long := judgedAt.AddDate(0, -2, 0)
	result := change.Analyze(files)
	advisories := &facts.AdvisoryReport{}
	for index := range result.Updates {
		advisories.Updates = append(advisories.Updates, facts.UpdateAdvisories{Update: result.Updates[index].Key(), DataFrom: judgedAt})
		result.Updates[index].Release = facts.Release{Availability: facts.Available, PublishedAt: &long, FirstSeenAt: long, Content: genuine(result.Updates[index])}
	}
	mergeable := true
	bot := facts.Account{ID: 1, Login: "bot"}
	snapshot := facts.Snapshot{
		Subject: facts.Subject{Repository: "acme/shop", Number: 1, HeadSHA: "head", BaseBranch: "main"}, DefaultBranch: "main", HeadRepository: "acme/shop",
		Open: true, Mergeable: &mergeable, Author: bot, Commits: []facts.Commit{{SHA: "head", Verified: true, Origin: facts.OriginForge, Author: 1}},
		Pushes: []facts.Push{{Actor: bot, After: "head"}}, Checks: []facts.Check{{Name: "test", AppID: 2, State: facts.CheckPassed}},
		Advisories: advisories, Updates: result.Updates, Unexpected: result.Unexpected, SecretFiles: result.SecretFiles, Incomplete: result.Incomplete,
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
		lines = append(lines, summarize(update)+" in "+strings.Join(update.Files, ","))
	}
	return fmt.Sprintf("updates:\n  %s\nunexpected: %v\nincomplete: %v", strings.Join(lines, "\n  "), result.Unexpected, result.Incomplete)
}
