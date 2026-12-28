package pinfix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	modifiedStatus = "modified"
	addedStatus    = "added"
	removedStatus  = "removed"
	branchTopic    = "pins-"
	titleLimit     = 200
	valueLimit     = 200
	titleSuffix    = ", with its checksums"
	maxMessageLine = 1000
	maxFileBytes   = 256 << 10
)

var (
	anySHA256   = regexp.MustCompile(`(@sha256:)?\b([0-9a-fA-F]{64})\b`)
	anyName     = regexp.MustCompile(`[A-Za-z0-9_]+`)
	bareArgLine = regexp.MustCompile(`^ARG [A-Za-z_][A-Za-z0-9_]*$`)
)

// ErrTooLarge means that a file is larger than peephole reads for checksums.
var ErrTooLarge = errors.New("the file is too large to look for checksums in")

// Pull is the update bot's pull request that a fix would carry.
type Pull struct {
	Repository string
	Number     int
	URL        string
	Title      string
	HeadSHA    string
	HeadBranch string
	BaseSHA    string
	BaseBranch string
}

// Files reads the files of a change.
type Files interface {
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
}

// Planner works out the fix for a pull request without writing anything.
// Rules lists, by repository, the pairings of versions and checksums that a
// file cannot show by itself.
type Planner struct {
	Files    Files
	Resolver Resolver
	Prefix   string
	Rules    map[string][]Rule
}

// RulesFor returns the rules configured for a repository, whose name is
// compared without regard to case.
func RulesFor(rules map[string][]Rule, repository string) []Rule {
	var found []Rule
	for _, configured := range slices.Sorted(maps.Keys(rules)) {
		if strings.EqualFold(configured, repository) {
			found = append(found, rules[configured]...)
		}
	}
	return found
}

// LeftBehind compares one modified file before and after an update and
// returns each version that moved while every SHA-256 paired with it stayed.
// A file that change.IsDockerfile knows is read by Find. One that
// change.IsYAML knows is read by FindYAML, with the rules that name it, and
// only when a line the patch adds mentions a version.
// Any other file has none. A file of more than 256 KiB before or after is
// ErrTooLarge, unless its changed lines alone show that it has none.
func LeftBehind(name, patch string, before, after []byte, rules []Rule) ([]Stale, error) {
	if !reads(name, patch) {
		return nil, nil
	}
	rules = slices.DeleteFunc(slices.Clone(rules), func(rule Rule) bool { return rule.File != name })
	switch {
	case max(len(before), len(after)) > maxFileBytes:
		if !onlyVersionLines(name, before, after, rules) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: %w: more than %d bytes", name, ErrTooLarge, maxFileBytes)
	case change.IsDockerfile(name):
		return Find(name, before, after)
	}
	return FindYAML(name, before, after, rules)
}

// onlyVersionLines reports whether lines changed, none was added or removed,
// and each changed one can hold a version that Find or FindYAML reads. With
// rules, any line of a YAML file can.
func onlyVersionLines(name string, before, after []byte, rules []Rule) bool {
	old, current := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
	if len(old) != len(current) || bytes.Equal(before, after) {
		return false
	}
	holds := func(line string) bool {
		return len(rules) > 0 || strings.Contains(strings.ToLower(line), versionSuffix)
	}
	if change.IsDockerfile(name) {
		holds = argLine.MatchString
	}
	for index := range current {
		if old[index] != current[index] && (!holds(old[index]) || !holds(current[index])) {
			return false
		}
	}
	return true
}

func reads(name, patch string) bool {
	return change.IsDockerfile(name) || change.IsYAML(name) && addsVersion(patch)
}

func rewrite(name string, content []byte, sums map[int]string) ([]byte, error) {
	if change.IsDockerfile(name) {
		return Rewrite(content, sums)
	}
	return RewriteYAML(content, sums)
}

// Change is one file the fix rewrites.
type Change struct {
	Path   string
	Mode   string
	Before []byte
	After  []byte
}

// Proposal is a fix: the bot's commits, and one more on a branch of its own.
type Proposal struct {
	Pull        Pull
	Branch      string
	Changes     []Change
	Resolutions []Resolution
}

// Branch names the branch of the fix for a pull request.
func Branch(prefix string, number int) string {
	return prefix + branchTopic + strconv.Itoa(number)
}

// Result says what Plan found out about a commit. The zero value comes with an
// error.
type Result int

const (
	// NoneLeftBehind means that no Dockerfile or YAML file that the update
	// changes still has a SHA-256 that may belong to an old version.
	NoneLeftBehind Result = iota + 1
	// NotFixable means that the update changes such a file in a way that gets no
	// fix, so that a checksum may be left behind.
	NotFixable
	// Fixable means that there is a fix.
	Fixable
)

// Plan finds the checksums the pull request left behind and resolves them.
// The proposal is empty unless the result is Fixable. A pin that cannot be
// resolved is an error, because a partial fix would fail as well, and so is a
// file that LeftBehind refuses to read.
func (p Planner) Plan(ctx context.Context, pull Pull) (Proposal, Result, error) {
	comparison, err := p.Files.Compare(ctx, pull.Repository, pull.BaseSHA, pull.HeadSHA)
	if err != nil {
		return Proposal{}, 0, err
	}
	proposal, result := Proposal{Pull: pull, Branch: Branch(p.Prefix, pull.Number)}, NoneLeftBehind
	rules := RulesFor(p.Rules, pull.Repository)
	var base []github.TreeEntry
	for _, file := range comparison.Files {
		if file.Status != modifiedStatus || !reads(file.Path, file.Patch) {
			if mayHide(file) {
				result = max(result, NotFixable)
			}
			continue
		}
		if base == nil {
			if base, err = p.Files.Tree(ctx, pull.Repository, comparison.MergeBase); err != nil {
				return Proposal{}, 0, err
			}
		}
		change, resolutions, found, err := p.planFile(ctx, pull, file, base, rules)
		if err != nil {
			return Proposal{}, 0, err
		}
		result = max(result, found)
		if found == Fixable {
			proposal.Changes, proposal.Resolutions = append(proposal.Changes, change), append(proposal.Resolutions, resolutions...)
		}
	}
	return proposal, result, nil
}

// mayHide reports whether a file that Plan does not read may hold a checksum
// that was left behind: every Dockerfile and YAML file that was there before
// and still is.
func mayHide(file change.File) bool {
	return file.Status != addedStatus && file.Status != removedStatus && (change.IsDockerfile(file.Path) || change.IsYAML(file.Path))
}

func (p Planner) planFile(ctx context.Context, pull Pull, file change.File, base []github.TreeEntry, rules []Rule) (Change, []Resolution, Result, error) {
	path := file.Path
	entry, found := entryAt(base, path)
	if !found || !entry.Regular() {
		return Change{}, nil, NotFixable, nil
	}
	before, err := p.Files.Blob(ctx, pull.Repository, entry.SHA)
	if err != nil {
		return Change{}, nil, 0, err
	}
	after, err := p.Files.Blob(ctx, pull.Repository, file.SHA)
	if err != nil {
		return Change{}, nil, 0, err
	}
	stale, err := LeftBehind(path, file.Patch, before, after, rules)
	switch {
	case err != nil:
		return Change{}, nil, 0, err
	case len(stale) == 0 && keepsChecksum(path, before, after):
		return Change{}, nil, NotFixable, nil
	case len(stale) == 0:
		return Change{}, nil, NoneLeftBehind, nil
	}
	sums := map[int]string{}
	var resolutions []Resolution
	for _, moved := range stale {
		resolution, err := p.Resolver.Resolve(ctx, pull.Repository, moved)
		if err != nil {
			return Change{}, nil, 0, err
		}
		for _, evidence := range resolution.Evidence {
			line := evidence.Pin.Line
			if known, seen := sums[line]; seen && known != evidence.New {
				return Change{}, nil, 0, fmt.Errorf("%s line %d: %w: two downloads claim its checksum", path, line, ErrMismatch)
			}
			sums[line] = evidence.New
		}
		resolutions = append(resolutions, resolution)
	}
	fixed, err := rewrite(path, after, sums)
	if err != nil {
		return Change{}, nil, 0, err
	}
	return Change{Path: path, Mode: entry.Mode, Before: after, After: fixed}, resolutions, Fixable, nil
}

// keepsChecksum reports whether a SHA-256 in before is still in after, so that
// it may be the one of an old version. Two are known not to be: the digest of
// an image, after @sha256:, and in a Dockerfile the checksum of an ADD line
// whose address, with its arguments written out, had the same one before.
func keepsChecksum(name string, before, after []byte) bool {
	if bytes.Equal(before, after) {
		return false
	}
	old := map[string]bool{}
	for _, sum := range checksumsIn(string(before)) {
		old[sum] = true
	}
	unmoved := map[string]bool{}
	pairBefore, pairAfter := downloadPairs(name, before), downloadPairs(name, after)
	for line := range strings.SplitSeq(string(before), lineBreak) {
		if pair, found := pairBefore(line); found {
			unmoved[pair] = true
		}
	}
	for line := range strings.SplitSeq(string(after), lineBreak) {
		if pair, found := pairAfter(line); found && unmoved[pair] {
			continue
		}
		if slices.ContainsFunc(checksumsIn(line), func(sum string) bool { return old[sum] }) {
			return true
		}
	}
	return false
}

func checksumsIn(text string) []string {
	var sums []string
	for _, match := range anySHA256.FindAllStringSubmatch(text, -1) {
		if match[1] == "" {
			sums = append(sums, strings.ToLower(match[2]))
		}
	}
	return sums
}

// downloadPairs returns what reads the checksum and the written out address
// from an ADD line of a Dockerfile. In any other file it finds none, and
// neither for an address that may have another value when Docker builds: one
// that names an argument which namedElsewhere returns, or in which something is
// left to expand.
func downloadPairs(name string, content []byte) func(line string) (string, bool) {
	lines := strings.Split(string(content), lineBreak)
	values, err := defaults(lines)
	elsewhere := namedElsewhere(lines)
	return func(line string) (string, bool) {
		match := checksumLine.FindStringSubmatch(line)
		if err != nil || match == nil || !change.IsDockerfile(name) {
			return "", false
		}
		for _, used := range reference.FindAllStringSubmatch(match[2], -1) {
			if elsewhere[used[1]+used[2]] {
				return "", false
			}
		}
		address, unknown := expand(match[2], values)
		return match[1] + " " + address, unknown == nil && !strings.ContainsAny(address, "$\\`")
	}
}

// namedElsewhere returns every word of a Dockerfile that may be the name of a
// variable set in a form that defaults does not read, such as ENV or an ARG
// line with two names. Known not to set one are the ARG lines that it reads,
// an ARG line without a value, and a reference such as ${NAME}.
func namedElsewhere(lines []string) map[string]bool {
	names := map[string]bool{}
	for _, line := range lines {
		if argLine.MatchString(line) || bareArgLine.MatchString(line) {
			continue
		}
		for _, name := range anyName.FindAllString(reference.ReplaceAllString(line, " "), -1) {
			names[name] = true
		}
	}
	return names
}

func addsVersion(patch string) bool {
	for line := range strings.SplitSeq(patch, lineBreak) {
		if strings.HasPrefix(line, "+") && strings.Contains(strings.ToLower(line), "version") {
			return true
		}
	}
	return false
}

func entryAt(entries []github.TreeEntry, path string) (github.TreeEntry, bool) {
	for _, entry := range entries {
		if entry.Path == path {
			return entry, true
		}
	}
	return github.TreeEntry{}, false
}

// Title is the title of the fix's pull request.
func (p Proposal) Title() string {
	return safetext.Line(p.Pull.Title, titleLimit) + titleSuffix
}

// Message is the message of the commit that writes the checksums.
func (p Proposal) Message() string {
	var subjects, sources []string
	for _, resolution := range p.Resolutions {
		stale := resolution.Stale
		subjects = append(subjects, safetext.Line(stale.Variable+" "+stale.To, valueLimit))
		sources = append(sources, plainSource(resolution))
	}
	return fmt.Sprintf("Pin the checksums of %s\n\n%s\n", strings.Join(subjects, " and "), strings.Join(sources, "\n\n"))
}

func plainSource(resolution Resolution) string {
	stale, first := resolution.Stale, resolution.Evidence[0]
	text := fmt.Sprintf("The update moved %s from %s to %s in %s and left its SHA-256 pins behind. ", stale.Variable, stale.From, stale.To, stale.Path)
	switch {
	case first.Host != "":
		signatures := "No signature was found for them, in the project's releases or beside the files."
		if first.signed() {
			signatures = fmt.Sprintf("Every OpenPGP signature that the release has for the files and their checksum files verifies against %s, listed in the configuration too.", strings.Join(hostedFingerprints(resolution), " or "))
		}
		text += fmt.Sprintf("The new ones are the ones that the notes of %s %s name for the files on %s, which the configuration lists for that repository. %s They match the checksum files on that host and the downloaded files.",
			first.Download.Repository, first.Download.Tag, first.Host, signatures)
	case first.signed():
		text += fmt.Sprintf("The new ones come from %s of %s %s, whose %s, and match the downloaded files.",
			first.Checksums.Name, first.Download.Repository, first.Download.Tag, strings.Join(first.signatures(func(text string) string { return text }), " and whose "))
	default:
		text += fmt.Sprintf("The new ones come from %s of %s %s, which is not signed, and match the downloaded files.", first.Checksums.Name, first.Download.Repository, first.Download.Tag)
	}
	return safetext.Line(text, maxMessageLine)
}

func hostedFingerprints(resolution Resolution) []string {
	var fingerprints []string
	for _, evidence := range resolution.Evidence {
		if evidence.Host == "" {
			continue
		}
		for _, key := range slices.Concat(evidence.Keys, evidence.DownloadKeys) {
			if named := "key " + key.Fingerprint; !slices.Contains(fingerprints, named) {
				fingerprints = append(fingerprints, named)
			}
		}
	}
	return fingerprints
}

func carries(number int) string {
	return fmt.Sprintf("carries #%d unchanged", number)
}

func carriesAt(pull Pull) string {
	return fmt.Sprintf("%s, at commit %s,", carries(pull.Number), code(pull.HeadSHA))
}

// describesAnother reports whether description is one that Body wrote for
// another commit of pull, or before Body named the commit.
func describesAnother(description string, pull Pull) bool {
	return strings.Contains(description, carries(pull.Number)) && !strings.Contains(description, carriesAt(pull))
}

// Body is the description of the fix's pull request.
func (p Proposal) Body() string {
	var body strings.Builder
	fmt.Fprintf(&body, "This pull request %s and adds one commit that writes the SHA-256 checksums the update left at the old version.\n\n", carriesAt(p.Pull))
	body.WriteString("| File | Line | Download | Old SHA-256 | New SHA-256 |\n| --- | --- | --- | --- | --- |\n")
	for _, resolution := range p.Resolutions {
		for _, evidence := range resolution.Evidence {
			fmt.Fprintf(&body, "| %s | %d | %s | %s | %s |\n", code(resolution.Stale.Path), evidence.Pin.Line,
				safetext.Link(evidence.Download.Asset, evidence.Pin.URL, valueLimit), code(evidence.Pin.Sum), code(evidence.New))
		}
	}
	body.WriteString("\n## Where the checksums come from\n\n")
	for _, resolution := range p.Resolutions {
		for _, evidence := range resolution.Evidence {
			body.WriteString(describeEvidence(evidence))
		}
	}
	unsigned, hosted := false, false
	for _, resolution := range p.Resolutions {
		for _, evidence := range resolution.Evidence {
			unsigned = unsigned || !evidence.signed() && evidence.Host == ""
			hosted = hosted || !evidence.signed() && evidence.Host != ""
		}
	}
	if unsigned {
		body.WriteString("\n**A checksum file is not signed.** Its project publishes no signature for it, so the new checksums rest on the checksum file and the downloaded file agreeing, both from the same release.\n")
	}
	if hosted {
		body.WriteString("\n**No signature covers a download from outside GitHub.** peephole found none in the project's releases or beside the file on its host, so the new checksum rests on two places agreeing: the host, where the checksum file and the download are both from, and the notes of the project's release on GitHub, which everyone who can edit the release can change and which can carry the titles of merged changes.\n")
	}
	fmt.Fprintf(&body, "\npeephole wrote this fix and never approves or merges it. A person reviews and merges it, and then closes #%d.\n", p.Pull.Number)
	return body.String()
}

func describeEvidence(evidence Evidence) string {
	var text strings.Builder
	if evidence.Host != "" {
		fmt.Fprintf(&text, "- %s from %s, the host that the configuration lists for %s, matches\n", code(evidence.Download.Asset), code(evidence.Host), code(evidence.Download.Repository))
		unsigned := ", with no signature beside it"
		if evidence.signed() {
			unsigned = ""
		}
		fmt.Fprintf(&text, "  - the checksum file %s on that host%s\n", safetext.Link(evidence.Checksums.Name, evidence.Checksums.URL, valueLimit), unsigned)
		fmt.Fprintf(&text, "  - the %s of %s, which name the address of the file with this sum\n", safetext.Link("notes of release "+evidence.Download.Tag, evidence.Notes, valueLimit), code(evidence.Download.Repository))
		text.WriteString("  - the SHA-256 of the downloaded file\n")
		if evidence.signed() {
			fmt.Fprintf(&text, "- release %s of %s holds these signatures for %s and its checksum files\n", code(evidence.Download.Tag), code(evidence.Download.Repository), code(evidence.Download.Asset))
			for _, signature := range evidence.describeKeys(slices.Concat(evidence.Keys, evidence.DownloadKeys), code) {
				fmt.Fprintf(&text, "  - %s\n", signature)
			}
		}
		return text.String()
	}
	fmt.Fprintf(&text, "- %s of release %s of %s matches\n", code(evidence.Download.Asset), code(evidence.Download.Tag), code(evidence.Download.Repository))
	signature := "not signed"
	if evidence.signed() {
		signature = "its " + strings.Join(evidence.signatures(code), ", and its ")
	}
	fmt.Fprintf(&text, "  - the checksum file %s, %s\n", safetext.Link(evidence.Checksums.Name, evidence.Checksums.URL, valueLimit), signature)
	if evidence.GitHubDigest {
		text.WriteString("  - GitHub's digest of the file\n")
	}
	text.WriteString("  - the SHA-256 of the downloaded file")
	if len(evidence.DownloadKeys) > 0 {
		text.WriteString(", and its " + strings.Join(evidence.describeKeys(evidence.DownloadKeys, code), ", and its "))
	}
	text.WriteString("\n")
	return text.String()
}

func (e Evidence) signed() bool {
	return e.Signer != nil || len(e.Keys) > 0
}

// signatures says, for each verified signature of the checksum file, what it
// verifies against. quote marks the values that come from outside.
func (e Evidence) signatures(quote func(string) string) []string {
	described := e.describeKeys(e.Keys, quote)
	if e.Signer != nil {
		described = append(described, "Sigstore bundle verifies against "+quote(e.Signer.Workflow))
	}
	return described
}

func (e Evidence) describeKeys(keys []KeySignature, quote func(string) string) []string {
	var described []string
	for _, key := range keys {
		described = append(described, fmt.Sprintf("OpenPGP signature %s verifies against key %s, which the configuration lists for %s", quote(key.Asset.Name), quote(key.Fingerprint), quote(e.Download.Repository)))
	}
	return described
}

func code(text string) string {
	return safetext.Code(text, valueLimit)
}

// Diff shows each changed line before and after.
func (p Proposal) Diff() string {
	var diff strings.Builder
	for _, change := range p.Changes {
		before, after := strings.Split(string(change.Before), lineBreak), strings.Split(string(change.After), lineBreak)
		fmt.Fprintf(&diff, "--- %s\n+++ %s\n", change.Path, change.Path)
		for index := range after {
			if before[index] != after[index] {
				fmt.Fprintf(&diff, "@@ line %d @@\n-%s\n+%s\n", index+1, before[index], after[index])
			}
		}
	}
	return diff.String()
}

// Preview describes everything the fix would write, for a person to read.
func (p Proposal) Preview() string {
	return fmt.Sprintf("Nothing was written. peephole would push one commit on top of %s to %s and open this pull request into %s:\n\nTitle: %s\n\n%s\nCommit message:\n\n%s\n%s",
		p.Pull.HeadSHA, p.Branch, p.Pull.BaseBranch, p.Title(), p.Body(), p.Message(), p.Diff())
}

// Files are the rewritten files, ready for a commit.
func (p Proposal) Files() []github.NewFile {
	files := make([]github.NewFile, len(p.Changes))
	for index, change := range p.Changes {
		files[index] = github.NewFile{Path: change.Path, Mode: change.Mode, Content: change.After}
	}
	return files
}
