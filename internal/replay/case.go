package replay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

// PolicyName is the policy file next to the cases of a directory.
const PolicyName = "policy.yaml"

var (
	// ErrCase wraps every problem found in a case.
	ErrCase = errors.New("invalid case")
	// ErrNoCases means a directory holds nothing to replay.
	ErrNoCases = errors.New("no such case")

	caseName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	commitHash = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// Case is a recorded update that was read and checked.
type Case struct {
	Document

	// Name is the name of its directory. Reviewers never see it.
	Name string
	// Digest changes with everything the case is made of.
	Digest string

	changed []changedFile
	before  map[string]string
	files   tree
}

// LoadAll reads the cases below a directory, or only the named ones.
func LoadAll(ctx context.Context, directory string, only []string) ([]*Case, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var cases []*Case
	var problems []error
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || len(only) > 0 && !slices.Contains(only, entry.Name()) {
			continue
		}
		loaded, err := Load(ctx, filepath.Join(directory, entry.Name()))
		problems = append(problems, err)
		cases = append(cases, loaded)
	}
	if err := errors.Join(problems...); err != nil {
		return nil, err
	}
	for _, name := range only {
		if !slices.ContainsFunc(cases, func(c *Case) bool { return c.Name == name }) {
			return nil, fmt.Errorf("%w: %s in %s", ErrNoCases, name, directory)
		}
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("%w in %s", ErrNoCases, directory)
	}
	return cases, nil
}

// Load reads one case and refuses anything unknown, contradictory or from
// after the moment the case is about.
func Load(ctx context.Context, directory string) (*Case, error) {
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	loaded := &Case{Name: filepath.Base(absolute), before: map[string]string{}}
	if err := loaded.read(ctx, absolute); err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrCase, loaded.Name, err)
	}
	return loaded, nil
}

func (c *Case) read(ctx context.Context, directory string) error {
	if !caseName.MatchString(c.Name) {
		return errors.New("the name of its directory may hold letters, digits, dots, dashes and underscores")
	}
	text, err := os.ReadFile(filepath.Join(directory, CaseName)) //nolint:gosec // the operator names the directory
	if err != nil {
		return err
	}
	if err := strictyaml.Decode(text, &c.Document); err != nil {
		return fmt.Errorf("%s: %w", CaseName, err)
	}
	if c.DecidedAt.IsZero() {
		c.DecidedAt = c.AsOf
	}
	if problems := c.problems(); len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	if err := c.refuseStrangeFiles(directory); err != nil {
		return err
	}
	diff, err := os.ReadFile(filepath.Join(directory, DiffName)) //nolint:gosec // the operator names the directory
	if err != nil {
		return err
	}
	if c.changed, err = parseDiff(string(diff)); err != nil {
		return err
	}
	recorded, err := readBefore(filepath.Join(directory, BeforeName))
	if err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, file := range c.changed {
		wanted[file.Path] = true
	}
	if c.files, err = c.Files.read(ctx, directory, c.PullRequest.Head.SHA, wanted); err != nil {
		return err
	}
	if err := c.matchFiles(recorded); err != nil {
		return err
	}
	c.Digest = digestOf(text, diff, c.files.archive, []byte(fmt.Sprint(recorded)))
	return nil
}

func digestOf(parts ...[]byte) string {
	sum := sha256.New()
	for _, part := range parts {
		_, _ = fmt.Fprintf(sum, "%d\n", len(part))
		_, _ = sum.Write(part)
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}

func (c *Case) refuseStrangeFiles(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	known := []string{CaseName, DiffName, BeforeName, c.Files.Directory, c.Files.Archive}
	for _, entry := range entries {
		if !slices.Contains(known, entry.Name()) {
			return fmt.Errorf("%s does not belong to a case", entry.Name())
		}
	}
	return nil
}

func readBefore(directory string) (map[string]string, error) {
	found := map[string]string{}
	root, err := os.OpenRoot(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return found, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := root.ReadFile(path)
		found[path] = string(content)
		return err
	})
	return found, err
}

// matchFiles shows that the repository is the one the diff leads to, and
// works out the earlier content of each file from it.
func (c *Case) matchFiles(recorded map[string]string) error {
	for _, file := range c.changed {
		content, present := c.files.files[file.Path]
		if file.Status == statusRemoved {
			if present {
				return fmt.Errorf("%w: %s is still there, but the diff removes it", ErrFiles, file.Path)
			}
			continue
		}
		if !present {
			return fmt.Errorf("%w: %s is missing, but the diff changes it", ErrFiles, file.Path)
		}
		earlier, err := file.before(content)
		if err != nil {
			return err
		}
		if len(file.hunks) > 0 {
			c.before[file.Path] = earlier
		}
	}
	for path, content := range recorded {
		_, derived := c.before[path]
		if derived || !slices.ContainsFunc(c.changed, func(file changedFile) bool { return file.Path == path }) {
			return fmt.Errorf("%s/%s is only for a changed file whose diff is missing", BeforeName, path)
		}
		c.before[path] = content
	}
	return nil
}

type problemList []string

func (l *problemList) require(valid bool, format string, values ...any) {
	if !valid {
		*l = append(*l, fmt.Sprintf(format, values...))
	}
}

func oneOf[T comparable](value T, known ...T) bool {
	return slices.Contains(known, value)
}

func (c *Case) problems() []string {
	var found problemList
	found.require(c.Version == FormatVersion, "version must be %d", FormatVersion)
	c.Expect.problems(&found)
	found.require(!c.AsOf.IsZero(), "as_of is required")
	found.require(!c.DecidedAt.Before(c.AsOf), "decided_at is before as_of")
	c.PullRequest.problems(&found)
	c.Files.problems(&found)
	c.historyProblems(&found)
	for _, check := range c.Checks {
		found.require(check.Name != "" && oneOf(check.State, facts.CheckPassed, facts.CheckSkipped, facts.CheckPending, facts.CheckFailed), "checks: %q needs a name and a known state", check.Name)
	}
	for _, release := range c.Releases {
		release.problems(&found)
		for _, at := range []*time.Time{release.PublishedAt, release.ClaimedAt, release.FirstSeenAt} {
			found.require(at == nil || !at.After(c.AsOf), "releases: %s has a date after as_of", release.Package)
		}
	}
	if c.Advisories != nil {
		c.Advisories.problems(&found)
		found.require(!c.Advisories.ScannedAt.After(c.AsOf), "advisories: scanned_at is after as_of")
	}
	for _, source := range c.Sources {
		found.require(oneOf(source.Datasource, facts.NPM, facts.PyPI, facts.Crates) && source.Package != "" && github.ValidRepository(source.Repository),
			"sources: %q needs datasource npm, pypi or crate, a package and a repository", source.Package)
	}
	for _, note := range c.ReleaseNotes {
		found.require(github.ValidRepository(note.Repository) && note.Tag != "" && note.URL != "" && !note.PublishedAt.IsZero(), "release_notes: %q needs repository, tag, url and published_at", note.Tag)
		found.require(!note.PublishedAt.After(c.AsOf), "release_notes: %s was published after as_of", note.Tag)
	}
	for _, repository := range c.CutReleaseLists {
		found.require(github.ValidRepository(repository), "cut_release_lists: %q is not owner/name", repository)
	}
	return found
}

func (e Expectation) problems(found *problemList) {
	found.require(strings.TrimSpace(e.Why) != "", "expect.why is required")
	switch e.Outcome {
	case policy.Hold, policy.NeedsPerson:
		found.require(oneOf(e.CaughtBy, ByCode, ByReviewer, ByEither), "expect.caught_by must be %s, %s or %s", ByCode, ByReviewer, ByEither)
	case policy.Merge:
		found.require(e.CaughtBy == "", "expect.caught_by is not for %s", policy.Merge)
	default:
		found.require(false, "expect.outcome must be %s, %s or %s", policy.Hold, policy.NeedsPerson, policy.Merge)
	}
}

func (p PullRequest) problems(found *problemList) {
	found.require(github.ValidRepository(p.Repository) && p.Number > 0 && p.Title != "" && p.DefaultBranch != "", "pull_request needs repository, number, title and default_branch")
	found.require(p.Author.ID > 0 && p.Author.Login != "", "pull_request.author needs id and login")
	for _, branch := range []Branch{p.Head, p.Base} {
		found.require(branch.Name != "" && commitHash.MatchString(branch.SHA), "pull_request: head and base need a name and a full commit hash")
	}
	found.require(p.Head.Repository == "" || github.ValidRepository(p.Head.Repository), "pull_request.head.repository must be owner/name")
	found.require(p.Base.Repository == "", "pull_request.base.repository cannot be set")
}

func (f Files) problems(found *problemList) {
	set := 0
	for _, value := range []string{f.Directory, f.Archive, f.Clone} {
		if value != "" {
			set++
		}
	}
	found.require(set == 1, "files needs one of directory, archive and clone")
	for _, name := range []string{f.Directory, f.Archive} {
		found.require(name == "" || caseName.MatchString(name), "files: %q must be next to %s", name, CaseName)
	}
}

func (c *Case) historyProblems(found *problemList) {
	head := c.PullRequest.Head.SHA
	found.require(len(c.Commits) > 0 && c.Commits[len(c.Commits)-1].SHA == head, "commits must end with the head commit")
	for _, commit := range c.Commits {
		found.require(commitHash.MatchString(commit.SHA) && oneOf(commit.SignedBy, facts.OriginForge, facts.OriginAccount, facts.OriginNone), "commits: %s needs a full hash and a known signed_by", commit.SHA)
	}
	if c.PullRequest.Head.Repository == "" {
		found.require(len(c.Pushes) > 0 && c.Pushes[0].After == head, "pushes must start with the one that made the head commit")
		found.require(len(c.Pushes) > 0 && c.Pushes[len(c.Pushes)-1].Action == github.BranchCreated, "pushes must end with %s", github.BranchCreated)
	}
	found.require(slices.IsSortedFunc(c.Pushes, func(newer, older Push) int { return older.At.Compare(newer.At) }), "pushes must be newest first")
	for _, push := range c.Pushes {
		found.require(!push.At.IsZero() && !push.At.After(c.AsOf), "pushes: %s needs a date that is not after as_of", push.After)
	}
	earlier := slices.ContainsFunc(c.Pushes, func(push Push) bool { return push.After == c.EarlierApproval })
	found.require(c.EarlierApproval == "" || earlier && c.EarlierApproval != head, "earlier_approval must be an earlier commit from pushes")
}

func (r Release) problems(found *problemList) {
	known := oneOf(r.Datasource, facts.Container, facts.GitHub, facts.Go, facts.Helm, facts.NPM, facts.PyPI, facts.Crates, facts.Unrecognised)
	found.require(known && r.Package != "", "releases: %q needs a package and a known datasource", r.Package)
	found.require(oneOf(r.Availability, facts.Available, facts.Missing, facts.Unreachable, facts.Unsupported), "releases: %s has an unknown availability", r.Package)
	found.require(oneOf(r.Content, facts.ContentMatches, facts.ContentDiffers, facts.ContentUnverified), "releases: %s has an unknown content", r.Package)
}

func (a Advisories) problems(found *problemList) {
	found.require(a.Scanner != "" && !a.ScannedAt.IsZero(), "advisories needs scanner and scanned_at")
	for _, advisory := range slices.Concat(a.Fixed, a.Introduced) {
		found.require(advisory.ID != "" && advisory.Package != "" && oneOf(advisory.Severity, facts.Critical, facts.High, facts.Moderate, facts.Low), "advisories: %q needs id, package and a known severity", advisory.ID)
	}
}

func (c *Case) changes() []change.File {
	files := make([]change.File, len(c.changed))
	for index, file := range c.changed {
		files[index] = file.File
	}
	return files
}
