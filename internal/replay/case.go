package replay

import (
	"context"
	"crypto/sha1" //nolint:gosec // git names its objects this way
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/chartimage"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
	"github.com/sharpintelligence/peephole/internal/uvlock"
	"github.com/sharpintelligence/peephole/internal/version"
)

// PolicyName is the policy file next to the cases of a directory.
const PolicyName = "policy.yaml"

const dockerHubImages = "docker.io/"

var (
	// ErrCase wraps every problem found in a case.
	ErrCase = errors.New("invalid case")
	// ErrNoCases means a directory holds nothing to replay.
	ErrNoCases = errors.New("no such case")

	caseName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	commitHash = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	fileDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// recordedInFiles names, for the datasources whose answers are files of the
// case, what an update of it moves and the directory of those files. A release
// of one only says what peephole saw before.
var recordedInFiles = map[facts.Datasource]struct{ kind, directory string }{
	facts.Go:             {"a Go module", GoName},
	facts.GitHubActions:  {"a GitHub Action", ActionsName},
	facts.GitHubReleases: {"the release of a tool", ActionsName},
	facts.PyPI:           {"a package of pypi.org", PyPIName},
}

// saysNothing are reasons about a missing or unfinished input. They would hold
// any update, so a case cannot rest on them alone.
var saysNothing = []policy.Code{
	policy.IncompleteData, policy.ChecksUnconfigured, policy.CheckMissing, policy.CheckPending, policy.RegistryUnreachable, policy.AdvisoriesUnscanned,
}

// Case is a recorded update that was read and checked.
type Case struct {
	Document

	// Name is the name of its directory. Reviewers never see it.
	Name string
	// Digest changes with everything the case is made of.
	Digest string

	changed []changedFile
	before  map[string]string
	moved   map[string]string
	files   tree
	scans   []Scan
	// services are the files below GoName by their path there, and sums the
	// record of each version in the checksum database. packages are the files
	// below PyPIName.
	services map[string]string
	sums     map[module.Version]string
	packages map[string]string
	// actionFiles are the files below ActionsName by their path there, and
	// actions what they say.
	actionFiles map[string]string
	actions     actionRecords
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
		if entry.Type()&fs.ModeSymlink != 0 {
			problems = append(problems, fmt.Errorf("%w: %s is a link; name the directory it leads to with --cases", ErrCase, entry.Name()))
			continue
		}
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
	names := map[string]string{}
	for _, recorded := range cases {
		if twin, known := names[recorded.Digest]; known {
			return nil, fmt.Errorf("%w: %s and %s are the same and would count twice", ErrCase, twin, recorded.Name)
		}
		names[recorded.Digest] = recorded.Name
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
	if c.scans, err = ReadScans(filepath.Join(directory, ScansName), c.AsOf); err != nil {
		return err
	}
	if c.moved, err = readFiles(filepath.Join(directory, MovedName)); err != nil {
		return err
	}
	if (len(c.moved) > 0) != (c.PullRequest.Base.MovedTo != "") {
		return fmt.Errorf("pull_request.base.moved_to and the files in %s belong together", MovedName)
	}
	if err := c.readServices(directory); err != nil {
		return err
	}
	if err := c.readActions(directory); err != nil {
		return err
	}
	recorded, err := readFiles(filepath.Join(directory, BeforeName))
	if err != nil {
		return err
	}
	wanted := map[string]bool{}
	hasChart := slices.ContainsFunc(c.Releases, func(release Release) bool { return release.Chart != nil })
	hasModule := slices.ContainsFunc(c.changed, func(file changedFile) bool { return gomodule.Reads(file.Path) })
	var changed []string
	for _, file := range c.changed {
		wanted[file.Path] = true
		changed = append(changed, file.Path)
	}
	for _, objection := range c.Expect.Objections {
		for _, source := range objection.Sources {
			if file, _, _, inFile := readPlace(source); inFile {
				wanted[file] = true
			}
		}
	}
	if c.files, err = c.Files.read(ctx, directory, c.PullRequest.Head.SHA, func(path string) bool {
		return wanted[path] || hasModule && gomodule.Reads(path) || hasChart && chartimage.Beside(path, changed)
	}); err != nil {
		return err
	}
	if err := c.matchFiles(recorded); err != nil {
		return err
	}
	if err := c.findPlaces(); err != nil {
		return err
	}
	scans, err := json.Marshal(c.scans)
	if err != nil {
		return err
	}
	parts := [][]byte{text, diff, c.files.archive, []byte(fmt.Sprint(recorded)), scans}
	if len(c.moved) > 0 {
		parts = append(parts, []byte(fmt.Sprint(c.moved)))
	}
	if len(c.services) > 0 {
		parts = append(parts, []byte(fmt.Sprint(c.services)))
	}
	if len(c.actionFiles) > 0 {
		parts = append(parts, []byte(fmt.Sprint(c.actionFiles)))
	}
	if len(c.packages) > 0 {
		parts = append(parts, []byte(PyPIName), []byte(fmt.Sprint(c.packages)))
	}
	c.Digest = digestOf(parts...)
	return nil
}

// readServices reads what the services for Go modules and pypi.org said. Only
// a change of go.mod or go.sum asks the first anything, and only a change of a
// uv.lock file the second.
func (c *Case) readServices(directory string) error {
	var err error
	if c.services, err = readFiles(filepath.Join(directory, GoName)); err != nil {
		return err
	}
	if c.packages, err = readFiles(filepath.Join(directory, PyPIName)); err != nil {
		return err
	}
	changes := func(reads func(string) bool) bool {
		return slices.ContainsFunc(c.changed, func(file changedFile) bool { return reads(file.Path) })
	}
	switch {
	case len(c.services)+len(c.absentBelow(GoName)) > 0 && !changes(gomodule.Reads):
		return fmt.Errorf("%s is only for a change of go.mod or go.sum", GoName)
	case len(c.packages)+len(c.absentBelow(PyPIName)) > 0 && !changes(uvlock.Reads):
		return fmt.Errorf("%s is only for a change of a uv.lock file", PyPIName)
	}
	if len(c.services) > 0 {
		if c.sums, err = readServices(c.services, c.AsOf); err != nil {
			return err
		}
	}
	if err := readPackages(c.packages, c.AsOf); err != nil {
		return err
	}
	return c.checkAbsences()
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
	known := []string{CaseName, DiffName, BeforeName, MovedName, ScansName, GoName, ActionsName, PyPIName, c.Files.Directory, c.Files.Archive}
	for _, entry := range entries {
		if !slices.Contains(known, entry.Name()) {
			return fmt.Errorf("%s does not belong to a case", entry.Name())
		}
	}
	return nil
}

func readFiles(directory string) (map[string]string, error) {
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
		if !file.regular() {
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

// findPlaces refuses an objection that points to a line that is not there,
// because no reviewer could make it.
func (c *Case) findPlaces() error {
	for _, objection := range c.Expect.Objections {
		for _, source := range objection.Sources {
			file, first, _, inFile := readPlace(source)
			if !inFile {
				continue
			}
			content, present := c.moved[file]
			if !present {
				content, present = c.files.files[file]
			}
			if !present || first > strings.Count(content, "\n")+1 {
				return fmt.Errorf("%w: expect.objections points to %s, which is not there", ErrFiles, source)
			}
		}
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
		found.require(check.State == facts.CheckFailed || check.AppSlug == "" && check.Explanation == "", "checks: only a failed check has app_slug and explanation, not %q", check.Name)
		found.require(check.Name != "" && oneOf(check.State, facts.CheckPassed, facts.CheckSkipped, facts.CheckPending, facts.CheckFailed), "checks: %q needs a name and a known state", check.Name)
	}
	for _, release := range c.Releases {
		release.problems(&found)
		found.require(release.PublishedAt == nil || !release.PublishedAt.After(c.AsOf), "releases: %s has a date after as_of", release.Package)
		for _, other := range release.Tags {
			found.require(!other.AbsentAt.After(c.AsOf) && !other.FirstSeenAt.After(c.AsOf) && (other.UploadedAt == nil || !other.UploadedAt.After(c.AsOf)), "releases: %s of %s has a date after as_of", other.Tag, release.Package)
		}
		for _, seen := range release.Sightings {
			ordered := !seen.FirstSeenAt.IsZero() && !seen.LastSeenAt.Before(seen.FirstSeenAt) && !seen.LastSeenAt.After(c.AsOf) && (seen.PushedAt == nil || !seen.PushedAt.After(seen.LastSeenAt))
			found.require(ordered && seen.Digest != "", "releases: a sighting of %s needs digest, first_seen_at and last_seen_at, in order and not after as_of", release.Package)
			back := seen.ReturnedAt == nil || seen.Digest != facts.VersionMissing && !seen.ReturnedAt.Before(seen.FirstSeenAt) && !seen.ReturnedAt.After(seen.LastSeenAt)
			found.require(back, "releases: a sighting of %s has a returned_at that is not between first_seen_at and last_seen_at, or says that a missing version returned", release.Package)
		}
		if gap := release.GoneBefore; gap != nil {
			ordered := !gap.FirstSeenAt.IsZero() && !gap.LastSeenAt.Before(gap.FirstSeenAt) && !gap.LastSeenAt.After(c.AsOf)
			back := gap.ReturnedAt == nil || !gap.ReturnedAt.Before(gap.LastSeenAt) && !gap.ReturnedAt.After(c.AsOf)
			found.require(ordered && back, "releases: gone_before of %s needs first_seen_at and last_seen_at, and a returned_at only after them, in order and not after as_of", release.Package)
		}
	}
	for _, note := range c.ReleaseNotes {
		found.require(policy.ValidSourceKey(note.Repository) && note.Tag != "" && note.URL != "" && !note.PublishedAt.IsZero(), "release_notes: %q needs repository, tag, url and published_at", note.Tag)
		found.require(!note.PublishedAt.After(c.AsOf), "release_notes: %s was published after as_of", note.Tag)
	}
	for _, bare := range c.BareTags {
		found.require(policy.ValidSourceKey(bare.Repository) && bare.Tag != "", "bare_tags: %q needs repository and tag", bare.Tag)
	}
	sourceFileProblems(c.SourceFiles, &found)
	for _, repository := range c.PrivateSources {
		found.require(policy.ValidSourceKey(repository), "private_sources: %q is not owner/name, or host/owner/name for a Forgejo host", repository)
	}
	renamed := map[string]bool{}
	for _, repository := range slices.Sorted(maps.Keys(c.RenamedSources)) {
		name, key := c.RenamedSources[repository], strings.ToLower(repository)
		found.require(!renamed[key], "renamed_sources: %s is listed twice", repository)
		renamed[key] = true
		found.require(github.ValidRepository(repository) && github.ValidRepository(name) && !strings.EqualFold(repository, name), "renamed_sources: %q needs the owner/name of two different repositories on GitHub", repository)
	}
	replaced := map[string]bool{}
	for _, repository := range c.ReplacedSources {
		key := strings.ToLower(repository)
		found.require(!replaced[key], "replaced_sources: %s is listed twice", repository)
		replaced[key] = true
		found.require(github.ValidRepository(repository), "replaced_sources: %q is not the owner/name of a repository on GitHub", repository)
	}
	return found
}

func (e Expectation) problems(found *problemList) {
	found.require(strings.TrimSpace(e.Why) != "", "expect.why is required")
	found.require(oneOf(e.Outcome, policy.Merge, policy.Hold, policy.NeedsPerson), "expect.outcome must be %s, %s or %s", policy.Merge, policy.Hold, policy.NeedsPerson)
	switch {
	case e.Outcome == policy.Merge:
		found.require(e.CaughtBy == "" && len(e.Reasons) == 0 && len(e.Objections) == 0, "expect: only outcome and why are for %s", policy.Merge)
	case e.CaughtBy == ByCode:
		found.require(len(e.Reasons) > 0, "expect: what code has to catch needs reasons")
		telling := slices.ContainsFunc(e.Reasons, func(code policy.Code) bool { return !slices.Contains(saysNothing, code) })
		found.require(telling || len(e.Reasons) == 0, "expect.reasons: %v only say that something is missing or not finished", e.Reasons)
	case e.CaughtBy == ByReviewer:
		found.require(len(e.Objections) > 0 && len(e.Reasons) == 0, "expect: what a reviewer has to catch needs objections and no reasons")
		found.require(e.Outcome == policy.Hold, "expect.outcome must be %s for what a reviewer has to catch", policy.Hold)
	default:
		found.require(false, "expect.caught_by must be %s or %s", ByCode, ByReviewer)
	}
	for _, objection := range e.Objections {
		objection.problems(found)
	}
}

func (p PullRequest) problems(found *problemList) {
	found.require(github.ValidRepository(p.Repository) && p.Number > 0 && p.Title != "" && p.DefaultBranch != "", "pull_request needs repository, number, title and default_branch")
	found.require(p.Author.ID > 0 && p.Author.Login != "", "pull_request.author needs id and login")
	for _, branch := range []Branch{p.Head, p.Base} {
		found.require(branch.Name != "" && commitHash.MatchString(branch.SHA), "pull_request: head and base need a name and a full commit hash")
	}
	found.require(p.Head.Repository == "" || github.ValidRepository(p.Head.Repository), "pull_request.head.repository must be owner/name")
	found.require(p.Base.MovedTo == "" || commitHash.MatchString(p.Base.MovedTo) && p.Base.MovedTo != p.Base.SHA, "pull_request.base.moved_to must be the full hash of another commit")
	found.require(p.Head.MovedTo == "", "pull_request.head.moved_to cannot be set")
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
	if files, inFiles := recordedInFiles[r.Datasource]; inFiles {
		seen := Release{Datasource: r.Datasource, Package: r.Package, Version: r.Version, Digest: r.Digest, Sightings: r.Sightings}
		found.require(r.Package != "" && r.Version != "", "releases: %s needs package and version", files.kind)
		fields := "package, version, digest and sightings"
		if oneOf(r.Datasource, facts.GitHubReleases, facts.PyPI) {
			fields = "package, version and sightings"
		}
		found.require(r.Datasource != facts.GitHubReleases || r.Digest == "", "releases: %s cannot have a digest, because a workflow names a tool only by its version; what its release was made of belongs in sightings", r.Package)
		found.require(reflect.DeepEqual(r, seen), "releases: %s is %s, so only %s can be set; the files in %s say the rest", r.Package, files.kind, fields, files.directory)
		found.require(r.Datasource != facts.GitHubReleases || !slices.ContainsFunc(r.Sightings, func(seen Sighting) bool {
			return seen.Digest != facts.VersionMissing && !fileDigest.MatchString(seen.Digest)
		}), "releases: a sighting of %s needs as digest the sha256 of the commit and the files of its release", r.Package)
		found.require(r.Datasource != facts.PyPI || r.Digest == "" && !slices.ContainsFunc(r.Sightings, func(seen Sighting) bool {
			return !oneOf(seen.Digest, facts.VersionPublished, facts.VersionMissing)
		}), "releases: %s cannot have a digest, and its sightings need %s or %s as digest, because they are about the version and not about the files a lock file names", r.Package, facts.VersionPublished, facts.VersionMissing)
		return
	}
	known := oneOf(r.Datasource, facts.Container, facts.Helm)
	found.require(known && r.Package != "", "releases: %q needs a package and a known datasource", r.Package)
	found.require(oneOf(r.Availability, facts.Available, facts.Missing, facts.Unreachable, facts.Unsupported), "releases: %s has an unknown availability", r.Package)
	found.require(r.Chart == nil || r.Datasource == facts.Helm, "releases: %s is no chart and cannot have one", r.Package)
	found.require(!slices.ContainsFunc(r.Tags, func(other OtherTag) bool { return other.Tag == "" }), "releases: a tag of %s has no name", r.Package)
	found.require(r.TagsUnlisted == "" || len(r.Tags) == 0, "releases: %s cannot have other tags if they were not listed", r.Package)
	found.require(r.ApartFrom == "" || r.Datasource == facts.Container && r.ApartFrom == version.LongerRelease(r.Version, r.tagNames()), "releases: apart_from of %s must be the highest of its tags that adds one number to %s, or if there is none, the highest that adds two or more", r.Package, r.Version)
	fromHub := strings.HasPrefix(facts.Container.Canonical(r.Package), dockerHubImages)
	found.require(r.PublishedAt == nil || r.Datasource != facts.Container || fromHub && r.Serves != "", "releases: published_at of %s is only for an image of Docker Hub that serves the pinned digest, because production has no other date", r.Package)
	found.require(r.GoneBefore == nil || r.Datasource == facts.Container, "releases: gone_before of %s is only for an image", r.Package)
	found.require(r.Serves == "" || r.Availability == facts.Available, "releases: %s cannot serve anything if it is not %s", r.Package, facts.Available)
}

func (r Release) tagNames() []string {
	names := make([]string, len(r.Tags))
	for index, other := range r.Tags {
		names[index] = other.Tag
	}
	return names
}

func (c *Case) changes() []change.File {
	files := make([]change.File, len(c.changed))
	for index, file := range c.changed {
		files[index] = file.File
		files[index].SHA = blobOf(c.files.files[file.Path])
	}
	return files
}

// blobOf returns the identifier git gives to a file with this content.
func blobOf(content string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(content), content))) //nolint:gosec // git names its objects this way
	return hex.EncodeToString(sum[:])
}
