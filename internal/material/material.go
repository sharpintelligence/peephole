// Package material collects the text a reviewer reads about one change: the
// diff, what upstream wrote about the releases, and the lines of the
// repository that mention what is updated.
package material

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	maxDiffBytes = 256 << 10
	maxUpdates   = 20

	archiveTooLarge = "the repository is too large to search"
	archiveBroken   = "the files of the repository could not be read"
	diffCut         = "a file's diff is cut"
	diffMissing     = "a file has no diff"
	searchFailed    = "the repository could not be searched again for what belongs together with this change"
	searchUnknown   = "it is not known which state of the repository the reviewer saw"
	searchDiffers   = "the base branch changed what the reviewer was shown, so the change is reviewed again"
	comparisonEnded = "the images were compared again with another result, so the change is reviewed again"
	tooManyUpdates  = "there are too many updates to fetch release notes for all of them"
	noUpdate        = "no update is recognised in this change, so it is not known which releases it brings"
	partNotRead     = "a part of this change is not recognised as an update, so it is not known which releases it brings"
	descriptionCut  = "the text of the bot is longer than what is shown of it"
	factsIncomplete = "not everything about this change could be read, so it is not known which releases it brings"
)

// GitHub is the part of the GitHub client used here.
type GitHub interface {
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
	Archive(ctx context.Context, repository, sha string) ([]byte, error)
	Release(ctx context.Context, credentialRepository, upstream, tag string) (github.Release, error)
	Tags(ctx context.Context, credentialRepository, upstream, prefix string) ([]github.Tag, error)
	File(ctx context.Context, credentialRepository, upstream, object, path string) (github.File, error)
	BranchHead(ctx context.Context, repository, branch string) (string, error)
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
	Repository(ctx context.Context, credentialRepository, name string) (github.Repository, error)
}

// Forge is the part of the Forgejo client used here. It is asked only for a
// release source whose host the operator's policy names.
type Forge interface {
	Repository(ctx context.Context, host, name string) (github.Repository, error)
	Tags(ctx context.Context, host, name, prefix string) ([]github.Tag, error)
	Release(ctx context.Context, host, name, tag string) (github.Release, error)
}

// Store keeps the reviews.
type Store interface {
	SetOffered(ctx context.Context, lease store.Lease, subject facts.Subject, offered bool) (store.ReviewState, error)
	AddReview(ctx context.Context, lease store.Lease, snapshot facts.Snapshot, prepared store.Prepared) error
	AddObstacles(ctx context.Context, lease store.Lease, snapshot facts.Snapshot, obstacles []review.Obstacle, sources string) error
	ConfirmSearch(ctx context.Context, lease store.Lease, reviewID int64, baseSHA string) error
	VoidReview(ctx context.Context, lease store.Lease, reviewID int64) error
	RememberTag(ctx context.Context, proof store.TagProof) error
	RememberedTags(ctx context.Context, repository string) ([]store.TagProof, error)
}

// Desk offers changes to reviewers once their code checks have passed. It
// remembers the files of the repositories and serves one caller at a time.
type Desk struct {
	GitHub GitHub
	// Forge reads the release sources on Forgejo hosts. Without it such a
	// source counts as not known.
	Forge   Forge
	Store   Store
	Policy  *policy.Policy
	Sources string
	// GitHubCom says that GitHub is github.com itself. Only there is
	// owner/name the repository the go command reads github.com/owner/name
	// from, and the one that ghcr.io/owner/name belongs to. So only then does
	// the name of a module or an image say where its releases are.
	GitHubCom bool

	merges    map[string]github.Comparison
	trees     map[string][]github.TreeEntry
	treeFiles int
	kept      map[string]*kept
}

// Offer makes a change available to runners if only a verdict is missing, and
// withdraws it otherwise. The material is collected once for each review. When
// code finds a pin that was left behind, or the material can never be complete,
// no reviewer is asked and the returned decision sends the change to a person.
//
// The repository is searched again whenever the base branch moved, before a
// review is handed out and before an approval counts. The git tags that prove
// a version, under which release notes were read or between which a changelog
// file was compared, are compared with their first use at the same moments, so
// not while an approved change soaks. The decision is usable even with an error.
func (d *Desk) Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error) {
	awaits := decision.AwaitsReview()
	state, err := d.Store.SetOffered(ctx, lease, snapshot.Subject, awaits)
	if err != nil {
		return decision.WithoutApproval(searchFailed), err
	}
	reviewed := state.ReviewID != 0 && (awaits || decision.Outcome == policy.Merge)
	if len(state.Obstacles) > 0 {
		return decision.WithObstacles(state.Obstacles), nil
	}
	if state.Missing || reviewed {
		moved, err := d.movedProofs(ctx, snapshot)
		if err != nil {
			return decision.WithoutApproval(proofUnknown), fmt.Errorf("look at git tags again: %w", err)
		}
		if len(moved) > 0 {
			return d.refuse(ctx, lease, decision, snapshot, state, moved)
		}
	}
	switch {
	case state.Missing:
		return d.open(ctx, lease, decision, snapshot)
	case reviewed && len(decision.Verdict.EndedComparisons(snapshot.Advisories)) > 0:
		return decision.WithoutApproval(comparisonEnded), d.Store.VoidReview(ctx, lease, state.ReviewID)
	case reviewed:
		return d.searchAgain(ctx, lease, decision, snapshot, state)
	case decision.Outcome == policy.Merge:
		return decision.WithoutApproval(searchUnknown), nil
	default:
		return decision, nil
	}
}

// refuse ends the review of a change and sends it to a person.
func (d *Desk) refuse(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, state store.ReviewState, obstacles []review.Obstacle) (policy.Decision, error) {
	decision = decision.WithObstacles(obstacles)
	if state.ReviewID != 0 {
		if err := d.Store.VoidReview(ctx, lease, state.ReviewID); err != nil {
			return decision, err
		}
	}
	return decision, d.Store.AddObstacles(ctx, lease, snapshot, obstacles, d.Sources)
}

// Preparation is what a reviewer would be given about a change. With
// Obstacles no reviewer is asked. Unknown says why it is not known what the
// merge will contain, and then nothing else is set.
type Preparation struct {
	Material  review.Material
	Bundles   []review.Bundle
	Obstacles []review.Obstacle
	Unknown   string

	proofs  []store.TagProof
	search  string
	baseSHA string
}

// Prepare collects everything a reviewer gets and searches the repository for
// what was left behind. It stores nothing.
func (d *Desk) Prepare(ctx context.Context, snapshot facts.Snapshot) (Preparation, error) {
	found, err := d.search(ctx, snapshot, "")
	if err != nil {
		return Preparation{}, fmt.Errorf("search the repository: %w", err)
	}
	if found.unknown != "" {
		return Preparation{Unknown: found.unknown}, nil
	}
	material, proofs, err := d.collect(ctx, snapshot)
	if err != nil {
		return Preparation{}, fmt.Errorf("collect review material: %w", err)
	}
	material.Mentions, material.OtherLines, material.NotShown, material.Mounted = found.Mentions, found.OtherLines, found.NotShown, found.Mounted
	material.Gaps = append(material.Gaps, found.Gaps...)
	if d.Policy.ReviewersJudge(snapshot.Subject.Repository) {
		leaveToReviewer(&material, snapshot, d.Policy.LeftToReviewer(snapshot))
	}
	bundles, err := review.NewBundles(snapshot, material)
	if err != nil {
		return Preparation{}, err
	}
	digest, err := found.digest()
	if err != nil {
		return Preparation{}, err
	}
	return Preparation{Material: material, Bundles: bundles, Obstacles: slices.Concat(found.LeftBehind, review.Obstacles(bundles)), proofs: proofs, search: digest, baseSHA: found.baseSHA}, nil
}

func (d *Desk) open(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error) {
	prepared, err := d.Prepare(ctx, snapshot)
	if err != nil {
		return decision, err
	}
	if prepared.Unknown != "" {
		return decision.WithChangedBase(prepared.Unknown), nil
	}
	for _, proof := range prepared.proofs {
		if err := d.Store.RememberTag(ctx, proof); err != nil {
			return decision, err
		}
	}
	if obstacles := prepared.Obstacles; len(obstacles) > 0 {
		return decision.WithObstacles(obstacles), d.Store.AddObstacles(ctx, lease, snapshot, obstacles, d.Sources)
	}
	return decision, d.Store.AddReview(ctx, lease, snapshot, store.Prepared{Material: prepared.Material, Sources: d.Sources, Search: prepared.search, BaseSHA: prepared.baseSHA})
}

// searchAgain compares what the repository says now with what the reviewer
// was shown. A difference ends the review, and the next poll starts another.
func (d *Desk) searchAgain(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, state store.ReviewState) (policy.Decision, error) {
	found, err := d.search(ctx, snapshot, state.BaseSHA)
	if err != nil {
		return decision.WithoutApproval(searchFailed), fmt.Errorf("search the repository: %w", err)
	}
	if found.unchanged {
		return searchedAt(decision, found.baseSHA), nil
	}
	if found.unknown != "" {
		return decision.WithChangedBase(found.unknown), d.Store.VoidReview(ctx, lease, state.ReviewID)
	}
	digest, err := found.digest()
	if err != nil {
		return decision.WithoutApproval(searchFailed), err
	}
	if digest != state.Search {
		return decision.WithoutApproval(searchDiffers), d.Store.VoidReview(ctx, lease, state.ReviewID)
	}
	if err := d.Store.ConfirmSearch(ctx, lease, state.ReviewID, found.baseSHA); err != nil {
		return decision.WithoutApproval(searchFailed), err
	}
	return searchedAt(decision, found.baseSHA), nil
}

// searchedAt names the commit of the base branch that an approval rests on.
// Other decisions do not change with it.
func searchedAt(decision policy.Decision, base string) policy.Decision {
	if decision.Outcome == policy.Merge {
		decision.SearchedBase = base
	}
	return decision
}

// collect fails when something may work next time, such as GitHub not
// answering. What will stay missing becomes a gap.
func (d *Desk) collect(ctx context.Context, snapshot facts.Snapshot) (review.Material, []store.TagProof, error) {
	material := review.Material{Diff: []review.FileDiff{}, ReleaseNotes: []review.ReleaseNote{}, Mentions: []review.Mention{}, OtherLines: []review.Mention{}, NotShown: []review.NotShown{}, Gaps: []review.Gap{}, Findings: []review.Finding{}, Contents: []review.Content{}}
	comparison, err := d.GitHub.Compare(ctx, snapshot.Subject.Repository, snapshot.BaseSHA, snapshot.Subject.HeadSHA)
	if err != nil {
		return review.Material{}, nil, err
	}
	addDiff(&material, comparison.Files)
	addUnread(&material, snapshot)
	var same []facts.Update
	var proofs []store.TagProof
	for index, update := range snapshot.Updates {
		if index >= maxUpdates {
			material.Miss(review.NotesSection, tooManyUpdates, describe(update))
			continue
		}
		if d.Policy.NeverBuilt(snapshot.Subject.Repository, update) {
			material.Unbuilt = append(material.Unbuilt, index+1)
			continue
		}
		used, err := d.addNotes(ctx, snapshot.Subject.Repository, update, scanOf(snapshot, update), index+1, &material)
		if err != nil {
			return review.Material{}, nil, err
		}
		if used.rebuilt {
			same = append(same, update)
		}
		proofs = append(proofs, used.proofs...)
	}
	establishRebuilds(&material, same, snapshot)
	addContents(&material, snapshot)
	return material, proofs, nil
}

// addUnread records that a change can bring releases that nobody recognised.
// Every unexpected line counts, because telling which of them can bring a
// release would mean to interpret what peephole does not read.
func addUnread(material *review.Material, snapshot facts.Snapshot) {
	if len(snapshot.Updates) == 0 {
		material.Miss(review.NotesSection, noUpdate, "")
		return
	}
	var paths []string
	for _, line := range snapshot.Unexpected {
		if !slices.Contains(paths, line.Path) {
			paths = append(paths, line.Path)
		}
	}
	for _, path := range paths {
		material.Miss(review.NotesSection, partNotRead, path)
	}
	for _, missing := range snapshot.Incomplete {
		material.Miss(review.NotesSection, factsIncomplete, missing)
	}
}

// leaveToReviewer hands over what code could not judge. Lines of the repository
// that were left out are named, and where no update is recognised they were
// found for nothing in particular, so none are shown. The bot's own description
// stands for release notes that code did not find. Without one those gaps stay.
func leaveToReviewer(material *review.Material, snapshot facts.Snapshot, reasons []string) {
	material.Unread = reasons
	nameless := len(snapshot.Updates) == 0
	if nameless {
		material.Mentions, material.OtherLines, material.NotShown = []review.Mention{}, []review.Mention{}, []review.NotShown{}
	}
	described := strings.TrimSpace(snapshot.Description) != ""
	material.Gaps = slices.DeleteFunc(material.Gaps, func(gap review.Gap) bool {
		switch {
		case gap.Section == review.NotesSection && described:
			if gap.Reason != noUpdate && gap.Reason != partNotRead {
				material.Unread = append(material.Unread, strings.TrimSpace("release notes: "+gap.Reason+" "+gap.Detail))
			}
			return true
		case gap.Section == review.MentionsSection:
			if !nameless {
				material.Unread = append(material.Unread, strings.TrimSpace("lines of the repository: "+gap.Reason+" "+gap.Detail))
			}
			return true
		default:
			return false
		}
	})
	if len(material.Unread) == 0 {
		return
	}
	if hosts := hostsAdded(material.Diff); len(hosts) > 0 {
		material.Unread = slices.Insert(material.Unread, 0, newHosts+strings.Join(hosts, ", "))
	}
	if !described {
		return
	}
	if len(snapshot.Description) >= facts.MaxDescription-utf8.UTFMax {
		material.Unread = append(material.Unread, descriptionCut)
	}
	material.ReleaseNotes = append(material.ReleaseNotes, review.ReleaseNote{Package: "what the bot wrote about this pull request", URL: snapshot.URL, Text: review.Visible(snapshot.Description)})
}

// searched is what the repository says about the updates once they are merged.
type searched struct {
	Mentions   []review.Mention
	OtherLines []review.Mention
	NotShown   []review.NotShown
	Mounted    []review.MountedFile
	Gaps       []review.Gap
	LeftBehind []review.Obstacle

	baseSHA   string
	unchanged bool
	unknown   string
}

func (s searched) digest() (string, error) {
	encoded, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// search reads the files as they will be after the merge into the current base
// branch. When that still is knownBase, nothing can have changed.
func (d *Desk) search(ctx context.Context, snapshot facts.Snapshot, knownBase string) (searched, error) {
	subject := snapshot.Subject
	base, err := d.GitHub.BranchHead(ctx, subject.Repository, subject.BaseBranch)
	if err != nil {
		return searched{}, err
	}
	if knownBase != "" && base == knownBase {
		return searched{baseSHA: base, unchanged: true}, nil
	}
	result, err := d.merge(ctx, snapshot, base)
	if err == nil && result.unknown != "" {
		return searched{baseSHA: base, unknown: result.unknown}, nil
	}
	found := review.Material{Mentions: []review.Mention{}, OtherLines: []review.Mention{}, NotShown: []review.NotShown{}}
	var leftBehind []review.Obstacle
	if err == nil {
		leftBehind, err = d.addMentions(ctx, &found, result.files, base, snapshot)
	}
	switch {
	case errors.Is(err, errBrokenArchive), errors.Is(err, errTooManyFiles), errors.Is(err, errWrongContent):
		found.Miss(review.MentionsSection, archiveBroken, "")
	case errors.Is(err, errTooLarge):
		found.Miss(review.MentionsSection, archiveTooLarge, "")
	case err != nil:
		return searched{}, err
	}
	return searched{Mentions: found.Mentions, OtherLines: found.OtherLines, NotShown: found.NotShown, Mounted: found.Mounted, Gaps: found.Gaps, LeftBehind: leftBehind, baseSHA: base}, nil
}

func addDiff(material *review.Material, files []change.File) {
	left := maxDiffBytes
	for _, file := range files {
		patch := review.Visible(file.Patch)
		if patch == "" {
			material.Miss(review.DiffSection, diffMissing, file.Path)
		}
		if len(patch) > left {
			material.Miss(review.DiffSection, diffCut, file.Path)
			patch = review.Cut(patch, left)
		}
		left = max(0, left-len(patch))
		material.Diff = append(material.Diff, review.FileDiff{Path: review.Visible(file.Path), Patch: patch})
	}
}

func describe(update facts.Update) string {
	return review.Visible(strings.TrimSpace(update.Package + " " + update.NewVersion))
}
