package facts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ClockTolerance is how far a time from another machine, such as the date of
// advisory data, may lie in the future and still count as now.
const ClockTolerance = 10 * time.Minute

// Severity of an advisory.
type Severity string

// Severities, as advisory databases name them. Unrated means that no database gives one.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Moderate Severity = "moderate"
	Low      Severity = "low"
	Unrated  Severity = "unknown"
)

var severityRanks = map[Severity]int{Low: 1, Moderate: 2, High: 3, Critical: 4}

// Rank orders severities. One that nobody rated is the lowest.
func (s Severity) Rank() int {
	return severityRanks[s]
}

// FixState says whether a fixed version of a vulnerable package exists.
type FixState string

// Fix states.
const (
	FixAvailable FixState = "available"
	NoFix        FixState = "none"
	WillNotFix   FixState = "refused"
	FixUnknown   FixState = "unknown"
)

// Advisory is one published vulnerability in one package inside an image.
// Aliases are other names of the same vulnerability. Exploited means that it
// is known to be used in attacks.
type Advisory struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases,omitempty"`
	Severity  Severity `json:"severity"`
	Exploited bool     `json:"known_exploited,omitempty"`
	Fix       FixState `json:"fix,omitempty"`
	Package   string   `json:"package"`
	URL       string   `json:"url,omitempty"`
}

// Counts are numbers of distinct vulnerabilities, however many packages have them.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
}

func (c Counts) total() int {
	return c.Critical + c.High
}

// Balance compares the critical and high vulnerabilities of the old and the
// new image for one platform. New counts those the old image does not have,
// and NewExploited those of any severity that are known to be exploited.
type Balance struct {
	Platform     string `json:"platform"`
	Before       Counts `json:"before"`
	After        Counts `json:"after"`
	New          Counts `json:"new"`
	NewExploited int    `json:"new_exploited,omitempty"`
}

// Worse reports whether the new image has more critical vulnerabilities, or
// as many of them and more high ones.
func (b Balance) Worse() bool {
	if b.After.Critical != b.Before.Critical {
		return b.After.Critical > b.Before.Critical
	}
	return b.After.High > b.Before.High
}

// Sentence explains the numbers without the platform.
func (b Balance) Sentence() string {
	var details []string
	switch b.New.Critical {
	case 0:
		if b.New.total() == 0 {
			break
		}
		details = append(details, "none critical")
	case b.New.total():
		details = append(details, "all critical")
	default:
		details = append(details, fmt.Sprintf("%d critical", b.New.Critical))
	}
	if b.NewExploited > 0 {
		details = append(details, fmt.Sprintf("%d known to be exploited", b.NewExploited))
	}
	if b.Before.Critical != b.After.Critical {
		details = append(details, fmt.Sprintf("critical alone: %d before, %d after", b.Before.Critical, b.After.Critical))
	}
	return strings.Join(append([]string{fmt.Sprintf("%d critical and high before, %d after; %d new", b.Before.total(), b.After.total(), b.New.total())}, details...), ", ")
}

// UpdateKey names one update within a change.
type UpdateKey struct {
	Datasource Datasource `json:"datasource"`
	Registry   string     `json:"registry,omitempty"`
	Package    string     `json:"package"`
	OldVersion string     `json:"old_version,omitempty"`
	NewVersion string     `json:"new_version,omitempty"`
	OldDigest  string     `json:"old_digest,omitempty"`
	NewDigest  string     `json:"new_digest,omitempty"`
}

// Key returns what tells this update apart from the others in its change.
func (u Update) Key() UpdateKey {
	return UpdateKey{
		Datasource: u.Datasource, Registry: u.Registry, Package: u.Package,
		OldVersion: u.OldVersion, NewVersion: u.NewVersion, OldDigest: u.OldDigest, NewDigest: u.NewDigest,
	}
}

// OnlyDigest reports whether the same tag got new content.
func (u Update) OnlyDigest() bool {
	return u.OldVersion != "" && u.OldVersion == u.NewVersion
}

// AdvisoryReport holds one entry for each update that was looked at. An
// update without an entry was not scanned.
type AdvisoryReport struct {
	Updates []UpdateAdvisories `json:"updates"`
}

// ImageChangeKind says how the contents of an image changed.
type ImageChangeKind string

// Kinds of change. PackagesJumped repeats those of PackagesUpdated that have a
// new major version, or a new minor version for a C library. SystemChanged
// means another distribution or another release of it.
const (
	PackagesAdded   ImageChangeKind = "packages-added"
	PackagesRemoved ImageChangeKind = "packages-removed"
	PackagesUpdated ImageChangeKind = "packages-updated"
	PackagesJumped  ImageChangeKind = "packages-jumped"
	ProgramsGone    ImageChangeKind = "programs-gone"
	SystemChanged   ImageChangeKind = "system-changed"
	SystemUnknown   ImageChangeKind = "system-unknown"
)

// Kinds of difference that only a rebuild under the same tag is checked for.
// PackagesNotOrdered are those whose versions differ or cannot be read, and
// no order of a distribution says which one is higher. PackagesOtherSeries have
// another major or minor version or another epoch, which a distribution release
// keeps. SettingsUnfamiliar are entries that peephole does not know, whether
// they changed or not.
const (
	PackagesLower       ImageChangeKind = "packages-lower"
	PackagesNotOrdered  ImageChangeKind = "packages-not-ordered"
	PackagesOtherSeries ImageChangeKind = "packages-other-series"
	ProgramsUnknown     ImageChangeKind = "programs-unknown"
	SettingsChanged     ImageChangeKind = "settings-changed"
	SettingsUnknown     ImageChangeKind = "settings-unknown"
	SettingsUnfamiliar  ImageChangeKind = "settings-unfamiliar"
	FilesDiffer         ImageChangeKind = "files-differ"
	FilesUnknown        ImageChangeKind = "files-unknown"
)

// Disruptive reports whether a change can break what runs in the image or
// uses it, although the image still has the same version.
func (k ImageChangeKind) Disruptive() bool {
	return k != PackagesAdded && k != PackagesUpdated
}

// ImageChange is one difference between the old and the new image. Names come
// from inside the images and can be fewer than Total.
type ImageChange struct {
	Kind      ImageChangeKind `json:"kind"`
	Platforms []string        `json:"platforms"`
	Names     []string        `json:"names"`
	Total     int             `json:"total"`
}

// Rebuild says whether new content under the same tag is explained by newer
// packages of the same distribution release. Against lists every difference
// that is not, and everything that is not known. Harmless lists the
// differences that are on a fixed list. Replaced counts the files of
// packages that have another version, on all platforms.
// Rules is the version of the rules that decided. Identical means that nothing
// at all differs on any platform, so that there is nothing to explain.
type Rebuild struct {
	Rules     int           `json:"rules"`
	Identical bool          `json:"identical,omitempty"`
	Against   []ImageChange `json:"against,omitempty"`
	Harmless  []ImageChange `json:"harmless,omitempty"`
	Replaced  int           `json:"replaced"`
}

// Explained reports whether nothing speaks against it. Without a comparison nothing is explained.
func (r *Rebuild) Explained() bool {
	return r != nil && len(r.Against) == 0
}

// RebuildBasis identifies what an explanation of this update rests on. It is a
// hash of the digests, of every change by name and of the whole Rebuild, which
// has the version of the rules in Rules. None of it may become a summary: a
// result that differs in any part has to end what rests on the earlier one. It
// is empty if nothing is explained.
func (u UpdateAdvisories) RebuildBasis() string {
	if !u.Rebuild.Explained() {
		return ""
	}
	encoded, err := json.Marshal(struct {
		Update  UpdateKey
		Changes []ImageChange
		Rebuild *Rebuild
	}{u.Update, u.Changes, u.Rebuild})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// UpdateAdvisories compares what a scanner reports for the old and the new
// version. If Unscanned is set it says why there is no result, and the lists
// mean nothing; Final means that waiting does not change that. Changes lists
// what differs between the contents of the images. DataFrom is how recent the advisory data is: when a
// scanner's copy was built, or when a database that is asked at every check answered. Fixed is
// information, not proof. Lost is what disappeared from the image, as a fact.
// Unreadable says what the scanner could judge in the old version only, and
// Broken which program is missing although something starts it. NotJudged
// says what could not be established. Rebuild is nil unless only the digest changed.
type UpdateAdvisories struct {
	Update     UpdateKey     `json:"update"`
	Unscanned  string        `json:"unscanned,omitempty"`
	Final      bool          `json:"final,omitempty"`
	Changes    []ImageChange `json:"changes,omitempty"`
	Rebuild    *Rebuild      `json:"rebuild,omitempty"`
	Scanner    string        `json:"scanner,omitempty"`
	ScannedAt  time.Time     `json:"scanned_at,omitzero"`
	DataFrom   time.Time     `json:"data_from,omitzero"`
	Balances   []Balance     `json:"balances,omitempty"`
	Fixed      []Advisory    `json:"fixed,omitempty"`
	Introduced []Advisory    `json:"introduced,omitempty"`
	Unchanged  []Advisory    `json:"unchanged,omitempty"`
	FixedNext  []Advisory    `json:"fixed_by_successor,omitempty"`
	Lost       []string      `json:"lost,omitempty"`
	Unreadable []string      `json:"unreadable,omitempty"`
	Broken     []string      `json:"broken,omitempty"`
	NotJudged  []string      `json:"not_judged,omitempty"`
}

// For returns the entry for an update, however its package name is spelled.
func (r *AdvisoryReport) For(update Update) (UpdateAdvisories, bool) {
	if r == nil {
		return UpdateAdvisories{}, false
	}
	for _, entry := range r.Updates {
		if wanted := update.Key(); wanted.Datasource.SamePackage(entry.Update.Package, wanted.Package) {
			wanted.Package = entry.Update.Package
			if entry.Update == wanted {
				return entry, true
			}
		}
	}
	return UpdateAdvisories{}, false
}
