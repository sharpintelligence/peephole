package rootfs

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Types of entry, as Syft names them. Others are devices and the like.
const (
	Regular   = "RegularFile"
	Directory = "Directory"
	Link      = "SymbolicLink"
)

// Entry is what is known about one path of an image. Mode, with the digits of
// the octal number as Syft writes them, User and Group are only compared.
// Checksums are others than Digest, in the spelling package databases use.
// Content is needed for the files of ReadPatterns alone.
type Entry struct {
	Type      string
	Mode      int
	User      int
	Group     int
	Target    string
	Digest    string
	Checksums []string
	Content   []byte
}

// ChangeKind says how a path differs between two images.
type ChangeKind string

// Kinds of change. OtherProperties means another type, mode, owner or group.
// Unlisted is a file of an updated package that does not have the checksum
// its package database lists, or has none there. Claimed is a path that
// belonged to another package or to none before.
const (
	Added           ChangeKind = "added"
	Removed         ChangeKind = "gone"
	OtherContent    ChangeKind = "content"
	OtherProperties ChangeKind = "properties"
	Unlisted        ChangeKind = "unlisted"
	Claimed         ChangeKind = "claimed"
)

// Kinds of change of files that are read, and only of ordinary files that are
// no programs. The old and the new one are both text, an xz archive of text or
// what ldconfig remembers of the libraries it saw. Or everything else in them is
// the same, apart from the version of ldconfig in its cache, days of password
// changes, or comments.
const (
	AddedText        ChangeKind = "added-text"
	OtherText        ChangeKind = "text"
	AddedArchive     ChangeKind = "added-archive"
	GoneArchive      ChangeKind = "gone-archive"
	OtherArchive     ChangeKind = "archive"
	OtherLibraryScan ChangeKind = "library-scan"
	OtherGenerator   ChangeKind = "generator"
	OtherDates       ChangeKind = "dates"
	OtherComments    ChangeKind = "comments"
)

// Kinds of change of the one directory that may come and go. There is nothing
// in it, and its mode and owner are those of Debian.
const (
	AddedEmpty ChangeKind = "added-empty"
	GoneEmpty  ChangeKind = "gone-empty"
)

// ChangeKinds lists all of them.
var ChangeKinds = []ChangeKind{
	Added, Removed, OtherContent, OtherProperties, Unlisted, Claimed,
	AddedText, OtherText, AddedArchive, GoneArchive, OtherArchive, OtherLibraryScan, OtherGenerator, OtherDates, OtherComments, AddedEmpty, GoneEmpty,
}

// FileChange is one path that differs.
type FileChange struct {
	Path string     `json:"path"`
	How  ChangeKind `json:"how"`
}

const (
	ordinaryModes = 777
	permissions   = 3
	decimalBase   = 10
)

// programDirectories hold what packages bring. A new file of an updated
// package anywhere else, such as in /etc, changes how the system is set up.
var programDirectories = regexp.MustCompile(`^/(?:usr|bin|sbin|lib|lib32|lib64|libx32)/`)

// Add records a path of the image.
func (i *Image) Add(name string, entry Entry) {
	i.entries[path.Clean(name)] = entry
}

// claims are the packages that list a path, each with the checksum it lists.
type claims map[string]string

// Own records that a package lists a path as its own. The checksum is empty
// if it lists none.
func (i *Image) Own(name, owner, checksum string) {
	name = path.Clean(name)
	if i.listed[name] == nil {
		i.listed[name] = claims{}
	}
	i.listed[name].add(owner, checksum)
}

func (c claims) add(owner, checksum string) {
	if c[owner] == "" {
		c[owner] = checksum
	}
}

// owners returns the claims on each path. A package may list a file through
// a linked directory, such as /bin/ls where /bin leads to /usr/bin.
func (i *Image) owners() map[string]claims {
	found := map[string]claims{}
	for name, listed := range i.listed {
		directory := path.Dir(name)
		for range maxLinks {
			next, linked := i.follow(directory)
			if !linked {
				break
			}
			directory = next
		}
		actual := path.Join(directory, path.Base(name))
		if found[actual] == nil {
			found[actual] = claims{}
		}
		for owner, checksum := range listed {
			found[actual].add(owner, checksum)
		}
	}
	return found
}

// CompareFiles lists every path that differs, except the files of packages in
// moved, which have another version than before. Those are only counted if
// nothing but the update explains them.
func CompareFiles(before, after *Image, moved map[string]bool) (changed []FileChange, replaced int) {
	oldOwners, newOwners := before.owners(), after.owners()
	paths := maps.Clone(before.entries)
	maps.Copy(paths, after.entries)
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		old, existed := before.entries[name]
		current, exists := after.entries[name]
		place := comparedPath{name: name, before: oldOwners[name], after: newOwners[name], moved: moved}
		var how ChangeKind
		switch {
		case !existed:
			if how = place.added(current); how == Added {
				how = after.comesAndGoes(name, AddedArchive, AddedEmpty, Added)
			}
		case !exists:
			if how = place.removed(); how == Removed {
				how = before.comesAndGoes(name, GoneArchive, GoneEmpty, Removed)
			}
		default:
			how = place.changed(old, current)
		}
		if how == byUpdate {
			replaced++
		} else if how != "" {
			changed = append(changed, FileChange{Path: name, How: how})
		}
	}
	return changed, replaced
}

// Debian creates both of these in some builds and not in others.
const (
	solverLog        = "/var/log/apt/eipp.log.xz"
	debconfDirectory = "/var/cache/debconf/tmp.ci"

	// debconfMode is drwxrwxr-x as Syft writes it.
	debconfMode = 20000000775
)

// comesAndGoes recognises the one archive and the one directory that may come and
// go. Anything else with their names is other.
func (i *Image) comesAndGoes(name string, archive, empty, other ChangeKind) ChangeKind {
	entry := i.entries[name]
	switch {
	case entry.User != 0 || entry.Group != 0:
		return other
	case name == solverLog && entry.isPlain() && isArchive(entry.Content):
		return archive
	case name == debconfDirectory && entry.Type == Directory && entry.Mode == debconfMode && !i.hasBelow(name):
		return empty
	default:
		return other
	}
}

func (i *Image) hasBelow(directory string) bool {
	for name := range i.entries {
		if strings.HasPrefix(name, directory+"/") {
			return true
		}
	}
	return false
}

// byUpdate means that a path differs because its package was updated.
const byUpdate ChangeKind = "update"

type comparedPath struct {
	name   string
	before claims
	after  claims
	moved  map[string]bool
}

// allMoved reports whether a path has owners and all of them were updated.
func (p comparedPath) allMoved(owners claims) bool {
	for owner := range owners {
		if !p.moved[owner] {
			return false
		}
	}
	return len(owners) > 0
}

func (p comparedPath) added(current Entry) ChangeKind {
	if p.allMoved(p.after) {
		switch known := current.Type == Directory || current.Type == Link || current.Type == Regular && current.Mode <= ordinaryModes; {
		case !known || !programDirectories.MatchString(p.name):
			return Added
		case !current.isListed(p.after):
			return Unlisted
		default:
			return byUpdate
		}
	}
	if check, listed := checkOf(p.name); listed && check.how == OtherText && current.isPlain() && isText(current.Content) {
		return AddedText
	}
	return Added
}

func (p comparedPath) removed() ChangeKind {
	if p.allMoved(p.before) {
		return byUpdate
	}
	return Removed
}

func (p comparedPath) changed(old, current Entry) ChangeKind {
	if old.same(current) {
		return ""
	}
	samePlace := old.sameProperties(current) || old.Type != current.Type && old.isFile() && current.isFile()
	updated := p.allMoved(p.after)
	switch {
	case !samePlace, old.Type != current.Type && !updated:
		return OtherProperties
	case updated && !maps.EqualFunc(p.before, p.after, func(string, string) bool { return true }):
		return Claimed
	case updated && !current.isListed(p.after):
		return Unlisted
	case updated:
		return byUpdate
	}
	if check, listed := checkOf(p.name); listed && current.isPlain() && check.fits(old.Content, current.Content) && (check.how != OtherArchive || current.User == 0 && current.Group == 0) {
		return check.how
	}
	return OtherContent
}

// isFile is true for a file and a link, which packages replace by each other.
func (e Entry) isFile() bool {
	return e.Type == Regular || e.Type == Link
}

// isPlain is true for an ordinary file that nobody can execute.
func (e Entry) isPlain() bool {
	if e.Type != Regular || e.Mode > ordinaryModes {
		return false
	}
	mode := e.Mode
	for range permissions {
		if mode%decimalBase%2 == 1 {
			return false
		}
		mode /= decimalBase
	}
	return true
}

// isListed reports whether a file has the checksum one of its packages
// lists. Links and directories have none.
func (e Entry) isListed(owners claims) bool {
	if e.Type != Regular {
		return true
	}
	return slices.ContainsFunc(slices.Collect(maps.Values(owners)), func(checksum string) bool {
		return slices.Contains(e.Checksums, checksum)
	})
}

func (e Entry) sameProperties(other Entry) bool {
	return e.Type == other.Type && e.Mode == other.Mode && e.User == other.User && e.Group == other.Group
}

// same is false for a file that could not be read.
func (e Entry) same(other Entry) bool {
	return e.sameProperties(other) && e.Digest == other.Digest && e.Target == other.Target && (e.Type != Regular || e.Digest != "")
}
