package rootfs

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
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
// its package database lists, or has none there. Redirected is a link of an
// updated package that leads to anything but a file of the same package whose
// name begins with its own, or any link that leads nowhere now and did not
// before. Missing is a file that an updated package lists and the image does
// not have. Claimed is a path that
// belonged to another package or to none before.
const (
	Added           ChangeKind = "added"
	Removed         ChangeKind = "gone"
	OtherContent    ChangeKind = "content"
	OtherProperties ChangeKind = "properties"
	Unlisted        ChangeKind = "unlisted"
	Redirected      ChangeKind = "redirected"
	Missing         ChangeKind = "missing"
	Claimed         ChangeKind = "claimed"
)

// Kinds of change of files that are read, and only of ordinary files that are
// no programs. The old and the new one are both text, an xz archive of text or
// what ldconfig remembers of the libraries it saw. Or everything else in them is
// the same, apart from the version of ldconfig in its cache, days of password
// changes, or comments. Of what ldconfig remembers only the start is read. That
// is enough for this one file and for no other, because only ldconfig reads
// it, to save time, and nothing is loaded from it.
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

// NoProgram is said only of ReleaseInformation: a text of root that anybody
// could execute, and nobody can now. Nothing else about it changed.
const NoProgram ChangeKind = "no-program"

// ReleaseInformation names the distribution of an image. Distroless images had
// it with the mode 0555.
const ReleaseInformation = "/usr/lib/os-release"

// releaseMode is the mode Debian gives it.
const releaseMode = 644

// Documentation is a file below DocumentationDirectory that an updated
// package lists, and that nobody can execute. It took the place of a link and
// has its listed checksum, or the image leaves it out now.
const Documentation ChangeKind = "documentation"

// DocumentationDirectory is where packages put what only people read.
const DocumentationDirectory = "/usr/share/doc/"

// Kinds of change of the one directory that may come and go. There is nothing
// in it, and its mode and owner are those of Debian.
const (
	AddedEmpty ChangeKind = "added-empty"
	GoneEmpty  ChangeKind = "gone-empty"
)

// ChangeKinds lists all of them.
var ChangeKinds = []ChangeKind{
	Added, Removed, OtherContent, OtherProperties, Unlisted, Redirected, Missing, Claimed,
	AddedText, OtherText, AddedArchive, GoneArchive, OtherArchive, OtherLibraryScan, OtherGenerator, OtherDates, OtherComments, AddedEmpty, GoneEmpty, Documentation, NoProgram,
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

// Add records a path of the image. Names that are not valid UTF-8 arrive with
// a replacement character, which can hide that two names differ.
func (i *Image) Add(name string, entry Entry) {
	name = path.Clean(name)
	_, twice := i.entries[name]
	if twice || strings.ContainsRune(name+entry.Target, utf8.RuneError) {
		i.unclear = true
	}
	i.entries[name] = entry
	if entry.Type == Link {
		i.AddLink(name, entry.Target)
	}
}

// IsClear is false if two files may stand under one name, or if a name or the
// target of a link cannot be told from another. Then nobody knows what differs.
func (i *Image) IsClear() bool {
	return !i.unclear
}

// reaches reports whether a path leads to something that is there.
func (i *Image) reaches(name string) bool {
	_, found := i.behind(name)
	return found
}

// behind follows links to what a path leads to.
func (i *Image) behind(name string) (entry Entry, found bool) {
	for range maxLinks {
		if entry, found := i.entries[name]; found && entry.Type != Link {
			return entry, true
		}
		next, linked := i.follow(name)
		if !linked {
			return Entry{}, false
		}
		name = next
	}
	return Entry{}, false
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

// Found records a file in which a scanner found a package.
func (i *Image) Found(name, at string) {
	if i.places[name] == nil {
		i.places[name] = map[string]bool{}
	}
	i.places[name][path.Clean(at)] = true
}

// SameFiles reports whether a package was found in the same files of both
// images, and none of them differs. It is false for one that was found in none.
func SameFiles(before, after *Image, name string) bool {
	places := before.places[name]
	if len(places) == 0 || !maps.Equal(places, after.places[name]) {
		return false
	}
	for place := range places {
		old, existed := before.entries[place]
		current, exists := after.entries[place]
		if !existed || !exists || old.Type != Regular || !old.same(current) {
			return false
		}
	}
	return true
}

// CompareFiles lists every path that differs, except the files of packages in
// moved, which have another version than before. Those are only counted if
// nothing but the update explains them.
func CompareFiles(before, after *Image, moved map[string]bool) (changed []FileChange, replaced int) {
	old, current := side{before, before.owners()}, side{after, after.owners()}
	paths := maps.Clone(before.entries)
	maps.Copy(paths, after.entries)
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		_, existed := before.entries[name]
		_, exists := after.entries[name]
		place := comparedPath{name: name, before: old.at(name), after: current.at(name), moved: moved}
		var how ChangeKind
		switch {
		case !existed:
			if how = place.added(); how == Added {
				how = after.comesAndGoes(name, AddedArchive, AddedEmpty, Added)
			}
		case !exists:
			if how = place.removed(); how == Removed {
				how = before.comesAndGoes(name, GoneArchive, GoneEmpty, Removed)
			}
		default:
			how = place.changed()
		}
		if how == byUpdate {
			replaced++
		} else if how != "" {
			changed = append(changed, FileChange{Path: name, How: how})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(current.claimed)) {
		if _, known := paths[name]; !known && name != rootDirectory && current.lacks(name, old, moved) {
			changed = append(changed, FileChange{Path: name, How: Missing})
		}
	}
	return changed, replaced
}

const rootDirectory = "/"

// leftOut matches what small images leave out on purpose.
var leftOut = regexp.MustCompile(`^/usr/share/(?:doc|man|info|locale|lintian)/`)

// lacks reports whether an updated package lists a path that neither image
// has, unless the same package did so before.
func (s side) lacks(name string, old side, moved map[string]bool) bool {
	if leftOut.MatchString(name) {
		return false
	}
	for owner := range s.claimed[name] {
		if _, before := old.claimed[name][owner]; moved[owner] && !before {
			return true
		}
	}
	return false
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

// side is one of the two images, with the claims on its paths.
type side struct {
	image   *Image
	claimed map[string]claims
}

// place is what one image has at a path. The entry is empty if it has nothing there.
type place struct {
	side
	entry  Entry
	owners claims
}

func (s side) at(name string) place {
	return place{side: s, entry: s.image.entries[name], owners: s.claimed[name]}
}

type comparedPath struct {
	name   string
	before place
	after  place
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

func (p comparedPath) added() ChangeKind {
	current := p.after.entry
	if p.allMoved(p.after.owners) {
		switch {
		case !current.canBeCompared() || current.Type == Regular && current.Mode > ordinaryModes || !programDirectories.MatchString(p.name):
			return Added
		case current.Type == Directory:
			return byUpdate
		default:
			return p.byItsPackage()
		}
	}
	if check, listed := checkOf(p.name); listed && check.how == OtherText && current.isPlain() && isText(current.Content) {
		return AddedText
	}
	return Added
}

// removed explains what an updated package does not list any more. If it still
// does, somebody took the file away.
func (p comparedPath) removed() ChangeKind {
	if p.allMoved(p.before.owners) && len(p.after.owners) == 0 && p.before.entry.canBeCompared() {
		return byUpdate
	}
	if p.isDocumentation() && p.wasRead() {
		return Documentation
	}
	return Removed
}

// isDocumentation is true below DocumentationDirectory for what the same
// updated packages listed before and still list.
func (p comparedPath) isDocumentation() bool {
	return strings.HasPrefix(p.name, DocumentationDirectory) && p.allMoved(p.after.owners) && p.sameOwners()
}

// wasRead reports whether the old image had a file here that nobody can
// execute, or a link to one or to nothing. A link to a directory would lead to
// whatever is in there.
func (p comparedPath) wasRead() bool {
	target, found := p.before.image.behind(p.name)
	return !found || target.isPlain()
}

func (p comparedPath) sameOwners() bool {
	return maps.EqualFunc(p.before.owners, p.after.owners, func(string, string) bool { return true })
}

func (p comparedPath) changed() ChangeKind {
	old, current := p.before.entry, p.after.entry
	switch {
	case old.same(current) && p.before.image.reaches(p.name) && !p.after.image.reaches(p.name):
		return Redirected
	case old.same(current):
		return ""
	case old.Type == Link && p.isDocumentation() && p.wasRead() && current.isPlain() && current.User == 0 && current.Group == 0 && current.isListed(p.after.owners):
		return Documentation
	case p.name == ReleaseInformation && old.becomesText(current):
		return NoProgram
	case !old.sameProperties(current):
		return OtherProperties
	case p.allMoved(p.after.owners) && !p.sameOwners():
		return Claimed
	case p.allMoved(p.after.owners):
		if current.Type == Link && !p.before.leadsToItsPackage(p.name) {
			return Redirected
		}
		return p.byItsPackage()
	}
	if check, listed := checkOf(p.name); listed && current.isPlain() && check.fits(old.Content, current.Content) && (check.how != OtherArchive || current.User == 0 && current.Group == 0) {
		return check.how
	}
	return OtherContent
}

// byItsPackage explains a file that has the checksum its package lists, and a
// link to such a file of the same package in its own directory, if its name
// begins with that of the link, as libz.so.1.3 does for libz.so.1. Anything
// else, such as a device or a pipe, is never explained.
func (p comparedPath) byItsPackage() ChangeKind {
	switch p.after.entry.Type {
	case Regular:
		if p.after.entry.isListed(p.after.owners) {
			return byUpdate
		}
		return Unlisted
	case Link:
		if p.after.leadsToItsPackage(p.name) && strings.HasPrefix(path.Base(p.after.entry.Target), path.Base(p.name)) {
			return byUpdate
		}
		return Redirected
	default:
		return OtherContent
	}
}

// leadsToItsPackage reports whether a link leads to an ordinary file beside it
// that one of the owners of the link lists with its checksum.
func (p place) leadsToItsPackage(name string) bool {
	directory := path.Dir(name)
	file, plain := besideIt(directory, p.entry.Target)
	if !plain {
		return false
	}
	target := p.at(path.Join(directory, file))
	shared := maps.Clone(target.owners)
	maps.DeleteFunc(shared, func(owner, _ string) bool {
		_, both := p.owners[owner]
		return !both
	})
	return target.entry.Type == Regular && target.entry.isListed(shared)
}

// besideIt returns the file a target names if it is written as nothing but a
// name, or as the directory of the link and a name. A target is never cleaned
// up, because a system follows it step by step: side/../name leads elsewhere
// if side is a link, and name/ leads nowhere if name is a file.
func besideIt(directory, target string) (file string, plain bool) {
	file = strings.TrimPrefix(target, strings.TrimSuffix(directory, "/")+"/")
	return file, file != "" && file != "." && file != ".." && !strings.Contains(file, "/")
}

// canBeCompared is false for devices, pipes and sockets. Nobody knows what is
// behind them.
func (e Entry) canBeCompared() bool {
	return e.Type == Regular || e.Type == Link || e.Type == Directory
}

// becomesText reports whether a text with the same content, owner and group
// lost what made it executable, and has the usual mode now.
func (e Entry) becomesText(current Entry) bool {
	withMode := e
	withMode.Mode = releaseMode
	return e.Mode <= ordinaryModes && !e.isPlain() && withMode.same(current) && e.User == 0 && e.Group == 0 && isText(current.Content)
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
// lists.
func (e Entry) isListed(owners claims) bool {
	return slices.ContainsFunc(slices.Collect(maps.Values(owners)), func(checksum string) bool {
		return slices.Contains(e.Checksums, checksum)
	})
}

func (e Entry) sameProperties(other Entry) bool {
	return e.Type == other.Type && e.Mode == other.Mode && e.User == other.User && e.Group == other.Group
}

// same is false for a file that could not be read, and for a device.
func (e Entry) same(other Entry) bool {
	return e.canBeCompared() && e.sameProperties(other) && e.Digest == other.Digest && e.Target == other.Target && (e.Type != Regular || e.Digest != "")
}
