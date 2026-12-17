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

// Entry is what is known about one path of an image. Mode, User and Group are
// only compared. Content is needed for the files of ReadPaths alone.
type Entry struct {
	Type    string
	Mode    int
	User    int
	Group   int
	Target  string
	Digest  string
	Content []byte
}

// ChangeKind says how a path differs between two images.
type ChangeKind string

// Kinds of change. OtherProperties means another type, mode, owner or group.
// OtherDates and OtherComments mean that everything else in the file is the same.
const (
	Added           ChangeKind = "added"
	Removed         ChangeKind = "gone"
	OtherContent    ChangeKind = "content"
	OtherProperties ChangeKind = "properties"
	OtherDates      ChangeKind = "dates"
	OtherComments   ChangeKind = "comments"
)

// FileChange is one path that differs.
type FileChange struct {
	Path string     `json:"path"`
	How  ChangeKind `json:"how"`
}

// partly describes a file of which a part is known to change whenever an
// image is built. rest returns what remains without that part.
type partly struct {
	how  ChangeKind
	rest func(content string) (rest string, known bool)
}

const (
	accountFields   = 9
	passwordChanged = 2
	accountSplit    = ":"
	commentStart    = "#"
)

var (
	passwordDate = regexp.MustCompile(`^[1-9][0-9]*$`)

	comparedInPart = map[string]partly{
		"/etc/shadow":                            {OtherDates, withoutPasswordDates},
		"/etc/shadow-":                           {OtherDates, withoutPasswordDates},
		"/etc/apt/sources.list.d/debian.sources": {OtherComments, withoutComments},
	}
)

// ReadPaths lists the files whose content CompareFiles looks into.
func ReadPaths() []string {
	return slices.Sorted(maps.Keys(comparedInPart))
}

// withoutPasswordDates leaves out the day of the last password change. No day
// and day zero have a meaning of their own, so they stay.
func withoutPasswordDates(content string) (string, bool) {
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	for index, line := range lines {
		fields := strings.Split(line, accountSplit)
		if len(fields) != accountFields {
			return "", false
		}
		if passwordDate.MatchString(fields[passwordChanged]) {
			fields[passwordChanged] = "date"
		}
		lines[index] = strings.Join(fields, accountSplit)
	}
	return strings.Join(lines, "\n"), true
}

func withoutComments(content string) (string, bool) {
	lines := slices.DeleteFunc(strings.Split(content, "\n"), func(line string) bool { return strings.HasPrefix(line, commentStart) })
	return strings.Join(lines, "\n"), true
}

// Add records a path of the image.
func (i *Image) Add(name string, entry Entry) {
	i.entries[path.Clean(name)] = entry
}

// Own records that a package lists a path as its own.
func (i *Image) Own(name, owner string) {
	name = path.Clean(name)
	i.listed[name] = append(i.listed[name], owner)
}

// owners returns the packages of each path. A package may list a file through
// a linked directory, such as /bin/ls where /bin leads to /usr/bin.
func (i *Image) owners() map[string][]string {
	found := map[string][]string{}
	for name, packages := range i.listed {
		directory := path.Dir(name)
		for range maxLinks {
			next, linked := i.follow(directory)
			if !linked {
				break
			}
			directory = next
		}
		actual := path.Join(directory, path.Base(name))
		found[actual] = append(found[actual], packages...)
	}
	return found
}

// CompareFiles lists every path that differs, except the files of packages in
// moved, which have another version than before. Those may be new, gone or
// have other content, and are only counted. Mode, owner and group of a file
// that stays are compared for them as well.
func CompareFiles(before, after *Image, moved map[string]bool) (changed []FileChange, replaced int) {
	oldOwners, newOwners := before.owners(), after.owners()
	paths := maps.Clone(before.entries)
	maps.Copy(paths, after.entries)
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		old, existed := before.entries[name]
		current, exists := after.entries[name]
		owners := newOwners[name]
		if !exists {
			owners = oldOwners[name]
		}
		how := Added
		switch {
		case existed && !exists:
			how = Removed
		case existed:
			how = old.difference(current, name)
		}
		if how == "" {
			continue
		}
		ofMoved := slices.ContainsFunc(owners, func(owner string) bool { return moved[owner] })
		if ofMoved && (!existed || !exists || !old.unexplained(current)) {
			replaced++
			continue
		}
		changed = append(changed, FileChange{Path: name, How: how})
	}
	return changed, replaced
}

// unexplained reports whether the same kind of thing has other properties,
// or a directory became something else. No new version of a package explains that.
func (e Entry) unexplained(current Entry) bool {
	if e.Type == current.Type {
		return !e.sameProperties(current)
	}
	return e.Type == Directory || current.Type == Directory
}

func (e Entry) sameProperties(other Entry) bool {
	return e.Type == other.Type && e.Mode == other.Mode && e.User == other.User && e.Group == other.Group
}

func (e Entry) difference(current Entry, name string) ChangeKind {
	switch {
	case !e.sameProperties(current):
		return OtherProperties
	case e.Type == Regular && e.Digest == "", e.Digest != current.Digest, e.Target != current.Target:
		return e.partialDifference(current, name)
	default:
		return ""
	}
}

func (e Entry) partialDifference(current Entry, name string) ChangeKind {
	known, listed := comparedInPart[name]
	if !listed || len(e.Content) == 0 || len(current.Content) == 0 {
		return OtherContent
	}
	old, oldKnown := known.rest(string(e.Content))
	rest, restKnown := known.rest(string(current.Content))
	if !oldKnown || !restKnown || old != rest {
		return OtherContent
	}
	return known.how
}
