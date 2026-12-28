// Package chartimage finds images that a repository pins beside a Helm chart
// and that stayed at the default of the chart's old version. It compares
// values, does not know what a template does with them, and rather reports
// nothing than something that may belong to another chart.
package chartimage

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	versionMark = "v"
	afterATag   = "-_+"
	separator   = "\x00"

	noImage     = "no image is recognised among the values of %s %s"
	badValues   = "the values of %s %s cannot be used: %v"
	badFile     = "%s cannot be used: %v"
	tooMany     = "the files in the directory name more than %d images"
	severalUses = "more than one application in the directory installs %s, and they can be at different versions"
	elsewhere   = "%s:%d names the image %s, and the chart now has %s in its place"
)

// underValues are the keys below which an object holds the values of a chart.
var underValues = []string{valuesKey, "valuesObject", "valuesInline"}

// Chart is what one version of a chart uses unless told otherwise.
type Chart struct {
	Version    string
	AppVersion string
	Values     []byte
}

// File is a file in the directory of a chart or of what installs it.
type File struct {
	Path    string
	Content []byte
}

// Result is what a comparison found. Remarks are for people and say what may
// need their attention without being a tag left behind.
type Result struct {
	Stale       []facts.StaleImage
	NotCompared []string
	Remarks     []string
}

// Compare returns the tags that are the default of the old chart or that with
// a build suffix, where the new chart has another default. A tag counts only
// if an image of the same name stands with it, or if none does, the tag is
// where the chart has it. Then nothing else in the directory is installed, or
// the tag is below the key that a wrapper chart has for this chart alone, which
// is its alias if it has one.
// NotCompared says why nothing was compared. Then nothing is reported at all,
// because what could not be read may be another installation.
func Compare(name string, old, next Chart, files []File) Result {
	nothing := func(format string, values ...any) Result {
		return Result{NotCompared: []string{fmt.Sprintf(format, values...)}}
	}
	before, err := parse(old.Values)
	if err != nil {
		return nothing(badValues, name, old.Version, err)
	}
	after, err := parse(next.Values)
	if err != nil {
		return nothing(badValues, name, next.Version, err)
	}
	if len(before.images) == 0 {
		return nothing(noImage, name, old.Version)
	}
	written := make([]content, len(files))
	var result Result
	var charts []installation
	installed, images := 0, 0
	for index, file := range files {
		if written[index], err = parse(file.Content); err != nil {
			result.NotCompared = append(result.NotCompared, fmt.Sprintf(badFile, file.Path, err))
		}
		if images += len(written[index].images); images > maxTogether {
			return nothing(tooMany, maxTogether)
		}
		charts, installed = append(charts, written[index].charts...), installed+written[index].applications
	}
	if len(result.NotCompared) > 0 {
		return result
	}
	isThis := func(chart installation) bool { return chart.name == name }
	if first := slices.IndexFunc(charts, isThis); first >= 0 && slices.ContainsFunc(charts[first+1:], isThis) {
		return nothing(severalUses, name)
	}
	defaults := pair(old, next, before.images, after.images)
	key, place := keyOf(name, charts), namedOnly
	switch {
	case installed > 1:
	case len(charts) == 1:
		place = anywhere
	case haveOneWrapper(written) && hasOwnKey(name, key, charts):
		place = belowOwnKey
	}
	for index, file := range files {
		keys := []string{key}
		if place == anywhere && written[index].hasReferences {
			keys = append(keys, name)
		}
		for _, own := range written[index].images {
			result.look(file.Path, own, defaults, keys, place)
		}
	}
	return result
}

// unnamed says where a tag without the name of an image can only belong to
// the updated chart.
type unnamed int

const (
	namedOnly unnamed = iota
	belowOwnKey
	anywhere
)

// haveOneWrapper reports whether a single file names all charts.
func haveOneWrapper(files []content) bool {
	withCharts := 0
	for _, file := range files {
		if len(file.charts) > 0 {
			withCharts++
		}
	}
	return withCharts == 1
}

// keyOf returns the key below which a chart has its values: its alias if it is
// a dependency with one, and its name otherwise.
func keyOf(name string, charts []installation) string {
	for _, chart := range charts {
		if chart.name == name && chart.key != "" {
			return chart.key
		}
	}
	return name
}

// hasOwnKey reports whether all charts are dependencies, and this one alone
// has its values below the key.
func hasOwnKey(name, key string, charts []installation) bool {
	found := false
	for _, chart := range charts {
		if chart.key == "" || (chart.key == key) != (chart.name == name) {
			return false
		}
		found = found || chart.name == name
	}
	return found
}

// look compares one image of a file with the defaults. An image that has the
// name the chart no longer uses is only remarked on, because its tags and
// those of the new place need not match.
func (r *Result) look(path string, own image, defaults []move, keys []string, place unnamed) {
	for _, moved := range defaults {
		isNamed := own.names(moved.image)
		if isNamed && moved.now != "" {
			r.Remarks = append(r.Remarks, fmt.Sprintf(elsewhere, path, own.line, own.name(), moved.now))
			return
		}
		if own.tag != "" && isLeft(own.tag, moved.old, moved.next) && (isNamed || own.standsFor(moved.image, keys, place)) {
			r.Stale = append(r.Stale, facts.StaleImage{Path: path, Line: own.line, Tag: own.tag, Of: moved.of, Old: moved.old, New: moved.next})
			return
		}
	}
}

// move is a default of both charts. Now is the name of the image the new one
// has at the same place, if that is another and the old name is gone.
type move struct {
	image
	of   facts.DefaultOf
	old  string
	next string
	now  string
}

// pair finds the defaults that stand under the same keys with the same name
// or, outside of lists, with another one. Only like is compared with like:
// where both name no tag, the appVersion of both, or the version of both if
// neither has one.
func pair(old, next Chart, before, after []image) []move {
	byPlace, byKeys, names := map[string]image{}, map[string]image{}, map[string]bool{}
	for _, one := range after {
		byPlace[one.place()], names[one.canonical()] = one, true
		if !slices.Contains(one.keys, listItem) {
			byKeys[strings.Join(one.keys, separator)] = one
		}
	}
	var found []move
	for _, one := range before {
		other, stays := byPlace[one.place()]
		renamed := false
		if !stays {
			other, renamed = byKeys[strings.Join(one.keys, separator)]
		}
		if !stays && !renamed {
			continue
		}
		moved := move{image: one, of: facts.DefaultTag, old: one.tag, next: other.tag}
		if one.tag == "" && other.tag == "" {
			moved.of, moved.old, moved.next = facts.DefaultAppVersion, old.AppVersion, next.AppVersion
			if old.AppVersion == "" && next.AppVersion == "" {
				moved.of, moved.old, moved.next = facts.DefaultVersion, old.Version, next.Version
			}
		}
		if renamed && one.repository != "" && other.repository != "" && !names[one.canonical()] {
			moved.now = other.name()
		}
		if moved.old != "" && moved.next != "" && !same(moved.old, moved.next) || moved.now != "" {
			found = append(found, moved)
		}
	}
	return found
}

// place is the same for every spelling of an image.
func (i image) place() string {
	return strings.Join(append(slices.Clone(i.keys), i.canonical()), separator)
}

func (i image) canonical() string { return facts.Container.Canonical(i.name()) }

func (i image) name() string {
	if i.registry == "" || i.repository == "" {
		return i.repository
	}
	return i.registry + slash + i.repository
}

// names reports whether both name the same image. A default without a registry
// is the same image in any registry, such as a mirror.
func (i image) names(other image) bool {
	if i.repository == "" || other.repository == "" {
		return false
	}
	own, theirs := i.canonical(), other.canonical()
	if own == theirs {
		return true
	}
	first, _, hasPath := strings.Cut(other.name(), slash)
	if hasPath && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return false
	}
	_, own, _ = strings.Cut(own, slash)
	_, theirs, _ = strings.Cut(theirs, slash)
	return own == theirs
}

// standsFor reports whether a tag without a name stands where a chart has an
// image: at the root of values, below a key of the chart or below the values of
// an object. Where other charts are installed too, only a key of the chart at
// the root of a file counts. Items of a list cannot be told apart.
func (i image) standsFor(other image, keys []string, place unnamed) bool {
	rest := len(i.keys) - len(other.keys)
	if i.repository != "" || slices.Contains(i.keys, listItem) || rest < 0 || !slices.Equal(i.keys[rest:], other.keys) {
		return false
	}
	switch place {
	case anywhere:
		return rest == 0 || isAboveValues(i.keys[rest-1], keys)
	case belowOwnKey:
		return rest == 1 && slices.Contains(keys, i.keys[0]) && !i.inText
	case namedOnly:
	}
	return false
}

func isAboveValues(key string, own []string) bool {
	return slices.Contains(own, key) || slices.Contains(underValues, key)
}

// isLeft reports whether a tag is the old version and not the new one. With a
// build suffix it can belong to both, such as 1.2-r1-3 to 1.2 and to 1.2-r1.
func isLeft(tag, old, next string) bool {
	return !same(tag, next) && (same(tag, old) || built(tag, old) && !built(tag, next))
}

func same(tag, version string) bool {
	return strings.TrimPrefix(tag, versionMark) == strings.TrimPrefix(version, versionMark)
}

func built(tag, version string) bool {
	rest, found := strings.CutPrefix(strings.TrimPrefix(tag, versionMark), strings.TrimPrefix(version, versionMark))
	return found && rest != "" && strings.ContainsAny(rest[:1], afterATag)
}
