package material

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	notExplained = "newer packages do not explain the new content of an image: "
	objectsShown = 5

	contentsHarmlessFiles    = "image %d: %d files differ that belong to no updated package, and every build of an image writes them anew"
	contentsHarmlessSettings = "image %d: %d entries of its configuration differ that only describe the build"
	contentsReplaced         = "image %d: %d files belong to packages that are new or have another version; what changed in them is not known"
	contentsSettings         = "image %d: %d entries of its configuration changed (name old..new)"
	contentsSettingsUnknown  = "image %d: it is not known whether its configuration changed"
)

var objectionTexts = map[facts.ImageChangeKind]string{
	facts.SystemChanged:       "it has another distribution or another release of it",
	facts.SystemUnknown:       "its distribution is not one whose releases peephole knows",
	facts.PackagesRemoved:     "packages are gone",
	facts.PackagesLower:       "packages have a lower version",
	facts.PackagesNotOrdered:  "packages have versions that cannot be ordered",
	facts.PackagesOtherSeries: "packages have another major or minor version",
	facts.ProgramsGone:        "programs are gone",
	facts.ProgramsUnknown:     "it is not known which programs are gone",
	facts.SettingsChanged:     "it is configured differently",
	facts.SettingsUnknown:     "it is not known whether it is configured differently",
	facts.FilesDiffer:         "files differ that belong to no updated package",
	facts.FilesUnknown:        "not every file could be compared",
}

func rebuildOf(snapshot facts.Snapshot, update facts.Update) *facts.Rebuild {
	scan, _ := snapshot.Advisories.For(update)
	return scan.Rebuild
}

// missRebuild records why the new content of an image cannot be judged
// without release notes: the reason they are missing, and every difference
// that its packages do not explain.
func missRebuild(material *review.Material, reason string, update facts.Update, rebuild *facts.Rebuild) {
	material.Miss(review.NotesSection, reason, describe(update))
	if rebuild == nil {
		return
	}
	for _, objection := range rebuild.Against {
		names := strings.Join(objection.Names[:min(len(objection.Names), objectsShown)], ", ")
		if hidden := objection.Total - objectsShown; hidden > 0 {
			names = fmt.Sprintf("%s and %d more", names, hidden)
		}
		material.Miss(review.NotesSection, notExplained+objectionTexts[objection.Kind], fmt.Sprintf("%s: %s on %s", describe(update), names, strings.Join(objection.Platforms, " and ")))
	}
}

// keepsSettings reports whether nothing is known against it. An update that
// is not new content under the same tag is not compared in this way.
func keepsSettings(rebuild *facts.Rebuild) bool {
	return rebuild == nil || !slices.ContainsFunc(rebuild.Against, func(objection facts.ImageChange) bool {
		return objection.Kind == facts.SettingsChanged || objection.Kind == facts.SettingsUnknown
	})
}

// rebuildContents tells the reviewer what differs between two builds besides
// packages and programs. What stands in place of release notes also has what
// was left aside.
func rebuildContents(number int, rebuild *facts.Rebuild, inPlaceOfNotes bool) []review.Content {
	if rebuild == nil {
		return nil
	}
	var contents []review.Content
	add := func(text string, change facts.ImageChange) {
		contents = append(contents, review.Content{Text: fmt.Sprintf(text, number, change.Total), Names: placedNames(change), Total: change.Total})
	}
	for _, objection := range rebuild.Against {
		if objection.Kind == facts.SettingsChanged {
			add(contentsSettings, objection)
		}
		if objection.Kind == facts.SettingsUnknown {
			contents = append(contents, review.Content{Text: fmt.Sprintf(contentsSettingsUnknown, number)})
		}
	}
	if !inPlaceOfNotes {
		return contents
	}
	for _, harmless := range rebuild.Harmless {
		if harmless.Kind == facts.SettingsChanged {
			add(contentsHarmlessSettings, harmless)
		} else {
			add(contentsHarmlessFiles, harmless)
		}
	}
	return append(contents, review.Content{Text: fmt.Sprintf(contentsReplaced, number, rebuild.Replaced)})
}

func placedNames(change facts.ImageChange) []string {
	names := slices.Clone(change.Names)
	for position, name := range names {
		names[position] = name + " on " + strings.Join(change.Platforms, " and ")
	}
	return names
}
