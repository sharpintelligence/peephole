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
	changesCut   = "the list of what changed inside an image is cut"

	contentsHarmlessFiles    = "image %d: %d files differ that belong to no updated package, and every build of an image writes them anew"
	contentsHarmlessSettings = "image %d: %d entries of its configuration differ that only describe the build"
	contentsReplaced         = "image %d: %d files belong to packages that are new or have another version; what changed in them is not known"
	contentsIdentical        = "image %d: no file and no setting differs on any platform that is scanned"
	contentsSettings         = "image %d: %d entries of its configuration changed (name old..new)"
	contentsUnfamiliar       = "image %d: %d entries of its configuration are not known to peephole (name old..new)"
	contentsSettingsUnknown  = "image %d: it is not known whether its configuration changed"
)

func scanOf(snapshot facts.Snapshot, update facts.Update) facts.UpdateAdvisories {
	scan, _ := snapshot.Advisories.For(update)
	return scan
}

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
	facts.SettingsUnfamiliar:  "its configuration has entries that peephole does not know",
	facts.FilesDiffer:         "files differ that belong to no updated package",
	facts.FilesUnknown:        "not every file could be compared",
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
		return objection.Kind == facts.SettingsChanged || objection.Kind == facts.SettingsUnknown || objection.Kind == facts.SettingsUnfamiliar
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
		if objection.Kind == facts.SettingsUnfamiliar {
			add(contentsUnfamiliar, objection)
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
	if rebuild.Identical {
		return append(contents, review.Content{Text: fmt.Sprintf(contentsIdentical, number)})
	}
	return append(contents, review.Content{Text: fmt.Sprintf(contentsReplaced, number, rebuild.Replaced)})
}

// explainedFinding says what stands in place of an answer about a rebuild, and
// which comparison that rests on. Without an answer the question is asked.
func explainedFinding(question review.Question, answer review.Reply, update facts.Update, scan facts.UpdateAdvisories) review.Finding {
	finding := review.Finding{Question: question, Answer: answer, Text: review.RebuildExplained, Detail: describe(update), Basis: scan.RebuildBasis()}
	if scan.Rebuild.Identical {
		finding.Text = review.RebuildIdentical
	}
	for _, change := range scan.Changes {
		if change.Kind == facts.PackagesAdded {
			for _, name := range placedNames(change) {
				finding.Added = append(finding.Added, review.Visible(name))
			}
		}
	}
	return finding
}

// missCutChanges records a gap if not every change of a rebuild can be named.
// Nobody has release notes to find the others in.
func missCutChanges(material *review.Material, update facts.Update, scan facts.UpdateAdvisories) {
	isCut := func(change facts.ImageChange) bool { return change.Total > len(change.Names) }
	if slices.ContainsFunc(scan.Changes, isCut) || slices.ContainsFunc(scan.Rebuild.Harmless, isCut) {
		material.Miss(review.NotesSection, changesCut, describe(update))
	}
}

// isIdentical reports whether an update changes nothing on the platforms that
// are scanned.
func isIdentical(snapshot facts.Snapshot, update facts.Update) bool {
	rebuild := scanOf(snapshot, update).Rebuild
	return rebuild.Explained() && rebuild.Identical
}

// changing returns the updates whose images mount files that matter: none if
// every image stays as it is.
func changing(snapshot facts.Snapshot) []facts.Update {
	if slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool { return !isIdentical(snapshot, update) }) {
		return snapshot.Updates
	}
	return nil
}

func placedNames(change facts.ImageChange) []string {
	names := slices.Clone(change.Names)
	for position, name := range names {
		names[position] = name + " on " + strings.Join(change.Platforms, " and ")
	}
	return names
}
