package material

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	contentsAsked    = "%s %d: code asked %s which known vulnerabilities the old and the new version have: the update fixes %d, adds %d and keeps %d; code did not compare what is inside the two versions"
	advisoriesFixed  = "%s %d: the known vulnerabilities that the update fixes"
	advisoriesAdded  = "%s %d: the known vulnerabilities that the update adds"
	advisoriesKept   = "%s %d: the known vulnerabilities that the update keeps"
	contentsSame     = "image %d: the scanner found no difference in packages or programs"
	contentsBalance  = "image %d: vulnerabilities: %s"
	actionPlaces     = "action %d: it is used in %d places here"
	actionInside     = "action %d: no file here names it; another action of this update runs it in %d of its own steps"
	actionAlsoInside = "action %d: %d further steps of other actions of this update run it as well"
	actionLoads      = "action %d: it runs %d other actions or images"
	actionMovable    = "action %d: %d of them are not pinned to their content, so they can change at any time"
	actionSame       = "action %d: no file of its repository differs"
	contentsUnjudged = "image %d: the scanner could not judge %d things"
	toolPlaces       = "tool %d: its version is passed to an action as an input in %d places here"
	toolManaged      = "tool %d: mise.toml names its version, and mise.lock an address and a checksum for %d platforms"
	toolBuilt        = "tool %d: an argument of a Dockerfile is its version, and %d lines there download a file of that version with a checksum beside the address"
	toolHosted       = "tool %d: %d of these lines download from another host than github.com; code compared each checksum with the notes of the release, with the checksum files beside the download, which the release signs with a key that the operator lists, and with the file itself, which it downloaded for this and did not look into"
	toolAsked        = "tool %d: code asked the repository that the operator names for the release with this tag, %s; it %s, and it did not check %s"
	toolSeen         = "compared the commit of the tag and the name, size and checksum of its files with what it saw of this release before"
	toolLocked       = toolSeen + ", and compared every address and checksum of %s with those files as GitHub lists them"
	toolAdvisories   = "tool %d: of the advisories that its repository publishes about itself, the update fixes %d and keeps %d; a repository that publishes none says nothing about the tool"
	toolDatabases    = "tool %d: of the advisories that its repository publishes about itself and those that GitHub's global advisory database has about the packages that the operator names for the tool, the update fixes %d and keeps %d; a repository or a package without any says nothing about the tool"
)

var changeTexts = map[facts.ImageChangeKind]string{
	facts.PackagesAdded:   "image %d: %d packages were added (name@version)",
	facts.PackagesRemoved: "image %d: %d packages are gone (name@version)",
	facts.PackagesUpdated: "image %d: %d packages changed their version (name@old..new)",
	facts.PackagesJumped:  "image %d: %d of them have a new major version, or a new minor version where that can break things (name@old..new)",
	facts.ProgramsGone:    "image %d: %d programs are gone",
	facts.SystemChanged:   "image %d: the distribution or its release changed, %d time (old..new)",
	facts.SystemUnknown:   "image %d: the distribution is not known, %d time",
}

// asked names a kind of update of which only the known vulnerabilities are
// compared, and the database that has them.
type asked struct{ noun, database string }

var askedAbout = map[facts.Datasource]asked{
	facts.Go:   {noun: "module", database: "the Go vulnerability database"},
	facts.PyPI: {noun: "package", database: "pypi.org"},
}

// addContents tells the reviewer what the scanner found when it compared the
// old image with the new one. For a rebuild it takes the place of release
// notes. Whoever publishes the image chooses the names. Other kinds of update
// are not scanned, and it says what was looked at instead.
func addContents(material *review.Material, snapshot facts.Snapshot) {
	for index, update := range snapshot.Updates {
		if update.Action != nil {
			addActionContents(material, index+1, update)
			continue
		}
		if update.Tool != nil {
			addToolContents(material, index+1, update, snapshot.Advisories)
			continue
		}
		scan, scanned := snapshot.Advisories.For(update)
		if !scanned || scan.Unscanned != "" {
			continue
		}
		number := index + 1
		if about, known := askedAbout[update.Datasource]; known {
			material.Contents = append(material.Contents, vulnerabilitiesOf(about, number, scan)...)
			continue
		}
		add := func(text string, names []string, total int) {
			material.Contents = append(material.Contents, review.Content{Text: text, Names: names, Total: total})
		}
		if len(scan.Changes) == 0 {
			add(fmt.Sprintf(contentsSame, number), nil, 0)
		}
		for _, change := range scan.Changes {
			add(fmt.Sprintf(changeTexts[change.Kind], number, change.Total), placedNames(change), change.Total)
		}
		material.Contents = append(material.Contents, rebuildContents(number, scan.Rebuild, slices.Contains(material.Rebuilt, number))...)
		for _, balance := range scan.Balances {
			add(fmt.Sprintf(contentsBalance, number, balance.Sentence()), []string{balance.Platform}, 1)
		}
		if len(scan.NotJudged) > 0 {
			add(fmt.Sprintf(contentsUnjudged, number, len(scan.NotJudged)), scan.NotJudged, len(scan.NotJudged))
		}
	}
}

// vulnerabilitiesOf names the update and every entry of the database about it.
func vulnerabilitiesOf(about asked, number int, scan facts.UpdateAdvisories) []review.Content {
	text := fmt.Sprintf(contentsAsked, about.noun, number, about.database, len(scan.Fixed), len(scan.Introduced), len(scan.Unchanged))
	return append([]review.Content{{Text: text, Names: []string{scan.Update.Package}, Total: 1}}, listed(about.noun, number, scan)...)
}

// listed keeps apart what the update fixes, adds and keeps, because an ID alone
// does not say which of them it is.
func listed(noun string, number int, scan facts.UpdateAdvisories) []review.Content {
	var contents []review.Content
	for _, group := range []struct {
		text       string
		advisories []facts.Advisory
	}{{advisoriesFixed, scan.Fixed}, {advisoriesAdded, scan.Introduced}, {advisoriesKept, scan.Unchanged}} {
		if len(group.advisories) > 0 {
			contents = append(contents, review.Content{Text: fmt.Sprintf(group.text, noun, number), Names: idsOf(group.advisories), Total: len(group.advisories)})
		}
	}
	return contents
}

func idsOf(advisories []facts.Advisory) []string {
	ids := make([]string, len(advisories))
	for index, advisory := range advisories {
		ids[index] = advisory.ID
	}
	return ids
}

// addToolContents tells the reviewer what stands in for the content of a
// tool, whose version pins none, and what nobody looked at. The names of the
// input, of the action and of the advisories come from the policy, the
// repository and the publisher of the tool.
func addToolContents(material *review.Material, number int, update facts.Update, report *facts.AdvisoryReport) {
	add := func(text string, names []string) {
		material.Contents = append(material.Contents, review.Content{Text: text, Names: names, Total: len(names)})
	}
	var lockedIn, unchecked []string
	read := "read no file"
	if update.Tool.Passed() {
		var places []string
		for _, use := range update.Uses {
			places = append(places, fmt.Sprintf("%s as %s of %s", use.Place(), update.Tool.Input, update.Tool.Action))
		}
		add(fmt.Sprintf(toolPlaces, number, len(places)), places)
	}
	if update.Tool.Built() {
		lines := update.LockedLines()
		add(fmt.Sprintf(toolBuilt, number, len(lines)), lines)
		inDockerfile := "the downloads of this version in the Dockerfile"
		if hosted := update.HostedLines(); len(hosted) > 0 {
			add(fmt.Sprintf(toolHosted, number, len(hosted)), hosted)
			inDockerfile, read = "the downloads of this version from github.com in the Dockerfile", "looked into no file"
		}
		if update.OnGitHub() {
			lockedIn = append(lockedIn, inDockerfile)
		}
		unchecked = append(unchecked, "how the image is built or whether a build gives the argument another value")
	}
	if update.Tool.Managed() {
		platforms := update.LockedPlatforms()
		add(fmt.Sprintf(toolManaged, number, len(platforms)), platforms)
		lockedIn, unchecked = append(lockedIn, facts.MiseLock), append(unchecked, "whether this repository installs with mise.lock")
	}
	compared := "and " + toolSeen
	if len(lockedIn) > 0 {
		compared = fmt.Sprintf(toolLocked, strings.Join(lockedIn, " and of "))
	}
	if update.Tool.Passed() || len(unchecked) == 0 {
		unchecked = append(unchecked, "what the action downloads")
	}
	add(fmt.Sprintf(toolAsked, number, compared, read, strings.Join(unchecked, ", and it did not check ")), []string{update.Tool.Tag(update.NewVersion)})
	scan, scanned := report.For(update)
	if !scanned || scan.Unscanned != "" {
		return
	}
	text, packages := toolAdvisories, []string(nil)
	for _, entry := range update.Tool.AdvisoryPackages {
		text, packages = toolDatabases, append(packages, entry.String())
	}
	add(fmt.Sprintf(text, number, len(scan.Fixed), len(scan.Unchanged)), packages)
	material.Contents = append(material.Contents, listed("tool", number, scan)...)
}

// addActionContents tells the reviewer how two versions of an action differ.
// Whoever publishes the action chooses the names.
func addActionContents(material *review.Material, number int, update facts.Update) {
	action := *update.Action
	add := func(text string, names []string, total int) {
		material.Contents = append(material.Contents, review.Content{Text: text, Names: names, Total: total})
	}
	if len(action.Differences) == 0 {
		add(fmt.Sprintf(actionSame, number), nil, 0)
	}
	for _, difference := range action.Differences {
		add(fmt.Sprintf("action %d: %s", number, difference.Sentence()), difference.Names, difference.Total)
	}
	var places []string
	for _, use := range update.Uses {
		places = append(places, use.Place()+" sets "+inputsSet(use.Inputs))
	}
	if inner := update.Inside; inner != nil {
		add(fmt.Sprintf(actionInside, number, 1), []string{inner.Place() + " sets " + inputsSet(inner.Inputs)}, 1)
	} else {
		add(fmt.Sprintf(actionPlaces, number, len(places)), places, len(places))
	}
	if further := update.AlsoInside; len(further) > 0 {
		var steps []string
		for _, inner := range further {
			steps = append(steps, inner.Place()+" sets "+inputsSet(inner.Inputs))
		}
		add(fmt.Sprintf(actionAlsoInside, number, len(steps)), steps, len(steps))
	}
	if len(action.Loads) > 0 {
		add(fmt.Sprintf(actionLoads, number, len(action.Loads)), action.Loads, len(action.Loads))
	}
	if len(action.Movable) > 0 {
		add(fmt.Sprintf(actionMovable, number, len(action.Movable)), action.Movable, len(action.Movable))
	}
}

func inputsSet(names []string) string {
	if len(names) == 0 {
		return "no input"
	}
	return strings.Join(names, " and ")
}
