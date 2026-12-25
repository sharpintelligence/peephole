package material

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	contentsSame     = "image %d: the scanner found no difference in packages or programs"
	contentsBalance  = "image %d: vulnerabilities: %s"
	actionPlaces     = "action %d: it is used in %d places here"
	actionInside     = "action %d: no file here names it; another action of this update runs it in %d of its own steps"
	actionAlsoInside = "action %d: %d further steps of other actions of this update run it as well"
	actionLoads      = "action %d: it runs %d other actions or images"
	actionMovable    = "action %d: %d of them are not pinned to their content, so they can change at any time"
	actionSame       = "action %d: no file of its repository differs"
	contentsUnjudged = "image %d: the scanner could not judge %d things"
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

// addContents tells the reviewer what the scanner found when it compared the
// old image with the new one. For a rebuild it takes the place of release
// notes. Whoever publishes the image chooses the names.
func addContents(material *review.Material, snapshot facts.Snapshot) {
	for index, update := range snapshot.Updates {
		if update.Action != nil {
			addActionContents(material, index+1, update)
			continue
		}
		scan, scanned := snapshot.Advisories.For(update)
		if !scanned || scan.Unscanned != "" {
			continue
		}
		number := index + 1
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
