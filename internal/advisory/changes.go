package advisory

import (
	"maps"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	maxChangedNames  = 100
	versionSeparator = "@"
	versionStep      = ".."
)

// Changes lists what differs between the contents of the old and the new
// image. Platforms with the same difference share an entry.
func Changes(images []Image) []facts.ImageChange {
	var found []facts.ImageChange
	for _, image := range images {
		before, after := versionsOf(image.Old.Packages), versionsOf(image.New.Packages)
		var added, removed, updated []string
		for name, version := range after {
			old, known := before[name]
			switch {
			case !known:
				added = append(added, name+versionSeparator+version)
			case old != version:
				updated = append(updated, name+versionSeparator+old+versionStep+version)
			}
		}
		for name, version := range before {
			if _, kept := after[name]; !kept {
				removed = append(removed, name+versionSeparator+version)
			}
		}
		var programs []string
		if image.Programs != nil {
			programs = slices.Clone(image.Programs.Gone)
		}
		for kind, names := range map[facts.ImageChangeKind][]string{facts.PackagesAdded: added, facts.PackagesRemoved: removed, facts.PackagesUpdated: updated, facts.ProgramsGone: programs} {
			if len(names) > 0 {
				found = addChange(found, image.Platform, kind, names)
			}
		}
	}
	slices.SortStableFunc(found, func(first, second facts.ImageChange) int {
		return strings.Compare(string(first.Kind)+first.Platforms[0], string(second.Kind)+second.Platforms[0])
	})
	return found
}

// versionsOf joins the versions of a package that an image has several times.
func versionsOf(packages []Package) map[string]string {
	all := map[string]map[string]bool{}
	for _, entry := range packages {
		if all[entry.Name] == nil {
			all[entry.Name] = map[string]bool{}
		}
		all[entry.Name][entry.Version] = true
	}
	joined := map[string]string{}
	for name, versions := range all {
		joined[name] = strings.Join(slices.Sorted(maps.Keys(versions)), "+")
	}
	return joined
}

func addChange(changes []facts.ImageChange, platform string, kind facts.ImageChangeKind, names []string) []facts.ImageChange {
	slices.Sort(names)
	shown := names[:min(len(names), maxChangedNames)]
	index := slices.IndexFunc(changes, func(known facts.ImageChange) bool {
		return known.Kind == kind && known.Total == len(names) && slices.Equal(known.Names, shown)
	})
	if index < 0 {
		return append(changes, facts.ImageChange{Kind: kind, Platforms: []string{platform}, Names: shown, Total: len(names)})
	}
	changes[index].Platforms = append(changes[index].Platforms, platform)
	return changes
}
