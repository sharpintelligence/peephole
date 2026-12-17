package action

import (
	"fmt"
	"maps"
	"slices"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	namesShown   = 60
	defaultShown = 80
	unset        = "(none)"
)

// versions are the two definitions of an action with what else differs
// between its two commits.
type versions struct {
	before, after definition
	permissions   []string
	files         []string
}

// judge says what the difference means for the places that use the action.
func (v versions) judge(uses []facts.ActionUse) facts.ActionChange {
	var found facts.ActionChange
	found.Broken = v.broken(uses)
	found.Reaches = v.reaches()
	found.Loads = sorted(v.after.loads)
	found.Movable = slices.DeleteFunc(slices.Clone(found.Loads), func(load string) bool { return !isMovable(load) })

	added, removed, defaults := v.inputs(uses)
	var runtime []string
	if v.before.runtime != v.after.runtime {
		runtime = []string{v.before.runtime + ".." + v.after.runtime}
	}
	for _, difference := range []struct {
		kind  facts.ActionDifferenceKind
		names []string
	}{
		{facts.InputsAdded, added},
		{facts.InputsRemoved, removed},
		{facts.DefaultsChanged, defaults},
		{facts.RuntimeChanged, runtime},
		{facts.ScriptsChanged, changedKeys(v.before.scripts, v.after.scripts)},
		{facts.PermissionsNamed, v.permissions},
		{facts.FilesChanged, v.files},
	} {
		if total := len(difference.names); total > 0 {
			found.Differences = append(found.Differences, facts.ActionDifference{Kind: difference.kind, Names: difference.names[:min(total, namesShown)], Total: total})
		}
	}
	return found
}

// broken finds what the workflows rely on and the new version does not have.
func (v versions) broken(uses []facts.ActionUse) []string {
	var found []string
	for _, use := range uses {
		for _, name := range use.Inputs {
			_, before := v.before.inputs[name]
			if _, after := v.after.inputs[name]; before && !after {
				found = append(found, fmt.Sprintf("the input %s, which %s sets, is gone", name, use.Place()))
			}
		}
		for _, name := range use.Outputs {
			if v.before.outputs[name] && !v.after.outputs[name] {
				found = append(found, fmt.Sprintf("the output %s, which is read from %s, is gone", name, use.Place()))
			}
		}
		for name, after := range v.after.inputs {
			if v.needs(name, after) && !slices.Contains(use.Inputs, name) {
				found = append(found, fmt.Sprintf("the input %s is now required, and %s does not set it", name, use.Place()))
			}
		}
	}
	return sorted(found)
}

// needs reports whether an input became one that has to be set.
func (v versions) needs(name string, after input) bool {
	before, existed := v.before.inputs[name]
	mandatory := func(value input) bool { return value.required && value.fallback == "" }
	return mandatory(after) && (!existed || !mandatory(before))
}

// reaches finds other code, tokens and permissions that only the new version has.
func (v versions) reaches() []string {
	var found []string
	for _, load := range v.after.loads {
		if !slices.Contains(v.before.loads, load) {
			found = append(found, "it loads "+load+", which the old version did not")
		}
	}
	if v.after.readsToken && !v.before.readsToken {
		found = append(found, "it takes the token or the secrets of the workflow by itself, which the old version did not")
	}
	if !slices.Equal(v.before.permissions, v.after.permissions) {
		found = append(found, "its jobs have other permissions than before")
	}
	if !slices.Equal(v.before.secrets, v.after.secrets) {
		found = append(found, "it declares other secrets than before")
	}
	return sorted(found)
}

func (v versions) inputs(uses []facts.ActionUse) (added, removed, defaults []string) {
	for name, after := range v.after.inputs {
		before, existed := v.before.inputs[name]
		setEverywhere := !slices.ContainsFunc(uses, func(use facts.ActionUse) bool { return !slices.Contains(use.Inputs, name) })
		switch {
		case !existed:
			added = append(added, name)
		case before.fallback != after.fallback && !setEverywhere:
			defaults = append(defaults, fmt.Sprintf("%s: %s..%s", name, shown(before.fallback), shown(after.fallback)))
		}
	}
	for name := range v.before.inputs {
		if _, kept := v.after.inputs[name]; !kept && !slices.ContainsFunc(uses, func(use facts.ActionUse) bool { return slices.Contains(use.Inputs, name) }) {
			removed = append(removed, name)
		}
	}
	return sorted(added), sorted(removed), sorted(defaults)
}

func shown(value string) string {
	if value == "" {
		return unset
	}
	if characters := []rune(value); len(characters) > defaultShown {
		return string(characters[:defaultShown]) + "…"
	}
	return value
}

func changedKeys(before, after map[string]string) []string {
	var changed []string
	for key, value := range after {
		if old, existed := before[key]; !existed || old != value {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, kept := after[key]; !kept {
			changed = append(changed, key)
		}
	}
	return sorted(changed)
}

func newNames(before, after map[string]bool) []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(after)), func(name string) bool { return before[name] })
}

func sorted(names []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(names)))
}
