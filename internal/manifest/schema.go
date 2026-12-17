package manifest

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	definitionGroup = "apiextensions.k8s.io"
	definitionKind  = "CustomResourceDefinition"
	versionsField   = "versions"
	schemaField     = "schema"
	schemaRoot      = "openAPIV3Schema"
)

var (
	proseKeywords   = []string{"description", "title", "example", "externalDocs"}
	upperBounds     = []string{"maxLength", "maximum", "maxItems", "maxProperties"}
	lowerBounds     = []string{"minLength", "minimum", "minItems", "minProperties"}
	nestedSchemas   = []string{"items", "additionalProperties", "not"}
	tighteningWhen  = []string{"pattern", "format", "x-kubernetes-validations", "multipleOf", "uniqueItems", "exclusiveMaximum", "exclusiveMinimum"}
	typeKeyword     = "type"
	propertyKeyword = "properties"
	requiredKeyword = "required"
	allowedKeyword  = "enum"
	upperDirection  = 1
	lowerDirection  = -1
)

type schemaChanges struct {
	breaking []string
	other    []string
}

func (s *schemaChanges) breaks(format string, values ...any) {
	s.breaking = append(s.breaking, fmt.Sprintf(format, values...))
}

func (s *schemaChanges) notes(format string, values ...any) {
	s.other = append(s.other, fmt.Sprintf(format, values...))
}

func (s *schemaChanges) all() []string {
	return slices.Concat(s.breaking, s.other)
}

func isDefinition(kind identity) bool {
	return kind.group == definitionGroup && kind.kind == definitionKind
}

func customResourceDefinition(candidate pair) []finding {
	switch {
	case !isDefinition(candidate.identity()):
		return nil
	case candidate.before == nil:
		return []finding{{facts.CRDAdded, "going back would delete it with everything created from it"}}
	case candidate.after == nil:
		return []finding{{facts.CRDRemoved, "everything created from it is deleted"}}
	}
	changes := definitionChanges(candidate)
	if len(changes) == 0 {
		return nil
	}
	return []finding{{facts.CRDChanged, joined("%s", changes)}}
}

func definitionChanges(candidate pair) []string {
	before, after := candidate.contents()
	var changes schemaChanges
	beforeSpec, _ := before["spec"].(object)
	afterSpec, _ := after["spec"].(object)
	for _, field := range changedKeys(beforeSpec, afterSpec) {
		if field != versionsField {
			changes.notes("spec.%s changed", field)
		}
	}
	beforeVersions, afterVersions := byName(beforeSpec[versionsField]), byName(afterSpec[versionsField])
	for _, name := range changedKeys(beforeVersions, afterVersions) {
		previous, existed := beforeVersions[name].(object)
		current, exists := afterVersions[name].(object)
		switch {
		case !existed:
			changes.notes("version %s added", name)
		case !exists:
			changes.breaks("version %s removed", name)
		default:
			compareVersion(name, previous, current, &changes)
		}
	}
	return changes.all()
}

func byName(versions any) object {
	named := object{}
	for _, entry := range list(versions) {
		named[text(at(entry, nameField))] = entry
	}
	return named
}

func changedKeys(before, after object) []string {
	var changed []string
	for _, key := range slices.Sorted(maps.Keys(union(before, after))) {
		if !sameValue(before[key], after[key]) {
			changed = append(changed, key)
		}
	}
	return changed
}

func compareVersion(name string, before, after object, changes *schemaChanges) {
	for _, field := range changedKeys(before, after) {
		switch field {
		case schemaField:
			beforeSchema, _ := at(before, schemaField, schemaRoot).(object)
			afterSchema, _ := at(after, schemaField, schemaRoot).(object)
			compareSchema(name, beforeSchema, afterSchema, changes)
		case "served", "storage":
			changes.breaks("version %s: %s is now %v", name, field, after[field])
		default:
			changes.notes("version %s: %s changed", name, field)
		}
	}
}

func compareSchema(path string, before, after object, changes *schemaChanges) {
	for _, keyword := range changedKeys(before, after) {
		previous, current := before[keyword], after[keyword]
		_, wasSchema := previous.(object)
		_, isSchema := current.(object)
		switch {
		case slices.Contains(proseKeywords, keyword):
		case keyword == propertyKeyword:
			compareProperties(path, previous, current, changes)
		case slices.Contains(nestedSchemas, keyword) && wasSchema && isSchema:
			compareSchema(path+"[]", previous.(object), current.(object), changes)
		case keyword == requiredKeyword:
			compareSets(previous, current, func(gained string) { changes.breaks("%s.%s is now required", path, gained) },
				func(lost string) { changes.notes("%s.%s is no longer required", path, lost) })
		case keyword == allowedKeyword && previous != nil && current != nil:
			compareSets(previous, current, func(gained string) { changes.notes("%s also allows %s", path, gained) },
				func(lost string) { changes.breaks("%s no longer allows %s", path, lost) })
		case tightened(keyword, previous, current):
			changes.breaks("%s has a tighter %s", path, keyword)
		default:
			changes.notes("%s: %s changed", path, keyword)
		}
	}
}

func compareProperties(path string, before, after any, changes *schemaChanges) {
	previous, _ := before.(object)
	current, _ := after.(object)
	for _, name := range changedKeys(previous, current) {
		field := path + "." + name
		_, existed := previous[name]
		_, exists := current[name]
		switch {
		case !existed:
			changes.notes("field %s added", field)
		case !exists:
			changes.breaks("field %s removed", field)
		default:
			beforeSchema, _ := previous[name].(object)
			afterSchema, _ := current[name].(object)
			compareSchema(field, beforeSchema, afterSchema, changes)
		}
	}
}

func compareSets(before, after any, gained, lost func(string)) {
	previous, current := texts(before), texts(after)
	for _, value := range current {
		if !slices.Contains(previous, value) {
			gained(value)
		}
	}
	for _, value := range previous {
		if !slices.Contains(current, value) {
			lost(value)
		}
	}
}

func tightened(keyword string, before, after any) bool {
	switch {
	case after == nil:
		return strings.HasPrefix(keyword, "x-kubernetes-preserve-unknown") || keyword == "x-kubernetes-int-or-string"
	case keyword == typeKeyword, keyword == allowedKeyword, slices.Contains(tighteningWhen, keyword):
		return true
	case slices.Contains(upperBounds, keyword):
		return before == nil || compareNumbers(before, after) == upperDirection
	case slices.Contains(lowerBounds, keyword):
		return before == nil || compareNumbers(before, after) == lowerDirection
	default:
		return false
	}
}

func compareNumbers(first, second any) int {
	left, right := number(first), number(second)
	switch {
	case left > right:
		return upperDirection
	case left < right:
		return lowerDirection
	default:
		return 0
	}
}

func number(value any) float64 {
	switch typed := value.(type) {
	case int:
		return float64(typed)
	case float64:
		return typed
	default:
		return 0
	}
}

func withoutProse(definition object) object {
	entries, isList := at(definition, "spec", versionsField).([]any)
	if !isList {
		return definition
	}
	cleaned := make([]any, len(entries))
	for index, entry := range entries {
		cleaned[index] = entry
		if root, isObject := at(entry, schemaField, schemaRoot).(object); isObject {
			described, _ := entry.(object)
			described = maps.Clone(described)
			schema := maps.Clone(described[schemaField].(object))
			schema[schemaRoot] = schemaWithoutProse(root)
			described[schemaField] = schema
			cleaned[index] = described
		}
	}
	spec := maps.Clone(definition["spec"].(object))
	spec[versionsField] = cleaned
	copied := maps.Clone(definition)
	copied["spec"] = spec
	return copied
}

func schemaWithoutProse(schema object) object {
	cleaned := make(object, len(schema))
	for keyword, value := range schema {
		child, isObject := value.(object)
		switch {
		case slices.Contains(proseKeywords, keyword):
		case keyword == propertyKeyword && isObject:
			fields := make(object, len(child))
			for name, field := range child {
				fields[name] = field
				if nested, isSchema := field.(object); isSchema {
					fields[name] = schemaWithoutProse(nested)
				}
			}
			cleaned[keyword] = fields
		case slices.Contains(nestedSchemas, keyword) && isObject:
			cleaned[keyword] = schemaWithoutProse(child)
		default:
			cleaned[keyword] = value
		}
	}
	return cleaned
}
