package manifest

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

const (
	metadataField = "metadata"
	nameField     = "name"
)

var (
	noiseKeys = []string{
		"helm.sh/chart", "chart", "heritage", "app.kubernetes.io/version", "app.kubernetes.io/managed-by", "controller-gen.kubebuilder.io/version",
	}
	checksumPrefixes = []string{"checksum/", "checksum."}
	templatedGroups  = []string{"apps", "batch"}
)

type difference struct {
	path   []string
	before any
	after  any
}

func (d difference) String() string {
	segments := slices.Clone(d.path)
	for index, segment := range segments {
		if looksSecret(segment) {
			segments[index] = hiddenValue
		}
	}
	return strings.Join(segments, ".")
}

func (d difference) field() string {
	return d.path[len(d.path)-1]
}

func sameValue(before, after any) bool {
	return reflect.DeepEqual(before, after)
}

func differences(before, after any) []difference {
	var found []difference
	collect(nil, absentIfEmpty(before), absentIfEmpty(after), &found)
	return found
}

func absentIfEmpty(value any) any {
	if fields, isObject := value.(object); isObject && len(fields) == 0 {
		return nil
	}
	return value
}

func collect(path []string, before, after any, found *[]difference) {
	if sameValue(before, after) {
		return
	}
	beforeFields, beforeValid := branches(before)
	afterFields, afterValid := branches(after)
	if beforeValid && afterValid && len(beforeFields)+len(afterFields) > 0 {
		reported := len(*found)
		for _, key := range slices.Sorted(maps.Keys(union(beforeFields, afterFields))) {
			collect(append(slices.Clone(path), key), beforeFields[key], afterFields[key], found)
		}
		if len(*found) > reported {
			return
		}
	}
	*found = append(*found, difference{path: path, before: before, after: after})
}

func union(first, second object) object {
	joined := object{}
	maps.Copy(joined, first)
	maps.Copy(joined, second)
	return joined
}

func branches(value any) (object, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, true
	case object:
		return typed, len(typed) > 0
	case []any:
		return keyed(typed), len(typed) > 0
	default:
		return nil, false
	}
}

func keyed(items []any) object {
	named, indexed := object{}, object{}
	for index, item := range items {
		indexed["["+strconv.Itoa(index)+"]"] = item
		name := text(at(item, nameField))
		if name == "" {
			continue
		}
		key := "[" + name + "]"
		if _, taken := named[key]; taken {
			key = "[" + strconv.Itoa(index) + ":" + name + "]"
		}
		named[key] = item
	}
	if len(named) == len(items) {
		return named
	}
	return indexed
}

func (r *Resource) quiet() object {
	if r == nil {
		return nil
	}
	countsChecksums := keptData(r) != nothingKept || r.kind == jobKind || r.kind == cronJobKind || r.qualifiedKind() == statefulSetKind
	isNoise := func(key string) bool {
		isChecksum := slices.ContainsFunc(checksumPrefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
		return slices.Contains(noiseKeys, key) || isChecksum && !countsChecksums
	}
	cleaned := quietAt(r.content, []string{metadataField}, isNoise)
	if slices.Contains(templatedGroups, r.group) {
		cleaned = quietAt(cleaned, []string{"spec", "template", metadataField}, isNoise)
		cleaned = quietAt(cleaned, []string{"spec", "jobTemplate", metadataField}, isNoise)
		cleaned = quietAt(cleaned, []string{"spec", "jobTemplate", "spec", "template", metadataField}, isNoise)
	}
	return cleaned
}

func quietAt(content object, path []string, isNoise func(string) bool) object {
	if len(path) == 0 {
		return content
	}
	child, isObject := content[path[0]].(object)
	if !isObject {
		return content
	}
	cleaned := maps.Clone(content)
	if len(path) > 1 {
		cleaned[path[0]] = quietAt(child, path[1:], isNoise)
		return cleaned
	}
	metadata := maps.Clone(child)
	for _, field := range []string{"labels", "annotations"} {
		entries, isObject := metadata[field].(object)
		if !isObject {
			continue
		}
		kept := maps.Clone(entries)
		maps.DeleteFunc(kept, func(key string, value any) bool {
			_, isScalar := branches(value)
			return !isScalar && isNoise(key)
		})
		metadata[field] = kept
		if len(kept) == 0 {
			delete(metadata, field)
		}
	}
	cleaned[path[0]] = metadata
	return cleaned
}

func changedFields(before, after any) string {
	found := differences(before, after)
	var names []string
	for _, change := range found[:min(len(found), shownFields)] {
		names = append(names, change.String())
	}
	if len(found) > shownFields {
		names = append(names, fmt.Sprintf("%d more", len(found)-shownFields))
	}
	return strings.Join(names, ", ")
}
