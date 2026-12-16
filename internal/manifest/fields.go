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
	noisePrefixes = []string{"checksum/", "checksum."}
)

type difference struct {
	path   []string
	before any
	after  any
}

func (d difference) String() string {
	return strings.Join(d.path, ".")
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

// withoutNoise drops labels and annotations that change with every chart version and mean nothing.
func withoutNoise(value any) any {
	switch typed := value.(type) {
	case object:
		cleaned := make(object, len(typed))
		for key, child := range typed {
			if key == metadataField {
				child = quietMetadata(child)
			}
			cleaned[key] = withoutNoise(child)
		}
		return cleaned
	case []any:
		cleaned := make([]any, len(typed))
		for index, child := range typed {
			cleaned[index] = withoutNoise(child)
		}
		return cleaned
	default:
		return value
	}
}

func quietMetadata(metadata any) any {
	fields, valid := metadata.(object)
	if !valid {
		return metadata
	}
	quiet := maps.Clone(fields)
	for _, field := range []string{"labels", "annotations"} {
		entries, valid := fields[field].(object)
		if !valid {
			continue
		}
		kept := maps.Clone(entries)
		maps.DeleteFunc(kept, func(key string, value any) bool {
			_, isText := value.(string)
			return isText && isNoise(key)
		})
		quiet[field] = kept
		if len(kept) == 0 {
			delete(quiet, field)
		}
	}
	return quiet
}

func isNoise(key string) bool {
	return slices.Contains(noiseKeys, key) || slices.ContainsFunc(noisePrefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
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
