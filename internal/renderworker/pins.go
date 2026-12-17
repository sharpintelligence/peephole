package renderworker

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	dependenciesField = "dependencies"
	versionField      = "version"
	appVersionField   = "appVersion"
	schemaFile        = "values.schema.json"
)

var (
	describingFields = []string{"description", "keywords", "home", "sources", "maintainers", "icon", "annotations"}
	schemaProse      = []string{"description", "title", "examples", "$comment"}
	lockFiles        = []string{"Chart.lock", "requirements.lock"}
	documentFolders  = []string{"ci", "tests", "unittests", "docs", "examples", "changelog", "changelogs"}
	documentName     = regexp.MustCompile(`(?i)^([^/]+\.(md|rst|adoc|md\.gotmpl|png|svg|ico|jpg)|(readme|changelog|changes|history|licen[cs]e|notice|authors|maintainers|owners|contributing)(\.txt)?)$`)
	plainVersion     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$`)
	plainDigest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	plainImage       = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?([a-z0-9][a-z0-9._/-]*)(?::([A-Za-z0-9_][A-Za-z0-9_.-]*))?(?:@sha256:[0-9a-f]{64})?$`)
	asksOutside      = regexp.MustCompile(`\.Capabilities\b|"Capabilities"|\blookup\b|\bRevision\b`)
	usesImage        = regexp.MustCompile(`(?i)image|appversion|containers|\.Files\b|\btpl\b`)
)

func compareCharts(request render.Request, before, after *side, response *render.Response, raise func(facts.RollbackCode, string)) []string {
	var changed []string
	movesImages := false
	for _, name := range unionOf(before.tree.files, after.tree.files) {
		old, isOld := before.tree.files[name]
		updated, isNew := after.tree.files[name]
		location := after.tree.chartOf(name)
		relative := strings.TrimPrefix(name, location)
		if isOld && isNew && string(old) == string(updated) || isDocument(relative) || location == "" && !after.usesInChart(path.Join(request.Unit.Directory, name)) && !after.tree.readsFiles() {
			continue
		}
		isHarmless := isOld && isNew
		switch {
		case slices.Contains(lockFiles, relative):
			isHarmless = true
		case relative == render.ChartFile, relative == legacyDependencies:
			isHarmless = isHarmless && sameChart(old, updated)
			movesImages = movesImages || applicationVersion(old) != applicationVersion(updated)
		case relative == valuesFile:
			isHarmless = isHarmless && onlyPins(old, updated)
			movesImages = true
		case relative == schemaFile:
			isHarmless = isHarmless && sameSchema(old, updated)
		default:
			isHarmless = false
		}
		if !isHarmless {
			changed = append(changed, name)
		}
	}
	for _, name := range changedFiles(request.Before, request.After) {
		if slices.Contains(request.Unit.Values, name) && !onlyPins(before.inspected.files.files[name], after.inspected.files.files[name]) {
			changed = append(changed, name)
		}
		movesImages = movesImages || slices.Contains(request.Unit.Values, name)
		if !after.usesInChart(name) {
			response.Unused = append(response.Unused, name)
		}
	}
	if unseen := after.unseenTemplates(); movesImages && len(changed) == 0 && len(unseen) > 0 {
		raise(facts.TemplateUnseen, "the new version may matter in a template that depends on the cluster and rendered nothing here: "+nameSome(unseen))
	}
	return changed
}

func unionOf[Value any](first, second map[string]Value) []string {
	all := slices.AppendSeq(slices.Collect(maps.Keys(first)), maps.Keys(second))
	slices.Sort(all)
	return slices.Compact(all)
}

func isDocument(relative string) bool {
	folder, _, isNested := strings.Cut(relative, "/")
	return documentName.MatchString(relative) || isNested && slices.Contains(documentFolders, folder)
}

func (t *chartTree) chartOf(name string) string {
	best := ""
	for _, location := range t.charts {
		if strings.HasPrefix(name, location) && len(location) > len(best) {
			best = location
		}
	}
	return best
}

func (t *chartTree) readsFiles() bool {
	for name, content := range t.files {
		if strings.HasPrefix(name, templatesDirectory) && strings.Contains(string(content), ".Files") {
			return true
		}
	}
	return false
}

// unseenTemplates lists the templates that rendered nothing although they can
// hold an image, in a chart whose templates ask for something that is
// different in a real cluster.
func (s *side) unseenTemplates() []string {
	var unseen []string
	for name, content := range s.tree.files {
		location := s.tree.chartOf(name)
		relative := strings.TrimPrefix(name, location)
		if !strings.HasPrefix(relative, templatesDirectory) || strings.HasPrefix(path.Base(name), "_") || path.Base(name) == "NOTES.txt" || s.rendered[name] {
			continue
		}
		if usesImage.Match(content) && (asksOutside.Match(content) || s.tree.definitionsAsk()) {
			unseen = append(unseen, name)
		}
	}
	slices.Sort(unseen)
	return unseen
}

func (t *chartTree) definitionsAsk() bool {
	for name, content := range t.files {
		if strings.HasPrefix(path.Base(name), "_") && asksOutside.Match(content) {
			return true
		}
	}
	return false
}

func readFields(content []byte) (map[string]any, bool) {
	documents, err := readDocuments(content)
	if err != nil || len(documents) != 1 {
		return nil, false
	}
	fields, isObject := documents[0].(map[string]any)
	return fields, isObject
}

func sameChart(before, after []byte) bool {
	old, isOld := readFields(before)
	updated, isNew := readFields(after)
	if !isOld || !isNew {
		return false
	}
	for _, fields := range []map[string]any{old, updated} {
		for _, field := range describingFields {
			delete(fields, field)
		}
		for _, field := range []string{versionField, appVersionField} {
			if written, isText := fields[field].(string); fields[field] != nil && (!isText || !plainVersion.MatchString(written)) {
				return false
			}
			delete(fields, field)
		}
		dependencies, _ := fields[dependenciesField].([]any)
		for _, dependency := range dependencies {
			if entry, isObject := dependency.(map[string]any); isObject {
				delete(entry, versionField)
			}
		}
	}
	return reflect.DeepEqual(old, updated)
}

func applicationVersion(chart []byte) any {
	fields, _ := readFields(chart)
	return fields[appVersionField]
}

func sameSchema(before, after []byte) bool {
	var old, updated any
	if errors.Join(json.Unmarshal(before, &old), json.Unmarshal(after, &updated)) != nil {
		return false
	}
	return reflect.DeepEqual(withoutProse(old), withoutProse(updated))
}

func withoutProse(schema any) any {
	switch typed := schema.(type) {
	case map[string]any:
		for key, child := range typed {
			if _, isText := child.(string); isText && slices.Contains(schemaProse, key) {
				delete(typed, key)
				continue
			}
			typed[key] = withoutProse(child)
		}
	case []any:
		for index, child := range typed {
			typed[index] = withoutProse(child)
		}
	}
	return schema
}

// onlyPins reports whether two YAML files differ in nothing but the tags and
// digests of images and the commits of remote bases.
func onlyPins(before, after []byte) bool {
	var documents [2][]any
	for index, content := range [][]byte{before, after} {
		decoded, err := readDocuments(content)
		if err != nil {
			return false
		}
		documents[index] = decoded
	}
	return samePinned("", documents[0], documents[1])
}

func samePinned(field string, before, after any) bool {
	if reflect.DeepEqual(before, after) {
		return true
	}
	switch old := before.(type) {
	case map[string]any:
		updated, isObject := after.(map[string]any)
		if !isObject || len(old) != len(updated) {
			return false
		}
		for key, child := range old {
			if current, isThere := updated[key]; !isThere || !samePinned(key, child, current) {
				return false
			}
		}
		return true
	case []any:
		updated, isList := after.([]any)
		return isList && slices.EqualFunc(old, updated, func(first, second any) bool { return samePinned(field, first, second) })
	case string:
		updated, isText := after.(string)
		return isText && isPin(field, old, updated)
	default:
		return false
	}
}

func isPin(field, before, after string) bool {
	both := func(shape *regexp.Regexp) bool { return shape.MatchString(before) && shape.MatchString(after) }
	name := strings.ToLower(field)
	switch {
	case strings.HasSuffix(name, "tag"):
		return both(plainVersion)
	case strings.Contains(name, "digest"):
		return both(plainDigest)
	case name == "image", name == "imagename":
		old, updated := plainImage.FindStringSubmatch(before), plainImage.FindStringSubmatch(after)
		return old != nil && updated != nil && old[1] == updated[1] && old[2] == updated[2]
	case slices.Contains(baseFields, field):
		old, isPinned := render.ParseRemote(before)
		updated, isStillPinned := render.ParseRemote(after)
		return isPinned && isStillPinned && old.Repository == updated.Repository && old.Directory == updated.Directory
	default:
		return false
	}
}

// compareKustomizations looks at every changed file below a kustomization
// that takes part. Whether kustomize reads it is tested by taking it away.
func compareKustomizations(ctx context.Context, request render.Request, before, after *side, response *render.Response) ([]string, error) {
	isOwn := map[string]bool{}
	for _, name := range changedFiles(request.Before, request.After) {
		isOwn[name] = true
	}
	var changed []string
	probed := 0
	for _, name := range unionOf(before.inspected.files.files, after.inspected.files.files) {
		old, isOld := before.inspected.files.original(name)
		updated, isNew := after.inspected.files.original(name)
		takesPart := isOwn[name] || before.inspected.holds(name) || after.inspected.holds(name)
		if !takesPart || isOld && isNew && string(old) == string(updated) {
			continue
		}
		_, leftOutBefore := before.inspected.leftOut[name]
		_, leftOutAfter := after.inspected.leftOut[name]
		if leftOutBefore || leftOutAfter {
			continue
		}
		if probed++; probed > maxProbedFiles {
			return append(changed, name), nil
		}
		readBefore, beforeErr := before.reads(ctx, name)
		readAfter, afterErr := after.reads(ctx, name)
		if err := errors.Join(beforeErr, afterErr); err != nil {
			return nil, err
		}
		switch {
		case !readBefore && !readAfter && isOwn[name]:
			response.Unused = append(response.Unused, name)
		case (readBefore || readAfter) && (!isOld || !isNew || !onlyPins(old, updated)):
			changed = append(changed, name)
		}
	}
	return changed, nil
}

func (i *inspection) holds(name string) bool {
	for directory := range i.visited {
		if directory == "." && !strings.HasPrefix(name, remotePrefix) || strings.HasPrefix(name, directory+"/") {
			return true
		}
	}
	return false
}
