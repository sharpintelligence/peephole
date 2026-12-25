package renderworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

const (
	dependenciesField = "dependencies"
	versionField      = "version"
	appVersionField   = "appVersion"
	schemaFile        = "values.schema.json"
	textTag           = "!!str"
)

var (
	describingFields = []string{"description", "keywords", "home", "sources", "maintainers", "icon", "annotations"}
	schemaProse      = []string{"description", "title", "examples", "$comment"}
	lockFiles        = []string{"Chart.lock", "requirements.lock"}
	documentFolders  = []string{"ci", "tests", "unittests", "docs", "examples", "changelog", "changelogs"}
	documentName     = regexp.MustCompile(`(?i)^([^/]+\.(md|rst|adoc|md\.gotmpl|png|svg|ico|jpg)|(readme|changelog|changes|history|licen[cs]e|notice|authors|maintainers|owners|contributing)(\.txt)?)$`)
	fileAccess       = regexp.MustCompile(`\.Files\b|["'` + "`" + `]Files\b`)
	clusterWord      = regexp.MustCompile(`(?i)capabilities|lookup|release\.revision`)
	plainVersion     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$`)
	plainDigest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	plainImage       = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?([a-z0-9][a-z0-9._/-]*)(?::([A-Za-z0-9_][A-Za-z0-9_.-]*))?(?:@sha256:[0-9a-f]{64})?$`)
)

func compareCharts(request render.Request, before, after *side, response *render.Response, raise func(facts.RollbackCode, string)) []string {
	var changed []string
	readsFiles := after.tree.readsFiles() || before.tree.readsFiles()
	for _, name := range unionOf(before.tree.files, after.tree.files) {
		old, isOld := before.tree.files[name]
		updated, isNew := after.tree.files[name]
		location := after.tree.chartOf(name)
		relative := strings.TrimPrefix(name, location)
		if isOld && isNew && string(old) == string(updated) || !readsFiles && (isDocument(relative) || location == "" && !after.usesInChart(path.Join(request.Unit.Directory, name))) {
			continue
		}
		isHarmless := isOld && isNew
		switch {
		case slices.Contains(lockFiles, relative):
			isHarmless = true
		case relative == render.ChartFile, relative == legacyDependencies:
			isHarmless = isHarmless && sameChart(old, updated)
		case relative == valuesFile:
			isHarmless = isHarmless && onlyPins(old, updated)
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
		if !after.usesInChart(name) {
			response.Unused = append(response.Unused, name)
		}
	}
	if unseen := after.unseenTemplates(); len(unseen) > 0 && (before.mentionsCluster() || after.mentionsCluster()) {
		raise(facts.TemplateUnseen, "no resource came from "+nameSome(unseen)+", which may be different in your cluster")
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
		relative := strings.TrimPrefix(name, t.chartOf(name))
		if (strings.HasPrefix(relative, templatesDirectory) || relative == valuesFile) && fileAccess.Match(content) {
			return true
		}
	}
	return false
}

func (s *side) mentionsCluster() bool {
	for _, content := range s.tree.files {
		if clusterWord.Match(content) {
			return true
		}
	}
	return slices.ContainsFunc(s.unit.Values, func(name string) bool { return clusterWord.Match(s.inspected.files.files[name]) })
}

func (s *side) unseenTemplates() []string {
	var unseen []string
	for name := range s.tree.files {
		isTemplate := strings.HasPrefix(strings.TrimPrefix(name, s.tree.chartOf(name)), templatesDirectory)
		if base := path.Base(name); isTemplate && !strings.HasPrefix(base, "_") && base != "NOTES.txt" && !s.rendered[name] {
			unseen = append(unseen, name)
		}
	}
	slices.Sort(unseen)
	return unseen
}

// templatesWithResources reads helm's output and returns the templates from
// which at least one resource came. helm names the template in the first line
// of each document.
func templatesWithResources(output string) []string {
	var found []string
	for _, document := range documentStart.Split(output, -1) {
		match := renderedFrom.FindStringSubmatch(document)
		var content map[string]any
		if match != nil && yaml.Unmarshal([]byte(document), &content) == nil && len(content) > 0 {
			found = append(found, match[1])
		}
	}
	return found
}

func sameChart(before, after []byte) bool {
	old, oldErr := readNodes(before)
	updated, newErr := readNodes(after)
	if oldErr != nil || newErr != nil || len(old) != 1 || len(updated) != 1 {
		return false
	}
	for _, fields := range []*yaml.Node{old[0], updated[0]} {
		for _, version := range withoutFields(fields, versionField, appVersionField) {
			if version.Kind != yaml.ScalarNode || !plainVersion.MatchString(version.Value) {
				return false
			}
		}
		withoutFields(fields, describingFields...)
		for index := 0; index+1 < len(fields.Content); index += 2 {
			if fields.Content[index].Value == dependenciesField {
				for _, dependency := range fields.Content[index+1].Content {
					withoutFields(dependency, versionField)
				}
			}
		}
	}
	return samePinned("", old[0], updated[0])
}

func withoutFields(mapping *yaml.Node, names ...string) []*yaml.Node {
	var kept, removed []*yaml.Node
	for index := 0; mapping.Kind == yaml.MappingNode && index+1 < len(mapping.Content); index += 2 {
		if slices.Contains(names, mapping.Content[index].Value) {
			removed = append(removed, mapping.Content[index+1])
			continue
		}
		kept = append(kept, mapping.Content[index], mapping.Content[index+1])
	}
	if mapping.Kind == yaml.MappingNode {
		mapping.Content = kept
	}
	return removed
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
	old, oldErr := readNodes(before)
	updated, newErr := readNodes(after)
	return oldErr == nil && newErr == nil && slices.EqualFunc(old, updated, func(first, second *yaml.Node) bool { return samePinned("", first, second) })
}

func readNodes(content []byte) ([]*yaml.Node, error) {
	var found []*yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return found, nil
		}
		if err != nil {
			return nil, err
		}
		found = append(found, document.Content...)
	}
}

// samePinned compares the type and the text of every value. Whether a text is
// quoted belongs to its type, because helm reads a plain no as false.
func samePinned(field string, before, after *yaml.Node) bool {
	isQuoted := func(node *yaml.Node) bool { return node.Style&^(yaml.FlowStyle|yaml.TaggedStyle) != 0 }
	sameText := before.Value == after.Value && before.ShortTag() == after.ShortTag() && isQuoted(before) == isQuoted(after)
	if before.Kind != after.Kind || before.Anchor != after.Anchor || len(before.Content) != len(after.Content) {
		return false
	}
	if before.Kind == yaml.ScalarNode {
		bothText := before.ShortTag() == textTag && after.ShortTag() == textTag
		return sameText || bothText && before.Value != after.Value && isPin(field, before.Value, after.Value)
	}
	if !sameText {
		return false
	}
	for index, child := range before.Content {
		name := field
		if before.Kind == yaml.MappingNode {
			name = ""
			if index%2 == 1 {
				name = before.Content[index-1].Value
			}
		}
		if !samePinned(name, child, after.Content[index]) {
			return false
		}
	}
	return true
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
// that takes part. Whether kustomize reads it is tested by taking it away. If
// kustomize then fails and does not say that this file is missing, the test
// has no result and a reason is raised.
func compareKustomizations(ctx context.Context, request render.Request, before, after *side, response *render.Response, raise func(facts.RollbackCode, string)) ([]string, error) {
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
		for _, probed := range []*side{before, after} {
			if probed.doubts[name] != nil {
				raise(facts.RenderIncomplete, probed.name+" the update: kustomize failed without "+name+" for another reason than the missing file, so it is not known whether the file is read")
			}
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
