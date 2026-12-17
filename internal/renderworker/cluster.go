package renderworker

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

const (
	globalValues      = "global"
	probeSuffix       = "-probe"
	upgradeFlag       = "--is-upgrade"
	apiVersionsFlag   = "--api-versions"
	importedValues    = "import-values"
	enoughTemplates   = 5
	maxProbes         = 40
	maxSingleVersions = 6
	impossibleLookup  = "fail"
	impossibleFields  = ".PeepholeNotKnown."
)

var (
	templateAction   = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	templateComment  = regexp.MustCompile(`(?s)\{\{-?\s*/\*.*?\*/\s*-?\}\}`)
	descriptiveLine  = regexp.MustCompile(`(?m)^\s*["']?(helm\.sh/chart|app\.kubernetes\.io/version|chart)["']?:.*$`)
	fileInclusion    = regexp.MustCompile(`\b(?:include|template)\s+\([^()]*\.BasePath[^()]*\)`)
	definitionStart  = regexp.MustCompile(`\{\{-?\s*(?:define|block)\s+"([^"]+)"`)
	inclusion        = regexp.MustCompile(`\b(?:include|template|block)\s+(?:"([^"]+)")?`)
	apiQuestion      = regexp.MustCompile(`\.Capabilities\.APIVersions\.Has\s*\(?\s*"([^"]+)"`)
	settledTool      = regexp.MustCompile(`\.Capabilities\.HelmVersion\b`)
	kubeQuestion     = regexp.MustCompile(`\.Capabilities\.KubeVersion\b`)
	clusterQuestion  = regexp.MustCompile(`\.Capabilities\b|"Capabilities"|\blookup\b`)
	wholeCluster     = regexp.MustCompile(`\.Capabilities(?:[^.A-Za-z0-9_]|$)|"Capabilities"`)
	clusterField     = regexp.MustCompile(`\.Capabilities\.`)
	clusterLookup    = regexp.MustCompile(`\blookup\b`)
	valuesReference  = regexp.MustCompile(`\.Values((?:\.[A-Za-z0-9_-]+)*)`)
	chartReference   = regexp.MustCompile(`\.Chart\b(?:\.([A-Za-z]+))?`)
	contentReference = regexp.MustCompile(`\.Files\b|\.Subcharts\b`)
)

type chartTree struct {
	files  map[string]string
	charts []string
}

type definition struct {
	file  string
	start int
	end   int
}

type templateSet struct {
	tree        *chartTree
	definitions map[string][]definition
}

func (t *chartTree) templates() []string {
	var found []string
	for name := range t.files {
		if _, inside, isTemplate := strings.Cut("/"+name, "/"+templatesDirectory); isTemplate && inside != path.Base(installationNotes) {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found
}

func newTemplateSet(tree *chartTree) templateSet {
	set := templateSet{tree: tree, definitions: map[string][]definition{}}
	for _, file := range tree.templates() {
		content := tree.files[file]
		starts := definitionStart.FindAllStringSubmatchIndex(content, -1)
		for index, start := range starts {
			end := len(content)
			if index+1 < len(starts) {
				end = starts[index+1][0]
			}
			name := content[start[2]:start[3]]
			set.definitions[name] = append(set.definitions[name], definition{file: file, start: start[0], end: end})
		}
	}
	return set
}

func actionsOf(content string) string {
	content = templateComment.ReplaceAllString(content, "")
	return strings.Join(templateAction.FindAllString(content, -1), "\n")
}

type reached struct {
	actions string
	whole   string
	used    []definition
}

func (s templateSet) reach(file string, withLabels bool) reached {
	content, isThere := s.tree.files[file]
	if !isThere || strings.HasPrefix(path.Base(file), "_") {
		return reached{}
	}
	var found reached
	var actions, texts []string
	seen := map[string]bool{}
	waiting := []string{content}
	for len(waiting) > 0 {
		text := waiting[0]
		waiting = waiting[1:]
		texts = append(texts, text)
		if !withLabels {
			text = descriptiveLine.ReplaceAllString(text, "")
		}
		executed := actionsOf(text)
		actions = append(actions, executed)
		for _, match := range inclusion.FindAllStringSubmatch(fileInclusion.ReplaceAllString(executed, ""), -1) {
			names := []string{match[1]}
			if match[1] == "" {
				names = slices.Sorted(maps.Keys(s.definitions))
			}
			for _, name := range names {
				if seen[name] {
					continue
				}
				seen[name] = true
				for _, defined := range s.definitions[name] {
					found.used = append(found.used, defined)
					waiting = append(waiting, s.tree.files[defined.file][defined.start:defined.end])
				}
			}
		}
	}
	found.actions, found.whole = strings.Join(actions, "\n"), strings.Join(texts, "\x00")
	return found
}

func chartVariants(unit render.Unit, before, after *side) (variants [][]string, complete bool) {
	variants = [][]string{nil, {upgradeFlag}}
	if len(unit.APIVersions) > 0 {
		return variants, true
	}
	var asked, all []string
	for _, template := range affectedTemplates(unit, before, after) {
		for _, match := range apiQuestion.FindAllStringSubmatch(template.before.actions+"\n"+template.after.actions, -1) {
			if apiName.MatchString(match[1]) {
				asked = append(asked, match[1])
			}
		}
	}
	slices.Sort(asked)
	asked = slices.Compact(asked)
	for _, name := range asked {
		all = append(all, apiVersionsFlag, name)
	}
	if len(asked) == 0 {
		return variants, true
	}
	variants = append(variants, all, append([]string{upgradeFlag}, all...))
	for _, name := range asked[:min(len(asked), maxSingleVersions)] {
		if len(asked) > 1 {
			variants = append(variants, []string{upgradeFlag, apiVersionsFlag, name})
		}
	}
	return variants, len(asked) <= maxSingleVersions
}

type affectedTemplate struct {
	name   string
	before reached
	after  reached
}

func affectedTemplates(unit render.Unit, before, after *side) []affectedTemplate {
	previous, current := newTemplateSet(before.tree), newTemplateSet(after.tree)
	inputs := changedInputs(unit, before, after)
	var found []affectedTemplate
	for _, name := range unionOf(before.tree.templates(), after.tree.templates()) {
		candidate := affectedTemplate{name: name, before: previous.reach(name, true), after: current.reach(name, true)}
		if candidate.before.whole != candidate.after.whole || inputs.affect(chartOf(after.tree, name), current.reach(name, false).actions) {
			found = append(found, candidate)
		}
	}
	return found
}

func settled(unit render.Unit, text string) string {
	text = settledTool.ReplaceAllString(apiQuestion.ReplaceAllString(text, ""), "")
	if unit.KubeVersion != "" {
		text = kubeQuestion.ReplaceAllString(text, "")
	}
	return text
}

func dependsOnCluster(ctx context.Context, unit render.Unit, before, after *side) ([]string, error) {
	var found []string
	probes := 0
	for _, template := range affectedTemplates(unit, before, after) {
		executed := false
		for _, version := range []struct {
			side *side
			text reached
		}{{before, template.before}, {after, template.after}} {
			remaining := settled(unit, version.text.actions)
			if executed || !clusterQuestion.MatchString(remaining) {
				continue
			}
			if probes++; probes > maxProbes || wholeCluster.MatchString(remaining) {
				executed = true
				continue
			}
			var err error
			if executed, err = version.side.asksCluster(ctx, template.name, version.text.used); err != nil {
				return nil, err
			}
		}
		if executed {
			found = append(found, template.name)
		}
		if len(found) == enoughTemplates {
			break
		}
	}
	return unionOf(found, slices.Concat(before.valuesThatAsk(), after.valuesThatAsk())), nil
}

func unionOf(first, second []string) []string {
	all := slices.Concat(first, second)
	slices.Sort(all)
	return slices.Compact(all)
}

func chartOf(tree *chartTree, file string) string {
	best := ""
	for _, location := range tree.charts {
		if strings.HasPrefix(file, location) && len(location) > len(best) {
			best = location
		}
	}
	return best
}

func (s *side) asksCluster(ctx context.Context, name string, used []definition) (bool, error) {
	content, isThere := s.tree.files[name]
	if !isThere {
		return false, nil
	}
	files := maps.Clone(s.tree.files)
	files[name] = s.failing(content)
	byFile := map[string][]definition{}
	for _, defined := range used {
		byFile[defined.file] = append(byFile[defined.file], defined)
	}
	for _, file := range s.tree.templates() {
		if _, isUsed := byFile[file]; !isUsed && file != name && !strings.HasPrefix(path.Base(file), "_") {
			delete(files, file)
		}
	}
	for file, parts := range byFile {
		if file == name {
			continue
		}
		slices.SortFunc(parts, func(first, second definition) int { return second.start - first.start })
		for _, part := range slices.Compact(parts) {
			text := files[file]
			files[file] = text[:part.start] + s.failing(text[part.start:part.end]) + text[part.end:]
		}
	}
	probe := &fileSet{files: map[string][]byte{}}
	for file, text := range files {
		probe.files[path.Join(s.unit.Directory, file)] = []byte(text)
	}
	for _, file := range s.unit.Values {
		probe.files[file] = s.inspected.files.files[file]
	}
	directory := s.directory + probeSuffix
	if err := os.Mkdir(directory, directoryMode); err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	if err := probe.write(directory); err != nil {
		return false, err
	}
	program := sandbox.Program{Path: s.worker.Helm, Directory: directory, Environment: environment(directory)}
	for _, variant := range s.variants[:len(s.renderings)] {
		program.Arguments = append(s.helmArguments(directory), variant...)
		if _, err := sandbox.Run(ctx, program, s.worker.Limits); err != nil {
			return true, ctx.Err()
		}
	}
	return false, nil
}

func (s *side) failing(text string) string {
	return templateAction.ReplaceAllStringFunc(text, func(action string) string {
		if templateComment.MatchString(action) {
			return action
		}
		kept := map[string]string{}
		keep := func(question string) string {
			mark := fmt.Sprintf("\x00%d\x00", len(kept))
			kept[mark] = question
			return mark
		}
		action = settledTool.ReplaceAllStringFunc(apiQuestion.ReplaceAllStringFunc(action, keep), keep)
		if s.unit.KubeVersion != "" {
			action = kubeQuestion.ReplaceAllStringFunc(action, keep)
		}
		action = clusterLookup.ReplaceAllString(clusterField.ReplaceAllString(action, impossibleFields), impossibleLookup)
		for mark, question := range kept {
			action = strings.Replace(action, mark, question, 1)
		}
		return action
	})
}

type inputChanges struct {
	values   map[string][][]string
	chart    map[string][]string
	contents map[string]bool
}

func (c inputChanges) affect(location, text string) bool {
	for _, reference := range valuesReference.FindAllStringSubmatch(text, -1) {
		referenced := strings.Split(strings.Trim(reference[1], "."), ".")
		if reference[1] == "" {
			referenced = nil
		}
		if slices.ContainsFunc(c.values[location], func(changed []string) bool { return overlaps(referenced, changed) }) {
			return true
		}
	}
	for _, reference := range chartReference.FindAllStringSubmatch(text, -1) {
		if len(c.chart[location]) > 0 && (reference[1] == "" || slices.Contains(c.chart[location], strings.ToLower(reference[1]))) {
			return true
		}
	}
	return len(c.contents) > 0 && contentReference.MatchString(text)
}

func overlaps(first, second []string) bool {
	shared := min(len(first), len(second))
	return slices.Equal(first[:shared], second[:shared])
}

func changedInputs(unit render.Unit, before, after *side) inputChanges {
	changes := inputChanges{values: map[string][][]string{}, chart: map[string][]string{}, contents: map[string]bool{}}
	for _, name := range unionOf(slices.Collect(maps.Keys(before.tree.files)), slices.Collect(maps.Keys(after.tree.files))) {
		if before.tree.files[name] != after.tree.files[name] && !strings.Contains("/"+name, "/"+templatesDirectory) && !slices.Contains(chartFiles, path.Base(name)) {
			changes.contents[name] = true
		}
	}
	locations := unionOf(before.tree.charts, after.tree.charts)
	for _, location := range locations {
		old, updated := parsed(before.tree.files[location+render.ChartFile]), parsed(after.tree.files[location+render.ChartFile])
		for _, path := range changedPaths(nil, old, updated) {
			changes.chart[location] = append(changes.chart[location], strings.ToLower(strings.Join(path[:min(len(path), 1)], "")))
		}
		changes.spread(locations, location, changedPaths(nil, parsed(before.tree.files[location+valuesFile]), parsed(after.tree.files[location+valuesFile])), after.tree)
	}
	for _, file := range unit.Values {
		changes.spread(locations, "", changedPaths(nil, parsed(string(before.inspected.files.files[file])), parsed(string(after.inspected.files.files[file]))), after.tree)
	}
	for _, location := range locations {
		if len(changes.values) > 0 && strings.Contains(after.tree.files[location+render.ChartFile], importedValues) {
			changes.values[location] = append(changes.values[location], nil)
		}
	}
	return changes
}

func (c inputChanges) spread(locations []string, from string, changed [][]string, tree *chartTree) {
	if len(changed) == 0 {
		return
	}
	c.values[from] = append(c.values[from], changed...)
	for _, location := range locations {
		relative, isBelow := strings.CutPrefix(location, from+chartsDirectory)
		folder, rest, _ := strings.Cut(relative, "/")
		if !isBelow || rest != "" {
			continue
		}
		var inside [][]string
		for _, path := range changed {
			switch {
			case len(path) == 0 || path[0] == globalValues:
				inside = append(inside, path)
			case path[0] == folder || path[0] == tree.nameOf(location) || tree.isAlias(from, path[0]):
				inside = append(inside, path[1:])
			}
		}
		c.spread(locations, location, inside, tree)
	}
}

func (t *chartTree) nameOf(location string) string {
	name, _ := parsed(t.files[location+render.ChartFile])["name"].(string)
	return name
}

func (t *chartTree) isAlias(location, key string) bool {
	dependencies, _ := parsed(t.files[location+render.ChartFile])["dependencies"].([]any)
	return slices.ContainsFunc(dependencies, func(dependency any) bool {
		fields, _ := dependency.(map[string]any)
		return fields["alias"] == key
	})
}

func parsed(content string) map[string]any {
	var fields map[string]any
	_ = yaml.Unmarshal([]byte(content), &fields)
	return fields
}

func changedPaths(prefix []string, before, after map[string]any) [][]string {
	keys := maps.Clone(before)
	if keys == nil {
		keys = map[string]any{}
	}
	maps.Copy(keys, after)
	var changed [][]string
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		if reflect.DeepEqual(before[key], after[key]) {
			continue
		}
		path := append(slices.Clone(prefix), key)
		old, wasObject := before[key].(map[string]any)
		updated, isObject := after[key].(map[string]any)
		if wasObject && isObject {
			changed = append(changed, changedPaths(path, old, updated)...)
			continue
		}
		changed = append(changed, path)
	}
	return changed
}

func (s *side) valuesThatAsk() []string {
	var found []string
	check := func(name, content string) {
		if asks(parsed(content)) {
			found = append(found, name)
		}
	}
	for _, location := range s.tree.charts {
		check(location+valuesFile, s.tree.files[location+valuesFile])
	}
	for _, file := range s.unit.Values {
		check(file, string(s.inspected.files.files[file]))
	}
	return found
}

func asks(value any) bool {
	switch typed := value.(type) {
	case string:
		return clusterQuestion.MatchString(actionsOf(typed))
	case []any:
		return slices.ContainsFunc(typed, asks)
	case map[string]any:
		for _, child := range typed {
			if asks(child) {
				return true
			}
		}
	}
	return false
}
