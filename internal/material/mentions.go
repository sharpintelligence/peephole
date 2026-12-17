package material

import (
	"bytes"
	"cmp"
	"context"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	maxMentionBytes    = 128 << 10
	maxMentionsPerFile = 300
	maxMentionLine     = 1000
	contextLines       = 3
	shortestName       = 4
	versionComponents  = 3
	officialImages     = "library"
	attributesFile     = ".gitattributes"
	modulesFile        = ".gitmodules"
	leftOutOfArchive   = "export-ignore"

	nameNotClear      = "a name of a file is not clear, so another file can stand behind it"
	mentionsTooLarge  = "a file is too large to search"
	mentionsSecret    = "a file that mentions an update may hold secrets and is not shown"
	mentionsLines     = "a file that mentions an update has characters that only YAML takes for line breaks, so it counts lines in another way"
	mentionsBinary    = "a file that mentions an update is not text and is not shown"
	mentionsCut       = "a file mentions an update on more lines than are shown"
	mentionsMerges    = "a file with the old version of an image merges YAML mappings in a way that is not searched"
	mentionsSettings  = "a changed file has more lines that can set up an updated image than are shown"
	mentionsLeftOut   = "there are more files that mention an update than are shown"
	mentionsLineCut   = "a line that has to be read is cut"
	mentionsExcluded  = "the repository leaves files out of its archive"
	mentionsSubmodule = "the files of a submodule were not searched"

	stillPinned = "%s still has the old version of %s"
)

// relevance orders lines: what still names the old version or digest is most
// likely a pin that was left behind.
type relevance int

const (
	unrelated relevance = iota
	namedByPart
	namedInFull
	namesOldContent
	besideAPin
)

type needles map[relevance][]string

func needlesFor(updates []facts.Update) needles {
	wanted := needles{}
	add := func(level relevance, text string) { wanted[level] = append(wanted[level], strings.ToLower(text)) }
	for _, update := range updates {
		add(namedInFull, update.Package)
		if registry, rest, found := strings.Cut(update.Package, "/"); found && strings.Contains(registry, ".") && strings.Contains(rest, "/") {
			add(namedInFull, rest)
		}
		if update.OldDigest != "" && update.OldDigest != update.NewDigest {
			add(namesOldContent, hexOf(update.OldDigest))
		}
		if name := path.Base(update.Package); len(name) >= shortestName {
			add(namedByPart, name)
		}
		if old := numbersOf(update.OldVersion); !onlyDigest(update) && len(strings.Split(old, ".")) >= versionComponents {
			add(namesOldContent, old)
		}
	}
	return wanted
}

// withPublishers also looks for other images of the same publisher, which is
// worth it only next to a changed file.
func withPublishers(wanted needles, updates []facts.Update) needles {
	extended := maps.Clone(wanted)
	extended[namedByPart] = slices.Clone(wanted[namedByPart])
	for _, update := range updates {
		publisher := path.Base(path.Dir(update.Datasource.Canonical(update.Package)))
		if publisher != officialImages {
			extended[namedByPart] = append(extended[namedByPart], publisher+"/")
		}
	}
	return extended
}

func (n needles) relevanceOf(text string) relevance {
	text = strings.ToLower(text)
	for level := namesOldContent; level > unrelated; level-- {
		if slices.ContainsFunc(n[level], func(name string) bool { return strings.Contains(text, name) }) {
			return level
		}
	}
	return unrelated
}

type fileMentions struct {
	path      string
	relevance relevance
	lines     []review.Mention
}

// addMentions also returns the pins that still have the old content of an
// updated image. What is found is in the order of the paths, wherever a file
// was read from.
func (d *Desk) addMentions(ctx context.Context, material *review.Material, files []github.TreeEntry, base string, snapshot facts.Snapshot) ([]review.Obstacle, error) {
	files = slices.SortedFunc(slices.Values(files), func(first, second github.TreeEntry) int { return strings.Compare(first.Path, second.Path) })
	for index, entry := range files {
		if strings.ContainsRune(entry.Path, utf8.RuneError) || index > 0 && files[index-1].Path == entry.Path {
			material.Miss(review.MentionsSection, nameNotClear, entry.Path)
		}
	}
	objects, err := needed(files)
	if err != nil {
		return nil, err
	}
	repository, err := d.provide(ctx, snapshot.Subject.Repository, base, objects)
	if err != nil {
		return nil, err
	}
	paths := map[string][]int{}
	for index, entry := range files {
		if searchable(entry) {
			paths[entry.SHA] = append(paths[entry.SHA], index)
		}
	}
	wanted := needlesFor(snapshot.Updates)
	nearby := withPublishers(wanted, snapshot.Updates)
	results := make([]inFile, len(files))
	var manifests usage.Manifests
	err = repository.contents(objects, func(object string, content []byte) {
		for _, index := range paths[object] {
			name := files[index].Path
			manifests.Add(name, content, slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool { return slices.Contains(update.Files, name) }))
			looked := wanted
			if slices.ContainsFunc(snapshot.Files, func(changed string) bool { return path.Dir(changed) == path.Dir(name) }) {
				looked = nearby
			}
			result := &results[index]
			result.leftBehind = oldPins(name, content, snapshot.Updates)
			if canHideOldPin(name, content, snapshot.Updates) {
				result.gaps.Miss(review.MentionsSection, mentionsMerges, name)
			}
			changed := slices.Contains(snapshot.Files, name)
			var settings []int
			if changed {
				settings = settingsIn(name, content, snapshot.Updates)
			}
			result.mentions = search(&result.gaps, name, content, looked, changed, settings)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := addMounted(material, repository, files, mountsOf(&manifests, snapshot.Updates), manifests.DeclaredSecrets()); err != nil {
		return nil, err
	}
	var found []fileMentions
	var leftBehind []review.Obstacle
	for index, result := range results {
		if entry := files[index]; entry.Regular() && !searchable(entry) {
			material.Miss(review.MentionsSection, mentionsTooLarge, entry.Path)
		}
		material.Gaps = append(material.Gaps, result.gaps.Gaps...)
		leftBehind = append(leftBehind, result.leftBehind...)
		if result.mentions.relevance > unrelated {
			found = append(found, result.mentions)
		}
	}
	keepMostRelevant(material, found)
	return leftBehind, nil
}

// inFile is what one file says about the updates.
type inFile struct {
	leftBehind []review.Obstacle
	gaps       review.Material
	mentions   fileMentions
}

func keepMostRelevant(material *review.Material, found []fileMentions) {
	slices.SortStableFunc(found, func(first, second fileMentions) int {
		return cmp.Or(cmp.Compare(second.relevance, first.relevance), strings.Compare(first.path, second.path))
	})
	used := 0
	for _, file := range found {
		size := 0
		for _, line := range file.lines {
			size += len(line.Path) + len(line.Text)
		}
		if used+size > maxMentionBytes {
			material.Miss(review.MentionsSection, mentionsLeftOut, file.path)
			continue
		}
		used += size
		material.Mentions = append(material.Mentions, file.lines...)
	}
}

func search(material *review.Material, name string, content []byte, wanted needles, changed bool, settings []int) fileMentions {
	found := fileMentions{path: name}
	switch path.Base(name) {
	case attributesFile:
		if bytes.Contains(content, []byte(leftOutOfArchive)) {
			material.Miss(review.MentionsSection, mentionsExcluded, name)
		}
	case modulesFile:
		material.Miss(review.MentionsSection, mentionsSubmodule, name)
	}
	level := wanted.relevanceOf(string(content))
	if changed {
		level = besideAPin
	}
	if level == unrelated {
		return found
	}
	if policy.HoldsSecrets(name) {
		material.Miss(review.MentionsSection, mentionsSecret, name)
		return found
	}
	if bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content) {
		material.Miss(review.MentionsSection, mentionsBinary, name)
		return found
	}
	if change.IsYAML(name) && !change.LinesAgree(content) {
		material.Miss(review.MentionsSection, mentionsLines, name)
		return found
	}
	found.relevance = level
	lines := strings.Split(string(content), "\n")
	chosen := chooseLines(material, name, lines, wanted, changed)
	if change.IsWorkflow(name) {
		chosen = inPlace(content, chosen)
	}
	settings = withoutBlank(lines, settings, chosen)
	if len(settings) > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsSettings, name)
		settings = settings[:maxMentionsPerFile]
	}
	for _, index := range slices.Sorted(slices.Values(slices.Concat(chosen, settings))) {
		_, isSetting := slices.BinarySearch(settings, index)
		text, whole := clip(review.Visible(strings.TrimSuffix(lines[index], "\r")))
		if !whole && (isSetting || wanted.relevanceOf(lines[index]) > unrelated || changed && belongsTogether.MatchString(lines[index])) {
			material.Miss(review.MentionsSection, mentionsLineCut, name)
		}
		found.lines = append(found.lines, review.Mention{Path: review.Visible(name), Line: index + 1, Text: text, Setting: isSetting})
	}
	return found
}

// settingsIn returns the indexes of the lines that can set up an image updated
// in this file.
func settingsIn(name string, content []byte, updates []facts.Update) []int {
	var found []int
	for _, update := range updates {
		if !slices.Contains(update.Files, name) {
			continue
		}
		for _, line := range usage.Settings(name, content, update) {
			found = append(found, line-1)
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

// inPlace adds the lines that lines of a workflow need to keep their place. One
// of another job or step would otherwise look like one of the step before it.
func inPlace(content []byte, indexes []int) []int {
	lines := make([]int, len(indexes))
	for position, index := range indexes {
		lines[position] = index + 1
	}
	all := slices.Clone(indexes)
	for _, line := range usage.Keys(content, lines) {
		all = append(all, line-1)
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// withoutBlank keeps the settings that say something and are not among the
// chosen ones, which are in order.
func withoutBlank(lines []string, settings, chosen []int) []int {
	return slices.DeleteFunc(settings, func(index int) bool {
		_, shown := slices.BinarySearch(chosen, index)
		return shown || strings.TrimSpace(lines[index]) == ""
	})
}

// chooseLines returns the numbers of the lines to show, in order. Lines that
// name the update in full or its old content come with the lines around them.
// Of a changed file, every line with a comment, a version or an image is shown.
func chooseLines(material *review.Material, name string, lines []string, wanted needles, changed bool) []int {
	byRelevance := map[relevance][]int{}
	shown := map[int]bool{}
	total := 0
	for index, line := range lines {
		if changed && belongsTogether.MatchString(line) {
			shown[index] = true
			total++
			continue
		}
		if level := wanted.relevanceOf(line); level > unrelated {
			byRelevance[level] = append(byRelevance[level], index)
			total++
		}
	}
	if total > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsCut, name)
	}
	left := maxMentionsPerFile
	for level := namesOldContent; level > unrelated; level-- {
		around := contextLines
		if level == namedByPart {
			around = 0
		}
		hits := byRelevance[level]
		hits = hits[:min(left, len(hits))]
		left -= len(hits)
		for _, hit := range hits {
			for index := max(0, hit-around); index <= min(len(lines)-1, hit+around); index++ {
				shown[index] = true
			}
		}
	}
	chosen := make([]int, 0, len(shown))
	for index := range shown {
		chosen = append(chosen, index)
	}
	slices.Sort(chosen)
	return chosen
}

func clip(line string) (clipped string, whole bool) {
	if len(line) <= maxMentionLine {
		return line, true
	}
	return strings.ToValidUTF8(line[:maxMentionLine], "") + "…", false
}
