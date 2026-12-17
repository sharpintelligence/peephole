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
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	maxMentionBytes    = 128 << 10
	maxMentionsPerFile = 300
	maxMentionLine     = 1000
	contextLines       = 3
	officialImages     = "library"
	attributesFile     = ".gitattributes"
	modulesFile        = ".gitmodules"
	leftOutOfArchive   = "export-ignore"

	nameNotClear      = "a name of a file is not clear, so another file can stand behind it"
	mentionsTooLarge  = "a file is too large to search"
	mentionsLines     = "a file that mentions an update has characters that only YAML takes for line breaks, so it counts lines in another way"
	mentionsBinary    = "a file that mentions an update is not text and is not shown"
	mentionsCut       = "a file mentions an update on more lines than are shown"
	mentionsMerges    = "a file with the old version of an image merges YAML mappings in a way that is not searched"
	mentionsSettings  = "a changed file has more lines that can set up an updated image than are shown"
	mentionsLeftOut   = "there are more files that mention an update than are shown"
	mentionsLineCut   = "a line that has to be read is cut"
	mentionsExcluded  = "the repository leaves files out of its archive"
	mentionsSubmodule = "the files of a submodule were not searched"

	onlyTheWord  = "only the word, without an image or a version beside it"
	wordNotText  = "it has only the word and is not text"
	wordOddLines = "it has only the word and counts its lines in another way"

	stillPinned = "%s still has the old version of %s"
)

type fileMentions struct {
	path      string
	relevance relevance
	lines     []mentionedLine
}

// mentionedLine has in onlyWords the names that are the only reason to show it.
type mentionedLine struct {
	review.Mention

	onlyWords []string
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
		material.NotShown = append(material.NotShown, result.gaps.NotShown...)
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

// keepMostRelevant shows every line that names an update in a place for an
// image or beside a version. Lines that have nothing but the word follow if all
// of them fit into a prompt, or else are counted.
func keepMostRelevant(material *review.Material, found []fileMentions) {
	slices.SortStableFunc(found, func(first, second fileMentions) int {
		return cmp.Or(cmp.Compare(second.relevance, first.relevance), strings.Compare(first.path, second.path))
	})
	var words, allowed []string
	for _, file := range found {
		for _, line := range file.lines {
			words = append(words, line.onlyWords...)
		}
	}
	slices.Sort(words)
	chosen := choose(found, nil)
	for _, word := range slices.Compact(words) {
		extended := append(slices.Clone(allowed), word)
		if candidate := choose(found, extended); len(candidate.leftOut) == 0 && review.MentionsFit(candidate.mentions) {
			chosen, allowed = candidate, extended
		}
	}
	for _, path := range chosen.leftOut {
		material.Miss(review.MentionsSection, mentionsLeftOut, path)
	}
	material.Mentions = append(material.Mentions, chosen.mentions...)
	material.NotShown = append(material.NotShown, chosen.notShown...)
	slices.SortFunc(material.NotShown, func(first, second review.NotShown) int { return strings.Compare(first.Path, second.Path) })
}

type choice struct {
	mentions []review.Mention
	notShown []review.NotShown
	leftOut  []string
}

func choose(found []fileMentions, words []string) choice {
	var chosen choice
	used := 0
	for _, file := range found {
		var lines []review.Mention
		size, hidden := 0, 0
		for _, line := range file.lines {
			if len(line.onlyWords) > 0 && !slices.ContainsFunc(line.onlyWords, func(word string) bool { return slices.Contains(words, word) }) {
				hidden++
				continue
			}
			lines = append(lines, line.Mention)
			size += len(line.Path) + len(line.Text)
		}
		if hidden > 0 {
			chosen.notShown = append(chosen.notShown, review.NotShown{Path: review.Visible(file.path), Lines: hidden, Reason: onlyTheWord})
		}
		if used+size > maxMentionBytes {
			chosen.leftOut = append(chosen.leftOut, file.path)
			continue
		}
		used += size
		chosen.mentions = append(chosen.mentions, lines...)
	}
	return chosen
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
	if !changed && !wanted.anywhereIn(string(content)) {
		return found
	}
	lines := strings.Split(string(content), "\n")
	named := wanted.namedIn(lines)
	level := besideAPin
	if !changed {
		level = named.relevance()
	}
	if isEncrypted(content) {
		material.NotShown = append(material.NotShown, review.NotShown{Path: review.Visible(name), Reason: encrypted})
		return found
	}
	withhold := func(gap, reason string) {
		if level == onlyNamedByWord {
			material.NotShown = append(material.NotShown, review.NotShown{Path: review.Visible(name), Reason: reason})
			return
		}
		material.Miss(review.MentionsSection, gap, name)
	}
	if bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content) {
		withhold(mentionsBinary, wordNotText)
		return found
	}
	if change.IsYAML(name) && !change.LinesAgree(content) {
		withhold(mentionsLines, wordOddLines)
		return found
	}
	found.relevance = level
	chosen := chooseLines(material, name, lines, named, changed)
	if change.IsWorkflow(name) {
		chosen = inPlace(content, chosen)
	}
	settings = withoutBlank(lines, settings, chosen)
	if len(settings) > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsSettings, name)
		settings = settings[:maxMentionsPerFile]
	}
	var onlyWords []int
	for index, line := range named {
		_, isChosen := slices.BinarySearch(chosen, index)
		_, isSetting := slices.BinarySearch(settings, index)
		if line.level == onlyNamedByWord && !isChosen && !isSetting {
			onlyWords = append(onlyWords, index)
		}
	}
	for _, index := range slices.Sorted(slices.Values(slices.Concat(chosen, settings, onlyWords))) {
		_, isSetting := slices.BinarySearch(settings, index)
		_, isOnlyWord := slices.BinarySearch(onlyWords, index)
		needsAll := isSetting || changed && belongsTogether.MatchString(lines[index])
		line := review.Visible(strings.TrimSuffix(lines[index], "\r"))
		text, showsNames := wanted.clip(line)
		if needsAll && len(line) > maxMentionLine || !showsNames {
			material.Miss(review.MentionsSection, mentionsLineCut, name)
		}
		mention := mentionedLine{Mention: review.Mention{Path: review.Visible(name), Line: index + 1, Text: text, Setting: isSetting}}
		if isOnlyWord {
			mention.onlyWords = named[index].words
		}
		found.lines = append(found.lines, mention)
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
func chooseLines(material *review.Material, name string, lines []string, named namedLines, changed bool) []int {
	byRelevance := map[relevance][]int{}
	shown := map[int]bool{}
	total := 0
	for index, line := range lines {
		if changed && belongsTogether.MatchString(line) {
			shown[index] = true
			total++
			continue
		}
		if level := named[index].level; level > onlyNamedByWord {
			byRelevance[level] = append(byRelevance[level], index)
			total++
		}
	}
	if total > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsCut, name)
	}
	left := maxMentionsPerFile
	for level := namesOldContent; level > onlyNamedByWord; level-- {
		around := contextLines
		if level == namedByPart {
			around = 1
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
	return slices.Sorted(maps.Keys(shown))
}
