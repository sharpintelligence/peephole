package material

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	maxUnpackedBytes   = 1 << 30
	maxSearchedFile    = 16 << 20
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

	mentionsTooLarge  = "a file is too large to search"
	mentionsUnpacked  = "the repository is too large to search completely"
	mentionsSecret    = "a file that mentions an update may hold secrets and is not shown"
	mentionsBinary    = "a file that mentions an update is not text and is not shown"
	mentionsCut       = "a file mentions an update on more lines than are shown"
	mentionsSettings  = "a changed file has more lines that can set up an updated image than are shown"
	mentionsLeftOut   = "there are more files that mention an update than are shown"
	mentionsLineCut   = "a line that has to be read is cut"
	mentionsExcluded  = "the repository leaves files out of its archive"
	mentionsSubmodule = "the files of a submodule were not searched"

	stillPinned = "%s:%d still has the old version of %s"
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
	hidden    hiddenLines
}

// hiddenLines has lines with a secret, and how they are shown instead.
type hiddenLines map[string]string

// hideIn replaces the lines in the diff of their file, which shows some too.
func (h hiddenLines) hideIn(patch string) string {
	lines := strings.Split(patch, "\n")
	for index, line := range lines {
		if line == "" {
			continue
		}
		if shown, found := h[line[1:]]; found {
			lines[index] = line[:1] + shown
		}
	}
	return strings.Join(lines, "\n")
}

// addMentions also returns the pins that still have the old content of an
// updated image, and the secrets in the changed files.
func addMentions(material *review.Material, archive []byte, snapshot facts.Snapshot) ([]review.Obstacle, map[string]hiddenLines, error) {
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, nil, err
	}
	limited := &io.LimitedReader{R: unpacked, N: maxUnpackedBytes}
	files := tar.NewReader(limited)
	wanted := needlesFor(snapshot.Updates)
	nearby := withPublishers(wanted, snapshot.Updates)
	var found []fileMentions
	var leftBehind []review.Obstacle
	hidden := map[string]hiddenLines{}
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && limited.N <= 0 {
			material.Miss(review.MentionsSection, mentionsUnpacked, "")
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		_, name, _ := strings.Cut(header.Name, "/")
		if header.Size > maxSearchedFile {
			material.Miss(review.MentionsSection, mentionsTooLarge, name)
			continue
		}
		content, err := io.ReadAll(files)
		if err != nil {
			return nil, nil, err
		}
		leftBehind = append(leftBehind, oldPins(name, content, snapshot.Updates)...)
		looked := wanted
		if slices.ContainsFunc(snapshot.Files, func(changed string) bool { return path.Dir(changed) == path.Dir(name) }) {
			looked = nearby
		}
		changed := slices.Contains(snapshot.Files, name)
		var settings []int
		if changed {
			settings = settingsIn(name, content, snapshot.Updates)
		}
		if mentions := search(material, name, content, looked, changed, settings); mentions.relevance > unrelated {
			found = append(found, mentions)
			if changed {
				hidden[name] = mentions.hidden
			}
		}
	}
	keepMostRelevant(material, found)
	return leftBehind, hidden, nil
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
	found.relevance = level
	lines := strings.Split(string(content), "\n")
	chosen := chooseLines(material, name, lines, wanted, changed)
	settings = withoutBlank(lines, settings, chosen)
	if len(settings) > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsSettings, name)
		settings = settings[:maxMentionsPerFile]
	}
	found.hidden = hiddenLines{}
	for number, text := range usage.HideSecrets(name, content) {
		found.hidden[review.Visible(strings.TrimSuffix(lines[number-1], "\r"))] = review.Visible(text)
		lines[number-1] = text
	}
	for _, index := range slices.Sorted(slices.Values(slices.Concat(chosen, settings))) {
		isSetting := slices.Contains(settings, index)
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

// withoutBlank keeps the settings that say something and are not shown anyway.
func withoutBlank(lines []string, settings, chosen []int) []int {
	return slices.DeleteFunc(settings, func(index int) bool {
		return strings.TrimSpace(lines[index]) == "" || slices.Contains(chosen, index)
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
