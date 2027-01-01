package material

import (
	"bytes"
	"cmp"
	"context"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	maxMentionBytes    = 128 << 10
	maxMentionsPerFile = 300
	maxContextLine     = 1000
	contextLines       = 3
	paragraphSide      = 40
	officialImages     = "library"
	attributesFile     = ".gitattributes"
	modulesFile        = ".gitmodules"
	checksumsFile      = "go.sum"
	leftOutOfArchive   = "export-ignore"

	nameNotClear        = "a name of a file is not clear, so another file can stand behind it"
	mentionsTooLarge    = "a file is too large to search"
	mentionsLines       = "a file that mentions an update has characters that only YAML takes for line breaks, so it counts lines in another way"
	mentionsBinary      = "a file that mentions an update is not text and is not shown"
	mentionsCut         = "a file mentions an update on more lines than are shown"
	mentionsMerges      = "a file with the old version of an image merges YAML mappings in a way that is not searched"
	mentionsSettings    = "a file has more lines that can set up an update than are shown"
	mentionsLeftOut     = "there are more files that mention an update than are shown"
	mentionsLineTooLong = "a line that has to be read is too long to show"
	mentionsEncrypted   = "an encrypted file that mentions an update still has its old version where that can be read"
	mentionsExcluded    = "the repository leaves files out of its archive"
	mentionsSubmodule   = "the files of a submodule were not searched"

	wordNotText = "it is not text and has a word of the name"

	stillPinned = "%s still has the old version of %s"
)

// encryptedValue is how SOPS writes a value, between keys that can be read.
var encryptedValue = regexp.MustCompile(`ENC\[[^\]]*\]`)

// fileMentions has the lines that are always shown and, in order too, the
// paragraphs of every line that has a name or a word of it.
type fileMentions struct {
	path       string
	relevance  relevance
	lines      []review.Mention
	paragraphs []review.Mention
}

// together returns all lines in order. One that is in a paragraph is no longer
// only a setting.
func (f fileMentions) together() fileMentions {
	inParagraph := map[int]bool{}
	for _, line := range f.paragraphs {
		inParagraph[line.Line] = true
	}
	others := slices.DeleteFunc(slices.Clone(f.lines), func(line review.Mention) bool { return inParagraph[line.Line] })
	f.lines = slices.Concat(others, f.paragraphs)
	slices.SortFunc(f.lines, func(first, second review.Mention) int { return first.Line - second.Line })
	f.lines = withoutInnerMarks(f.lines)
	return f
}

// withoutInnerMarks removes the marks of a paragraph that goes on where the
// next line is there too.
func withoutInnerMarks(lines []review.Mention) []review.Mention {
	for index := range len(lines) - 1 {
		if lines[index].Line+1 == lines[index+1].Line {
			lines[index].More.Below, lines[index+1].More.Above = false, false
		}
	}
	return lines
}

// addMentions also returns the pins that still have the old content of an
// updated image. What is found is in the order of the paths, wherever a file
// was read from. An action that only another action pins inside is not looked
// for: no file here has to move with it, and a pin of it elsewhere stays where
// it is by design.
func (d *Desk) addMentions(ctx context.Context, material *review.Material, files []github.TreeEntry, base string, snapshot facts.Snapshot) ([]review.Obstacle, error) {
	snapshot.Updates = facts.NamedByChange(snapshot.Updates)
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
			changed := slices.Contains(snapshot.Files, name) && !onlyHashes(name, snapshot.Updates) && !onlyLocks(name, snapshot.Updates) && !isComparedLock(name, snapshot.Updates)
			var settings []int
			if changed {
				settings = settingsIn(name, content, snapshot.Updates)
			}
			settings = slices.Compact(slices.Sorted(slices.Values(slices.Concat(settings, packageSettingsIn(name, content, snapshot.Updates)))))
			result.mentions = search(&result.gaps, name, content, looked, snapshot.Updates, changed, settings)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := addMounted(material, repository, files, mountsOf(&manifests, changing(snapshot)), manifests.DeclaredSecrets()); err != nil {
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

// onlyHashes reports whether a file is the go.sum of a change that updates Go
// modules. Each of its lines has a version, so showing every such line of a
// changed file would show all of it. It is searched like a file that did not
// change, and the diff still has what changed in it.
func onlyHashes(name string, updates []facts.Update) bool {
	return path.Base(name) == checksumsFile && slices.ContainsFunc(updates, func(update facts.Update) bool { return update.Datasource == facts.Go })
}

// onlyLocks reports whether a file is the mise.lock of a tool that the change
// updates. Each of its lines has a version or a checksum, so it is searched
// like a go.sum file.
func onlyLocks(name string, updates []facts.Update) bool {
	return path.Base(name) == facts.MiseLock && slices.ContainsFunc(updates, func(update facts.Update) bool {
		return update.Tool != nil && update.Tool.Managed() && slices.Contains(update.Files, name)
	})
}

// withoutOtherModules leaves out the lines of a go.sum file that name an updated
// module only as a part of the path or the version of another one. Those hold
// nothing but a version and a hash of the other module, which go.mod need not
// list. A line stays if it names an update that is no module. The second result is false for a file
// with a line that the go command does not write: that is searched like any other.
func withoutOtherModules(lines []string, named namedLines, updates []facts.Update) (namedLines, bool) {
	modules := map[string]bool{}
	var others []facts.Update
	for _, update := range updates {
		if update.Datasource == facts.Go {
			modules[update.Package] = true
		} else {
			others = append(others, update)
		}
	}
	otherwise := needlesFor(others)
	own := slices.Clone(named)
	for index, line := range lines {
		if index == len(lines)-1 && line == "" {
			break
		}
		path, valid := gomodule.ModuleOfChecksum(line)
		if !valid {
			return named, false
		}
		if !modules[path] && otherwise.namedIn([]string{strings.ToLower(line)})[0] <= unrelated {
			own[index] = unrelated
		}
	}
	return own, true
}

// inFile is what one file says about the updates.
type inFile struct {
	leftBehind []review.Obstacle
	gaps       review.Material
	mentions   fileMentions
}

// keepMostRelevant shows every line that has the name of an update or a word of
// it with its paragraph, if one prompt can show all of them. Otherwise it shows
// the lines that name an update in a place for an image or beside a version,
// and all paragraphs are kept apart, to be read in parts of their own.
func keepMostRelevant(material *review.Material, found []fileMentions) {
	slices.SortStableFunc(found, func(first, second fileMentions) int {
		return cmp.Or(cmp.Compare(second.relevance, first.relevance), strings.Compare(first.path, second.path))
	})
	together := make([]fileMentions, len(found))
	for index, file := range found {
		together[index] = file.together()
	}
	mentions, leftOut := choose(together)
	if len(leftOut) > 0 || !review.MentionsFit(mentions) {
		mentions, leftOut = choose(found)
		for _, file := range found {
			material.OtherLines = append(material.OtherLines, file.paragraphs...)
		}
	}
	for _, path := range leftOut {
		material.Miss(review.MentionsSection, mentionsLeftOut, path)
	}
	material.Mentions = append(material.Mentions, mentions...)
}

func choose(found []fileMentions) (mentions []review.Mention, leftOut []string) {
	used := 0
	for _, file := range found {
		size := 0
		for _, line := range file.lines {
			size += len(line.Path) + len(line.Text)
		}
		if used+size > maxMentionBytes {
			leftOut = append(leftOut, file.path)
			continue
		}
		used += size
		mentions = append(mentions, file.lines...)
	}
	return mentions, leftOut
}

func search(material *review.Material, name string, content []byte, wanted needles, updates []facts.Update, changed bool, settings []int) fileMentions {
	found := fileMentions{path: name}
	switch path.Base(name) {
	case attributesFile:
		if bytes.Contains(content, []byte(leftOutOfArchive)) {
			material.Miss(review.MentionsSection, mentionsExcluded, name)
		}
	case modulesFile:
		material.Miss(review.MentionsSection, mentionsSubmodule, name)
	}
	lowered := strings.ToLower(string(content))
	if !changed && len(settings) == 0 && !wanted.anywhereIn(lowered) {
		return found
	}
	lines := strings.Split(string(content), "\n")
	named := wanted.namedIn(strings.Split(lowered, "\n"))
	sums := false
	if onlyHashes(name, updates) {
		named, sums = withoutOtherModules(lines, named, updates)
	}
	level := besideAPin
	if !changed {
		level = named.relevance()
	}
	if len(settings) > 0 {
		level = max(level, besideAPin)
	}
	isText := bytes.IndexByte(content, 0) < 0
	switch {
	case isEncrypted(content) && keepsOldVersion(string(content), updates):
		material.Miss(review.MentionsSection, mentionsEncrypted, name)
		return found
	case isEncrypted(content):
		material.NotShown = append(material.NotShown, review.NotShown{Path: review.Visible(name), Reason: encrypted})
		return found
	case !isText && !changed && !wanted.namesIn(lowered):
		material.NotShown = append(material.NotShown, review.NotShown{Path: review.Visible(name), Reason: wordNotText})
		return found
	case !isText, !utf8.Valid(content):
		material.Miss(review.MentionsSection, mentionsBinary, name)
		return found
	case change.IsYAML(name) && !change.LinesAgree(content):
		material.Miss(review.MentionsSection, mentionsLines, name)
		return found
	}
	if slices.Contains(named, tooLongToShow) {
		material.Miss(review.MentionsSection, mentionsLineTooLong, name)
	}
	found.relevance = level
	if sums {
		found.lines, found.paragraphs = named.alone(name, lines, onlyNamedByWord), named.alone(name, lines, unrelated)
		return found
	}
	chosen := chooseLines(material, name, lines, named, changed)
	if change.IsWorkflow(name) {
		chosen = inPlace(content, chosen)
	}
	settings = withoutBlank(lines, settings, chosen)
	if len(settings) > maxMentionsPerFile {
		material.Miss(review.MentionsSection, mentionsSettings, name)
		settings = settings[:maxMentionsPerFile]
	}
	titles := wanted.headingsOf(name, lines)
	paragraphs, goesOn := wanted.paragraphsWith(lines, named, titles)
	if change.IsWorkflow(name) {
		paragraphs = inPlace(content, paragraphs)
	}
	mention := func(index int) review.Mention {
		line := review.Mention{Path: review.Visible(name), Line: index + 1, Text: review.Visible(strings.TrimSuffix(lines[index], "\r")), Heading: titles.levelAt(index) > 0, Level: titles.levelAt(index), Title: titles.besides(index)}
		_, line.Setting = slices.BinarySearch(settings, index)
		if len(line.Text) > maxContextLine && named[index] <= unrelated && !line.Setting && (!changed || !belongsTogether.MatchString(lines[index])) {
			line.Text, line.More.Within = clip(line.Text), true
		}
		return line
	}
	for _, index := range slices.Sorted(slices.Values(slices.Concat(chosen, settings))) {
		found.lines = append(found.lines, mention(index))
	}
	for _, index := range paragraphs {
		line := mention(index)
		line.Setting, line.More.Above, line.More.Below = false, goesOn[index].Above, goesOn[index].Below
		found.paragraphs = append(found.paragraphs, line)
	}
	withoutInnerMarks(found.paragraphs)
	return found
}

// block is where a paragraph begins and ends, and the last line with text
// before it, or -1.
type block struct{ first, last, before int }

func blocksOf(lines []string) []block {
	blocks := make([]block, len(lines))
	current, text := block{before: -1}, -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "" {
			current = block{first: index + 1, before: text}
			continue
		}
		blocks[index] = current
		text = index
	}
	for index := len(lines) - 1; index >= 0; index-- {
		blocks[index].last = index
		if index+1 < len(lines) && strings.TrimSpace(lines[index+1]) != "" {
			blocks[index].last = blocks[index+1].last
		}
	}
	return blocks
}

// paragraphsWith returns the lines of every paragraph in which something is
// named, each with the paragraph before it, which often introduces a list, and
// the headings above both, in order. It also returns where a paragraph
// goes on that is too long to show.
func (n needles) paragraphsWith(lines []string, named namedLines, titles headings) (shown []int, goesOn map[int]review.More) {
	blocks := blocksOf(lines)
	goesOn = map[int]review.More{}
	next := 0
	show := func(first, last int) {
		for index := max(first, next); index <= last; index++ {
			shown = append(shown, index)
			*n.looked++
		}
		next = max(next, last+1)
	}
	for index, level := range named {
		if level <= unrelated {
			continue
		}
		*n.looked++
		around := blocks[index]
		first, last := max(around.first, index-paragraphSide), min(around.last, index+paragraphSide)
		if last < around.last {
			goesOn[last] = review.More{Above: goesOn[last].Above, Below: true}
		}
		if first == around.first && around.before >= 0 {
			around = blocks[around.before]
			first = max(around.first, around.last-paragraphSide+1)
		}
		if first > around.first {
			goesOn[first] = review.More{Above: true, Below: goesOn[first].Below}
		}
		for _, title := range titles.above(first) {
			if title >= next {
				goesOn[title] = review.More{Above: title > 0 && titles.besides(title-1)}
				show(title, title)
			}
		}
		show(first, last)
	}
	return shown, goesOn
}

// keepsOldVersion reports whether the readable part of an encrypted file still
// has the old version of an update. An old digest is found as a pin.
func keepsOldVersion(content string, updates []facts.Update) bool {
	readable := strings.ToLower(encryptedValue.ReplaceAllString(content, ""))
	return slices.ContainsFunc(updates, func(update facts.Update) bool {
		old := numbersOf(update.OldVersion)
		return old != "" && !onlyDigest(update) && regexp.MustCompile(`(?:^|[^\d.])`+regexp.QuoteMeta(old)+`(?:$|[^\d.]|\.\D)`).MatchString(readable)
	})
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
		if level := named[index]; level > onlyNamedByWord {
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

// clip shortens a line that names nothing and is shown only for its place.
func clip(line string) string {
	return strings.ToValidUTF8(line[:maxContextLine], "") + "…"
}
