package review

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	// BundleVersion is the format of the bundle a claim returns.
	BundleVersion = 1
	// QuestionsVersion identifies the wording of the prompts. It is raised with
	// every change of it, because a replay compares results that have the same.
	QuestionsVersion = 17

	promptSectionLimit = 48 << 10
	paragraphsLimit    = 84 << 10
	changedLimit       = 84 << 10
	maxParts           = 10
	maxNoteParts       = 4
	moreAbove          = "[more lines stand directly above and are not shown]\n"
	moreBelow          = "[more lines stand directly below and are not shown]\n"
	cutNote            = "\n[cut here: the rest is missing]"
	nothing            = "(nothing)"
	sectionCut         = "it was cut to fit this prompt"
	tooManyParts       = "they are too long to be asked about in parts"
	tooManyLines       = "the paragraphs with the name of an update or a word of it are more than can be read in parts"
)

//go:embed questions/*.md.tmpl
var questionFiles embed.FS

var questionTemplates = template.Must(template.ParseFS(questionFiles, "questions/*.md.tmpl"))

// FileDiff is the diff of one file.
type FileDiff struct {
	Path  string `json:"path"`
	Patch string `json:"patch"`
}

// ReleaseNote is what upstream wrote about one release. With a File it is the
// lines that this file of the repository gained from the tag From to the tag
// Version, which can be about several releases, and nothing else of the file.
type ReleaseNote struct {
	Package string `json:"package"`
	Version string `json:"version"`
	URL     string `json:"url"`
	Text    string `json:"text"`
	From    string `json:"from,omitempty"`
	File    string `json:"file,omitempty"`
}

// More says that the paragraph of a line goes on before or after it and is not
// shown there.
type More struct {
	Above bool `json:"above,omitempty"`
	Below bool `json:"below,omitempty"`

	// Within means that the line itself is cut.
	Within bool `json:"within,omitempty"`
}

// Mention is one line of the repository near a mention of what is updated.
// Setting means that it is shown only because it belongs to a container that
// runs an updated image. Heading means that it is a heading of a Markdown file,
// which is also shown without the lines between it and a paragraph below it, and
// Level is its level, from 1 to 6. One stored by an earlier build has none.
// Title means that it is another line of a heading that is underlined.
type Mention struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Text    string `json:"text"`
	Setting bool   `json:"setting,omitempty"`
	Heading bool   `json:"heading,omitempty"`
	Level   int    `json:"level,omitempty"`
	Title   bool   `json:"title,omitempty"`
	More    More   `json:"more,omitzero"`
}

// MountedFile is a file of the repository that a container of an updated image
// mounts, as a whole. When it is Withheld, that is the reason, written by
// peephole, and Path can also be a directory or a name as it stands in the
// manifest.
type MountedFile struct {
	Path     string `json:"path"`
	Text     string `json:"text,omitempty"`
	Withheld string `json:"withheld,omitempty"`
}

// Lines is the text of the file with the place of each line before it.
func (f MountedFile) Lines() string {
	var text strings.Builder
	number := 0
	for line := range strings.Lines(f.Text) {
		number++
		_, _ = fmt.Fprintf(&text, "%s:%d: %s\n", f.Path, number, strings.TrimSuffix(line, "\n"))
	}
	return text.String()
}

// Section is one part of the material.
type Section string

// Sections of the material.
const (
	DiffSection     Section = "diff"
	NotesSection    Section = "release_notes"
	MentionsSection Section = "mentions"
	MountedSection  Section = "mounted"
)

var sectionNames = map[Section]string{DiffSection: "the diff", NotesSection: "the release notes", MentionsSection: "the repository lines", MountedSection: "the mounted files"}

// Gap is something that was left out of the material. Reason is written by
// peephole. Detail can repeat names chosen by strangers.
type Gap struct {
	Section Section `json:"section"`
	Reason  string  `json:"reason"`
	Detail  string  `json:"detail,omitempty"`
}

// Finding is something code established that bears on a question. With an
// Answer the question is not asked. Text is written by peephole. Detail and
// Added, the packages that are new in an image, can repeat names chosen by
// strangers. With a Basis the finding counts only as long as the comparison of
// two images has exactly this result.
type Finding struct {
	Question Question `json:"question"`
	Answer   Reply    `json:"answer,omitempty"`
	Text     string   `json:"text"`
	Detail   string   `json:"detail,omitempty"`
	Added    []string `json:"added,omitempty"`
	Basis    string   `json:"basis,omitempty"`
}

// ObstacleKind says why a change is not given to a reviewer.
type ObstacleKind string

// Kinds of obstacles.
const (
	// IncompleteMaterial means that no answer could support a merge.
	IncompleteMaterial ObstacleKind = "incomplete-material"
	// PinLeftBehind means that code already found what a reviewer would look for.
	PinLeftBehind ObstacleKind = "pin-left-behind"
	// SourceTagMoved means that a git tag no longer is what it was when it
	// proved which version an image is.
	SourceTagMoved ObstacleKind = "source-tag-moved"
)

// Obstacle is one reason not to ask a reviewer. Detail can repeat names
// chosen by strangers.
type Obstacle struct {
	Kind   ObstacleKind `json:"kind"`
	Detail string       `json:"detail"`
}

// Content is something code established about a new version, such as what is
// inside a new image or action. Text is written by peephole and holds no name
// from strangers. Names can come from them and can be fewer than Total.
type Content struct {
	Text  string   `json:"text"`
	Names []string `json:"names,omitempty"`
	Total int      `json:"total,omitempty"`
}

// NotShown is a file that mentions an update and cannot be shown, without being
// a gap. Reason is written by peephole.
type NotShown struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Material is the text a reviewer reads. Strangers wrote most of it. Gaps
// lists everything that is known to be missing from it, and Findings what
// code established. OtherLines are the paragraphs in which the name of an
// update or a word of it stands, and are there only if Mentions have no room
// for them. Mounted is nil if nobody looked for such files. Rebuilt has the
// numbers of the images, counted from 1 as in the facts, that have Contents in
// place of release notes. Unbuilt has the numbers of the Go modules that need
// no release notes, because no code of them gets into the build. Unread says
// what code could not judge and leaves to the reviewer, who is then asked about
// the change as a whole.
type Material struct {
	Diff         []FileDiff    `json:"diff"`
	ReleaseNotes []ReleaseNote `json:"release_notes"`
	Mentions     []Mention     `json:"mentions"`
	OtherLines   []Mention     `json:"other_lines"`
	NotShown     []NotShown    `json:"not_shown"`
	Mounted      []MountedFile `json:"mounted"`
	Gaps         []Gap         `json:"gaps"`
	Findings     []Finding     `json:"findings"`
	Contents     []Content     `json:"contents"`
	Rebuilt      []int         `json:"rebuilt,omitempty"`
	Unbuilt      []int         `json:"unbuilt,omitempty"`
	Unread       []string      `json:"unread,omitempty"`
}

// Miss records a gap.
func (m *Material) Miss(section Section, reason, detail string) {
	m.Gaps = append(m.Gaps, Gap{Section: section, Reason: reason, Detail: Visible(detail)})
}

// Establish records a finding.
func (m *Material) Establish(finding Finding) {
	finding.Detail = Visible(finding.Detail)
	m.Findings = append(m.Findings, finding)
}

func (m *Material) answered(question Question) bool {
	return slices.ContainsFunc(m.Findings, func(finding Finding) bool { return finding.Question == question && finding.Answer != "" })
}

// Prompt is one question with everything needed to answer it. Incomplete says
// what is missing from its material; while it is not empty the question
// cannot support a merge.
type Prompt struct {
	Question   Question `json:"question"`
	Text       string   `json:"prompt"`
	Incomplete []string `json:"incomplete"`
}

// Bundle is everything a reviewer is given at once about one change. Release
// notes and other lines of the repository that do not fit one prompt are
// divided over several bundles, and each needs a verdict of its own. Part
// counts from 1 to Parts.
type Bundle struct {
	Version          int            `json:"bundle_version"`
	QuestionsVersion int            `json:"questions_version"`
	Part             int            `json:"part"`
	Parts            int            `json:"parts"`
	Facts            facts.Snapshot `json:"facts"`
	Material         Material       `json:"material"`
	Questions        []Prompt       `json:"questions"`
}

// Offer is a review that waits for a runner.
type Offer struct {
	ID        int64         `json:"id"`
	Subject   facts.Subject `json:"subject"`
	CreatedAt time.Time     `json:"created_at"`
	Attempts  int           `json:"attempts"`

	LastAttempt time.Time `json:"-"`
}

// Assignment is a review handed to one runner until ExpiresAt. VerdictToken allows
// one verdict for this review and nothing else.
type Assignment struct {
	ReviewID     int64         `json:"review_id"`
	Subject      facts.Subject `json:"subject"`
	VerdictToken string        `json:"verdict_token"`
	ExpiresAt    time.Time     `json:"expires_at"`
	Bundle       Bundle        `json:"bundle"`
}

// Receipt confirms a recorded verdict. PartsLeft says how many parts of the
// review still need one.
type Receipt struct {
	ReviewID       int64          `json:"review_id"`
	Recommendation Recommendation `json:"recommendation"`
	Risk           Risk           `json:"risk"`
	Unchecked      []string       `json:"unchecked"`
	ExpiresAt      time.Time      `json:"expires_at"`
	PartsLeft      int            `json:"parts_left"`
}

// Asked lists the questions of this bundle.
func (b Bundle) Asked() []Question {
	asked := make([]Question, len(b.Questions))
	for index, prompt := range b.Questions {
		asked[index] = prompt.Question
	}
	return asked
}

// IncompleteQuestions lists the questions that cannot support a merge,
// because something is missing from what they are about.
func (b Bundle) IncompleteQuestions() []string {
	questions := []string{}
	for _, prompt := range b.Questions {
		if len(prompt.Incomplete) > 0 {
			questions = append(questions, string(prompt.Question))
		}
	}
	return questions
}

// Obstacles says why these bundles cannot support a merge, each reason once.
func Obstacles(bundles []Bundle) []Obstacle {
	var found []Obstacle
	for _, bundle := range bundles {
		for _, obstacle := range bundle.Obstacles() {
			if !slices.Contains(found, obstacle) {
				found = append(found, obstacle)
			}
		}
	}
	return found
}

// Obstacles says why the bundle cannot support a merge, whatever a reviewer
// answers. It is empty for a complete bundle. The text can repeat names chosen
// by strangers.
func (b Bundle) Obstacles() []Obstacle {
	var obstacles []Obstacle
	for _, gap := range b.Material.Gaps {
		entry := sectionNames[gap.Section] + ": " + gap.Reason
		if gap.Detail != "" {
			entry += " (" + gap.Detail + ")"
		}
		obstacles = append(obstacles, Obstacle{Kind: IncompleteMaterial, Detail: entry})
	}
	for _, prompt := range b.Questions {
		for _, entry := range prompt.Incomplete {
			known := slices.ContainsFunc(obstacles, func(obstacle Obstacle) bool { return strings.HasPrefix(obstacle.Detail, entry) })
			if !known {
				obstacles = append(obstacles, Obstacle{Kind: IncompleteMaterial, Detail: entry})
			}
		}
	}
	return obstacles
}

// NewBundles adds a prompt for every question that code has not answered. The
// questions about release notes are asked again for every part of them. Other
// lines of the repository get parts of their own, which only ask whether the
// update should be made and do not repeat the mentions of the first parts. With more than fits into all parts, all bundles have
// a gap.
func NewBundles(snapshot facts.Snapshot, material Material) ([]Bundle, error) {
	return newBundles(snapshot, material, false)
}

// NewBundlesWithoutCode is NewBundles for a reviewer that is asked although
// code may have stopped the update: no prompt says what code has checked or
// that it found no old pin. It is for the replay. Production never sends these.
func NewBundlesWithoutCode(snapshot facts.Snapshot, material Material) ([]Bundle, error) {
	return newBundles(snapshot, material, true)
}

func newBundles(snapshot facts.Snapshot, material Material, alone bool) ([]Bundle, error) {
	unread := len(material.Unread) > 0
	alone = alone || unread
	notes := divide(material.ReleaseNotes, describeNote)
	var lines [][]Mention
	if len(material.OtherLines) > 0 {
		lines = divideParagraphs(material.OtherLines)
	}
	switch {
	case len(notes) > maxNoteParts:
		notes, lines = notes[:maxNoteParts], nil
		material.Gaps = slices.Clone(material.Gaps)
		material.Miss(NotesSection, tooManyParts, "")
	case len(notes)+len(lines) > maxParts:
		lines = nil
		material.Gaps = slices.Clone(material.Gaps)
		material.Miss(MentionsSection, tooManyLines, fmt.Sprintf("%d lines", countText(material.OtherLines)))
	}
	material.OtherLines = []Mention{}
	place := place{Parts: len(notes) + len(lines), NoteParts: len(notes), Alone: alone}
	bundles := make([]Bundle, 0, place.Parts)
	add := func(material Material, questions []Question) error {
		place.Part++
		bundle, err := newBundle(snapshot, material, questions, place)
		bundles = append(bundles, bundle)
		return err
	}
	for index, part := range notes {
		material.ReleaseNotes = part
		questions := slices.DeleteFunc(Questions(), func(question Question) bool {
			if question == UnreadChanges {
				return !unread
			}
			return material.answered(question) || unread && len(snapshot.Updates) == 0 || index > 0 && !slices.Contains(sectionsOf[question], NotesSection)
		})
		if err := add(material, questions); err != nil {
			return nil, err
		}
	}
	material.ReleaseNotes, material.Mentions = []ReleaseNote{}, []Mention{}
	for _, part := range lines {
		material.OtherLines = part
		if err := add(material, []Question{ShouldExist}); err != nil {
			return nil, err
		}
	}
	return bundles, nil
}

// place is where a bundle stands among the parts of its review. The parts with
// release notes come first. Alone says that the prompts leave out what code
// has checked.
type place struct {
	Part, Parts, NoteParts int
	Alone                  bool
}

func newBundle(snapshot facts.Snapshot, material Material, questions []Question, at place) (Bundle, error) {
	bundle := Bundle{Version: BundleVersion, QuestionsVersion: QuestionsVersion, Part: at.Part, Parts: at.Parts, Facts: snapshot, Material: material}
	for _, question := range questions {
		var text strings.Builder
		data := newPromptData(question, snapshot, material)
		data.place = at
		if err := questionTemplates.ExecuteTemplate(&text, string(question)+".md.tmpl", data); err != nil {
			return Bundle{}, err
		}
		bundle.Questions = append(bundle.Questions, Prompt{Question: question, Text: text.String(), Incomplete: data.Incomplete})
	}
	return bundle, nil
}

// divide puts as many entries into each part as fit a prompt, in their order.
// A release is never divided, because a heading can be about what stands far
// below it. One that does not fit by itself is cut later.
func divide[Entry any](entries []Entry, describe func(Entry) string) [][]Entry {
	parts := [][]Entry{nil}
	used := 0
	for _, entry := range entries {
		size := len(readable(describe(entry)))
		if used > 0 && used+size > promptSectionLimit {
			parts, used = append(parts, nil), 0
		}
		last := len(parts) - 1
		parts[last] = append(parts[last], entry)
		used += size
	}
	if len(entries) == 0 {
		parts[0] = entries
	}
	return parts
}

// PartKey identifies what a verdict on this bundle is about: the version of
// the questions, the place of its part and the notes or lines in it.
func (b Bundle) PartKey() (string, error) {
	var content any = b.Material.ReleaseNotes
	if len(b.Material.OtherLines) > 0 {
		content = b.Material.OtherLines
	}
	encoded, err := json.Marshal(content)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return fmt.Sprintf("%d:%d:%s", b.QuestionsVersion, b.Part, hex.EncodeToString(sum[:])), nil
}

var sectionsOf = map[Question][]Section{
	ShouldExist:     {NotesSection, MentionsSection},
	Migrations:      {NotesSection, MentionsSection},
	BreakingChanges: {NotesSection, MentionsSection, MountedSection},
	CompanionPins:   {DiffSection, MentionsSection},
	UnreadChanges:   {DiffSection, NotesSection, MentionsSection},
}

// withoutSettings are the questions about what texts and versions in the
// repository say, for which the settings of a container mean nothing.
var withoutSettings = []Question{ShouldExist, CompanionPins}

// promptData says with Images, Actions, Modules, Tools and Packages what kinds
// of update there are. A tool is Passed to an action as an input, Managed in
// mise.toml, or InBoth places at one version. It can also be Built, which is an
// argument of a Dockerfile, and then be BuiltAndMore if it is in one of the
// other places too. Its files are Released if they come from github.com and
// Hosted if they come from another host, and can be both. MiseLines says that lines of mise.toml or mise.lock can be
// shown, and BuildLines the same of a Dockerfile, of which code refuses some as
// a source whatever is updated.
type promptData struct {
	place
	nouns

	Newer      string
	Images     bool
	Actions    bool
	Inner      bool
	Modules    bool
	Tools      bool
	Passed     bool
	Managed    bool
	InBoth     bool
	MiseLines  bool
	Built      bool
	BuildLines bool
	Packages   bool
	Settings   bool
	NotHere    bool
	Fence      string
	Update     string
	Diff       string
	Notes      string
	Mentions   string
	Changelog  bool
	OtherLines string
	NotShown   string
	Cut        bool
	Rebuilt    string
	Unbuilt    string
	Looked     bool
	Mounted    string
	Withheld   string
	Missing    string
	Incomplete []string
	Findings   []string
	Contents   []string
	Names      string

	Unread   string
	Unjudged string
	Changed  string

	BuiltAndMore bool
	Released     bool
	Hosted       bool
}

func newPromptData(question Question, snapshot facts.Snapshot, material Material) promptData {
	data := promptData{Fence: rand.Text(), Incomplete: []string{}, Settings: !slices.Contains(withoutSettings, question), NotHere: question == Migrations}
	has := func(noun string) bool {
		return slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool { return nounOf(update) == noun })
	}
	data.Actions, data.Modules, data.Tools, data.Packages = has(actionNoun), has(moduleNoun), has(toolNoun), has(packageNoun)
	data.Managed = slices.ContainsFunc(snapshot.Updates, managed)
	data.MiseLines = data.Managed || slices.ContainsFunc(material.Mentions, func(line Mention) bool {
		return slices.Contains([]string{facts.MiseConfig, facts.MiseLock}, path.Base(line.Path))
	})
	data.Built = slices.ContainsFunc(snapshot.Updates, built)
	data.BuildLines = data.Built || slices.ContainsFunc(material.Mentions, func(line Mention) bool { return change.IsDockerfile(line.Path) })
	data.BuiltAndMore = slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool { return built(update) && (managed(update) || passed(update)) })
	data.Hosted = slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool { return len(update.HostedArtifacts()) > 0 })
	data.Released = !data.Hosted || slices.ContainsFunc(snapshot.Updates, facts.Update.OnGitHub)
	data.Passed = slices.ContainsFunc(snapshot.Updates, passed)
	data.InBoth = slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool { return managed(update) && passed(update) })
	data.Images = len(snapshot.Updates) == 0 || has(imageNoun)
	data.Inner = len(facts.NamedByChange(snapshot.Updates)) < len(snapshot.Updates)
	data.nouns = nounsOf(data)
	var missing strings.Builder
	miss := func(section Section, reason string) {
		if entry := sectionNames[section] + ": " + reason; !slices.Contains(data.Incomplete, entry) {
			data.Incomplete = append(data.Incomplete, entry)
		}
	}
	texts := map[Section]string{DiffSection: describeDiff(material), NotesSection: describeNotes(material), MentionsSection: describeMentions(material, data.Settings), MountedSection: describeMounted(material)}
	for _, finding := range material.Findings {
		if finding.Question == question && finding.Basis == "" && !slices.Contains(data.Findings, finding.Text) {
			data.Findings = append(data.Findings, finding.Text)
		}
	}
	if slices.Contains(sectionsOf[question], MentionsSection) && len(material.NotShown) > 0 {
		var whole bool
		if data.NotShown, whole = fit(describeNotShown(material)); !whole {
			miss(MentionsSection, sectionCut)
		}
	}
	data.Cut = slices.ContainsFunc(slices.Concat(material.Mentions, material.OtherLines), func(line Mention) bool {
		return line.More != (More{})
	})
	if len(material.OtherLines) > 0 {
		var whole bool
		if data.OtherLines, whole = fitWithin(describeOthers(material.OtherLines), paragraphsLimit); !whole {
			miss(MentionsSection, sectionCut)
		}
	}
	for _, section := range sectionsOf[question] {
		for _, gap := range material.Gaps {
			if gap.Section == section {
				miss(section, gap.Reason)
				_, _ = fmt.Fprintf(&missing, "%s: %s\n", gap.Reason, gap.Detail)
			}
		}
		text, whole := fit(texts[section])
		if !whole && (question != UnreadChanges || section != DiffSection) {
			miss(section, sectionCut)
		}
		texts[section] = text
	}
	update, whole := fit(describeUpdates(snapshot))
	if !whole {
		data.Incomplete = append(data.Incomplete, "the list of updates: "+sectionCut)
	}
	data.Update, data.Diff, data.Notes, data.Mentions = update, texts[DiffSection], texts[NotesSection], texts[MentionsSection]
	data.Changelog = slices.ContainsFunc(material.ReleaseNotes, func(note ReleaseNote) bool { return note.File != "" })
	data.Missing, _ = fit(missing.String())
	data.Rebuilt = describeNumbered(imageNoun, material.Rebuilt)
	data.Unbuilt = describeNumbered(moduleNoun, material.Unbuilt)
	data.Newer = describeNewer(snapshot)
	if len(material.Unread) > 0 {
		text, whole := fit(strings.Join(material.Unread, "\n"))
		if !whole {
			data.Incomplete = append(data.Incomplete, "what code could not judge: "+sectionCut)
		}
		if question == UnreadChanges {
			data.Unjudged = text
			if data.Changed, whole = fitWithin(describeChanged(material), changedLimit); !whole {
				miss(DiffSection, sectionCut)
			}
		} else {
			data.Unread = text
		}
	}
	if question == BreakingChanges {
		data.Looked, data.Mounted = material.Mounted != nil && data.Images, texts[MountedSection]
		withheld, whole := fit(describeWithheld(material))
		if data.Withheld = withheld; withheld == nothing || !data.Looked {
			data.Withheld = ""
		}
		if !whole {
			miss(MountedSection, sectionCut)
		}
	}
	if question == BreakingChanges || question == Migrations && data.Rebuilt != "" {
		var details string
		data.Contents, details = describeContents(material)
		names, whole := fit(details)
		if data.Names = names; !whole {
			data.Incomplete = append(data.Incomplete, insideName(data)+": "+sectionCut)
		}
	}
	return data
}

// describeNumbered names updates the way the list of updates does.
func describeNumbered(noun string, numbers []int) string {
	var named []string
	for _, number := range numbers {
		named = append(named, fmt.Sprintf("%s %d", noun, number))
	}
	return strings.Join(named, ", ")
}

func insideName(data promptData) string {
	if data.Tools || data.Modules || data.Packages {
		return "what code found about the updates"
	}
	if data.Images {
		return "what is inside the images"
	}
	return "what is inside the actions"
}

const (
	imageNoun   = "image"
	actionNoun  = "action"
	moduleNoun  = "module"
	toolNoun    = "tool"
	packageNoun = "package"
)

var nounsByDatasource = map[facts.Datasource]string{
	facts.GitHubActions: actionNoun, facts.Go: moduleNoun, facts.GitHubReleases: toolNoun, facts.PyPI: packageNoun,
}

func nounOf(update facts.Update) string {
	if noun, known := nounsByDatasource[update.Datasource]; known {
		return noun
	}
	return imageNoun
}

func managed(update facts.Update) bool {
	return update.Tool != nil && update.Tool.Managed()
}

func built(update facts.Update) bool {
	return update.Tool != nil && update.Tool.Built()
}

func passed(update facts.Update) bool {
	return nounOf(update) == toolNoun && (!managed(update) && !built(update) || update.Tool.Passed())
}

// nouns is how a prompt speaks of what is updated. Images and actions come
// first, as they did before modules were asked about.
type nouns struct {
	// The names it, as in "the image".
	The string
	// Runs says what its users do with it, as in "runs the image".
	Runs string
	// OnlyNames is what a line has that only pins it.
	OnlyNames string
	// Lists is who lists its versions.
	Lists string
}

// nounsOf names the kinds of update that there are, in a fixed order. A tool
// is one whose version a workflow passes to an action, or mise.toml or an
// argument of a Dockerfile names.
func nounsOf(data promptData) nouns {
	var kinds []nouns
	if data.Images {
		kinds = append(kinds, nouns{The: "the image", Runs: "runs the image", OnlyNames: "an image, its tag or its digest", Lists: "the registry"})
	} else if data.Actions {
		kinds = append(kinds, nouns{The: "the action", Runs: "runs the action", OnlyNames: "an action and its commit", Lists: "the registry"})
	}
	if data.Modules {
		kinds = append(kinds, nouns{The: "the module", Runs: "uses the module", OnlyNames: "a module and its version", Lists: "the module proxy"})
	}
	if data.Tools {
		kinds = append(kinds, nouns{The: "the tool", Runs: "runs the tool", OnlyNames: "a tool and its version", Lists: "the repository of the tool"})
	}
	if data.Packages {
		kinds = append(kinds, nouns{The: "the package", Runs: "uses the package", OnlyNames: "a package and its version", Lists: "pypi.org"})
	}
	found := kinds[0]
	for _, other := range kinds[1:] {
		found = nouns{The: found.The + " or " + other.The, Runs: found.Runs + " or " + other.Runs, OnlyNames: found.OnlyNames + ", or " + other.OnlyNames, Lists: found.Lists + " or " + other.Lists}
	}
	return found
}

func describeUpdates(snapshot facts.Snapshot) string {
	var text strings.Builder
	_, _ = fmt.Fprintf(&text, "title: %s\n", snapshot.Title)
	for index, update := range snapshot.Updates {
		_, _ = fmt.Fprintf(&text, "%s %d: %s %s: %s %s -> %s %s %s\n", nounOf(update), index+1, update.Datasource, update.Package,
			update.OldVersion, update.OldDigest, update.NewVersion, update.NewDigest, placeOf(snapshot, update))
	}
	return text.String()
}

// placeOf says where an update stands: in files of the repository, inside
// another action of the same change, or for the version of a tool in the input
// of an action that carries it, under its name in mise.toml, as an argument of a
// Dockerfile, or several of them.
func placeOf(snapshot facts.Snapshot, update facts.Update) string {
	inner := update.Inside
	if tool := update.Tool; tool != nil {
		var names []string
		if tool.Managed() {
			names = append(names, fmt.Sprintf("as the tool %s in %s", tool.Name, facts.MiseConfig))
		}
		if tool.Built() {
			names = append(names, fmt.Sprintf("as the argument %s in %s", tool.Argument, update.Dockerfile()))
		}
		if tool.Passed() {
			var places []string
			for _, use := range update.Uses {
				places = append(places, use.Place())
			}
			names = append(names, fmt.Sprintf("as the input %s of the action %s at %s", tool.Input, tool.Action, strings.Join(places, ", ")))
		}
		return fmt.Sprintf("in %s, %s; its release has the tag %s", strings.Join(update.Files, ", "), strings.Join(names, " and "), tool.Tag(update.NewVersion))
	}
	if inner == nil {
		return "in " + strings.Join(update.Files, ", ")
	}
	around := inner.Action
	if index := slices.IndexFunc(snapshot.Updates, func(other facts.Update) bool {
		return other.Inside == nil && other.Package == inner.Action && other.NewDigest == inner.Commit
	}); index >= 0 {
		around = fmt.Sprintf("%s %d", nounOf(snapshot.Updates[index]), index+1)
	}
	return fmt.Sprintf("inside %s, as step %d of its definition", around, inner.Step+1)
}

// describeNewer names the newest release of the line of each update that is
// not at it. An action inside another is left out: nobody here can move it. So
// is a release with other numbers in its suffix, which is not of the line.
func describeNewer(snapshot facts.Snapshot) string {
	var text strings.Builder
	for index, update := range snapshot.Updates {
		if newer := update.Release.Newer; len(newer) > 0 && !newer[0].OtherSuffix && update.Inside == nil {
			_, _ = fmt.Fprintf(&text, "%s %d: %s\n", nounOf(update), index+1, newer[0].Version)
		}
	}
	if text.Len() == 0 {
		return ""
	}
	fitted, _ := fit(text.String())
	return fitted
}

// describeContents lists the facts with the names that belong to them. The
// facts are repeated outside the fence, without any name.
func describeContents(material Material) (statements []string, details string) {
	var text strings.Builder
	for _, content := range material.Contents {
		statements = append(statements, content.Text)
		if len(content.Names) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(&text, "%s: %s", content.Text, strings.Join(content.Names, ", "))
		if left := content.Total - len(content.Names); left > 0 {
			_, _ = fmt.Fprintf(&text, ", and %d more", left)
		}
		text.WriteString("\n")
	}
	return statements, text.String()
}

func describeDiff(material Material) string {
	var text strings.Builder
	for _, file := range material.Diff {
		_, _ = fmt.Fprintf(&text, "file: %s\n%s\n", file.Path, file.Patch)
	}
	return text.String()
}

var hunkStart = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// changedLines gives every line of a diff, with its sign, its place in the new
// file. A removed line has that of the line after it.
func changedLines(file FileDiff) []Mention {
	var lines []Mention
	number := 1
	for line := range strings.Lines(file.Patch) {
		line = strings.TrimSuffix(line, "\n")
		if start := hunkStart.FindStringSubmatch(line); start != nil {
			number, _ = strconv.Atoi(start[1])
			number = max(1, number)
			continue
		}
		if strings.HasPrefix(line, `\`) {
			continue
		}
		lines = append(lines, Mention{Path: file.Path, Line: number, Text: line})
		if !strings.HasPrefix(line, "-") {
			number++
		}
	}
	return lines
}

func describeChanged(material Material) string {
	var text strings.Builder
	for _, file := range material.Diff {
		for _, line := range changedLines(file) {
			_, _ = text.WriteString(describeLine(line))
		}
	}
	return text.String()
}

func describeLine(line Mention) string {
	return withMarks(line, fmt.Sprintf("%s:%d: %s\n", line.Path, line.Line, line.Text))
}

func withMarks(line Mention, text string) string {
	if line.More.Above {
		text = moreAbove + text
	}
	if line.More.Below {
		text += moreBelow
	}
	return text
}

// describeOthers names a file only where its lines begin or leave some out,
// which saves much of the room.
func describeOthers(lines []Mention) string {
	var text strings.Builder
	for index, line := range lines {
		if index == 0 || !follows(lines[index-1], line) {
			_, _ = fmt.Fprintf(&text, "file: %s\n", line.Path)
		}
		text.WriteString(withMarks(line, fmt.Sprintf("%d: %s\n", line.Line, line.Text)))
	}
	return text.String()
}

func follows(before, line Mention) bool {
	return before.Path == line.Path && before.Line+1 == line.Line
}

func isBlank(line Mention) bool { return strings.TrimSpace(line.Text) == "" }

// passage is a paragraph after the blank lines before it. Those are there only
// if it belongs to the paragraph before. The headings are those above it, each
// of a lower level than the one before.
type passage struct {
	lines    []Mention
	headings []Mention
}

func passagesOf(lines []Mention) []passage {
	var found []passage
	var headings []Mention
	for index, line := range lines {
		headings = stillAbove(headings, line)
		if index == 0 || !follows(lines[index-1], line) || isBlank(line) && !isBlank(lines[index-1]) {
			found = append(found, passage{headings: headings})
		}
		last := len(found) - 1
		found[last].lines = append(found[last].lines, line)
		if line.Heading {
			headings = append(headings, line)
		}
	}
	return found
}

// stillAbove returns those of the headings that a line stands below, for a
// heading only those of a higher level. One without a level ends all others.
// Nothing that is appended to the result changes the headings given.
func stillAbove(headings []Mention, line Mention) []Mention {
	left := len(headings)
	for left > 0 && (headings[left-1].Path != line.Path || line.Heading && headings[left-1].Level >= line.Level) {
		left--
	}
	return headings[:left:left]
}

// divideParagraphs puts as many paragraphs into each part as fit, in their
// order. What a paragraph needs to be understood is repeated if it begins a
// part.
func divideParagraphs(lines []Mention) [][]Mention {
	var parts [][]Mention
	var before passage
	used := paragraphsLimit
	for _, current := range passagesOf(lines) {
		size := sizeOf(current.lines)
		if used+size <= paragraphsLimit {
			last := len(parts) - 1
			parts[last] = append(parts[last], current.lines...)
			used += size
		} else {
			parts = append(parts, current.beginParts(before)...)
			used = sizeOf(parts[len(parts)-1])
		}
		before = current
	}
	return parts
}

// beginParts returns the parts that begin with the passage. One that belongs to
// the paragraph before never stands without it, unless the two are too long for
// one part. Then it says that more stands above.
func (p passage) beginParts(before passage) [][]Mention {
	if !isBlank(p.lines[0]) {
		return p.pieces()
	}
	if together := under(before.headings, slices.Concat(before.lines, p.lines), paragraphsLimit); sizeOf(together) <= paragraphsLimit {
		return [][]Mention{together}
	}
	p.lines = slices.Clone(p.lines)
	p.lines[0].More.Above = true
	return p.pieces()
}

// pieces divides a passage that is too long for one part. Each piece has the
// headings above it and room for the marks that say where it goes on.
func (p passage) pieces() [][]Mention {
	if whole := titled(p.headings, p.lines); sizeOf(whole) <= paragraphsLimit {
		return [][]Mention{whole}
	}
	var pieces [][]Mention
	headings, used := p.headings, paragraphsLimit
	for index, line := range p.lines {
		titles := stillAbove(headings, line)
		headings = titles
		if line.Heading {
			headings = append(headings, line)
		}
		size, last := sizeOf([]Mention{line}), len(pieces)-1
		if used+size+len(moreBelow) <= paragraphsLimit {
			pieces[last] = append(pieces[last], line)
			used += size
			continue
		}
		if index > 0 {
			pieces[last][len(pieces[last])-1].More.Below, line.More.Above = true, true
		}
		piece := under(titles, []Mention{line}, paragraphsLimit-len(moreBelow))
		pieces, used = append(pieces, piece), sizeOf(piece)
	}
	return pieces
}

// titled repeats the headings before lines that stand below them.
func titled(headings, lines []Mention) []Mention {
	all := slices.Concat(headings, lines)
	if count := len(headings); count > 0 && follows(all[count-1], all[count]) {
		all[count].More.Above = false
	}
	return all
}

// under is like titled, but if that needs more room than there is, it leaves out
// headings from the highest level down, and what is left says that more stands
// above.
func under(headings, lines []Mention, room int) []Mention {
	shown := titled(headings, lines)
	for len(headings) > 0 && sizeOf(shown) > room {
		headings = headings[1:]
		shown = titled(headings, lines)
		shown[0].More.Above = true
	}
	return shown
}

func countText(lines []Mention) int {
	return len(slices.DeleteFunc(slices.Clone(lines), isBlank))
}

func sizeOf(lines []Mention) int { return len(readable(describeOthers(lines))) }

func describeMentions(material Material, settings bool) string {
	var text strings.Builder
	for _, mention := range material.Mentions {
		if mention.Setting && !settings {
			continue
		}
		text.WriteString(describeLine(mention))
	}
	return text.String()
}

// MentionsFit reports whether a prompt can show all of these lines.
func MentionsFit(mentions []Mention) bool {
	_, whole := fit(describeMentions(Material{Mentions: mentions}, true))
	return whole
}

func describeNotShown(material Material) string {
	var text strings.Builder
	for _, file := range material.NotShown {
		_, _ = fmt.Fprintf(&text, "%s: %s\n", file.Path, file.Reason)
	}
	return text.String()
}

func describeMounted(material Material) string {
	var text strings.Builder
	for _, file := range material.Mounted {
		if file.Withheld == "" {
			_, _ = fmt.Fprintf(&text, "file: %s\n%s", file.Path, file.Lines())
		}
	}
	return text.String()
}

func describeWithheld(material Material) string {
	var text strings.Builder
	for _, file := range material.Mounted {
		if file.Withheld != "" {
			_, _ = fmt.Fprintf(&text, "%s: %s\n", file.Path, file.Withheld)
		}
	}
	return text.String()
}

func describeNotes(material Material) string {
	var text strings.Builder
	for _, note := range material.ReleaseNotes {
		text.WriteString(describeNote(note))
	}
	return text.String()
}

func describeNote(note ReleaseNote) string {
	about := note.Version
	if note.File != "" {
		about = fmt.Sprintf("%s to %s, lines added to %s", note.From, note.Version, note.File)
	}
	return fmt.Sprintf("%s %s\nsource: %s\n%s\n\n", note.Package, about, note.URL, note.Text)
}

func readable(text string) string {
	return Visible(breakControlTokens(text))
}

// fit makes text readable and short enough for a prompt. It reports false
// when anything was left out, here or before.
func fit(text string) (fitted string, whole bool) { return fitWithin(text, promptSectionLimit) }

func fitWithin(text string, limit int) (fitted string, whole bool) {
	text = readable(strings.TrimSpace(text))
	if text == "" {
		return nothing, true
	}
	fitted = Cut(text, limit)
	return fitted, !strings.Contains(fitted, cutNote)
}

const (
	angleBrackets = "<＜〈⟨"
	addedSpace    = " "
)

var (
	squareStarts = regexp.MustCompile(`([\[［])(\||e~\[|/?[A-Z][A-Z_]{1,20}[\]］]|[gs]MASK[\]］]|[A-Za-z][A-Za-z_]*[0-9]+[\]］])`)
	squareEnds   = regexp.MustCompile(`([\]］])([~!<])`)
	spaceRemover = strings.NewReplacer("< ", "<", "＜ ", "＜", "〈 ", "〈", "⟨ ", "⟨", "[ ", "[", "［ ", "［", "] ", "]", "］ ", "］")
)

// breakControlTokens puts a space after an opening angle bracket, unless a
// space, another angle bracket or an equals sign follows, and after the square
// bracket forms that chat templates use. Some model servers read control
// tokens such as <|im_end|>, <|turn>, <seed:bos>, ]~b] or [|endofturn|] even
// inside a message, where a stranger could end it and begin another that
// looks like the system's. Not describing what stands inside the brackets
// covers templates that do not exist yet. Full-width look-alikes of the
// brackets are treated the same way. The text stays readable, the prompt says
// what was added, and this is only applied to what enters a prompt, never to
// the material that people read.
func breakControlTokens(text string) string {
	var builder strings.Builder
	runes := []rune(text)
	for index, character := range runes {
		builder.WriteRune(character)
		if !strings.ContainsRune(angleBrackets, character) || index+1 == len(runes) {
			continue
		}
		if next := runes[index+1]; !unicode.IsSpace(next) && next != '=' && !strings.ContainsRune(angleBrackets, next) {
			builder.WriteString(addedSpace)
		}
	}
	broken := squareStarts.ReplaceAllString(builder.String(), "$1"+addedSpace+"$2")
	return squareEnds.ReplaceAllString(broken, "$1"+addedSpace+"$2")
}

// RestoreSource undoes the spaces that breakControlTokens added to a source
// that a reviewer copied from a prompt, where a path or an address can hold
// such a token. It only does so when the source without them would have been
// shown exactly like that.
func RestoreSource(source string) string {
	candidate := spaceRemover.Replace(source)
	if candidate != source && breakControlTokens(candidate) == source {
		return candidate
	}
	return source
}

// Cut shortens text to at most limit bytes of whole characters and says so.
func Cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return strings.ToValidUTF8(text[:limit], "") + cutNote
}

// Visible replaces control, formatting and bidirectional characters, which
// can hide text from a reader, with their code point.
func Visible(text string) string {
	var builder strings.Builder
	for _, character := range strings.ReplaceAll(text, "\r\n", "\n") {
		if character == '\n' || character == '\t' || unicode.IsPrint(character) {
			builder.WriteRune(character)
			continue
		}
		_, _ = fmt.Fprintf(&builder, "<%U>", character)
	}
	return builder.String()
}
