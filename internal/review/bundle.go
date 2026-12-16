package review

import (
	"crypto/rand"
	"embed"
	"fmt"
	"strings"
	"text/template"
	"time"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	// BundleVersion is the format of the bundle a claim returns.
	BundleVersion = 1
	// QuestionsVersion identifies the wording of the prompts.
	QuestionsVersion = 1

	promptSectionLimit = 24 << 10
	cutNote            = "\n[cut here: the rest is missing]"
	nothing            = "(nothing)"
)

//go:embed questions/v1/*.md.tmpl
var questionFiles embed.FS

var questionTemplates = template.Must(template.ParseFS(questionFiles, "questions/v1/*.md.tmpl"))

// FileDiff is the diff of one file.
type FileDiff struct {
	Path  string `json:"path"`
	Patch string `json:"patch"`
}

// ReleaseNote is what upstream wrote about one release.
type ReleaseNote struct {
	Package string `json:"package"`
	Version string `json:"version"`
	URL     string `json:"url"`
	Text    string `json:"text"`
}

// Mention is one line of the repository near a mention of what is updated.
type Mention struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// Material is the text a reviewer reads. Strangers wrote most of it.
// Unavailable says what could not be read or was cut.
type Material struct {
	Diff         []FileDiff    `json:"diff"`
	ReleaseNotes []ReleaseNote `json:"release_notes"`
	Mentions     []Mention     `json:"mentions"`
	Unavailable  []string      `json:"unavailable"`
}

// Prompt is one question with everything needed to answer it.
type Prompt struct {
	Question Question `json:"question"`
	Text     string   `json:"prompt"`
}

// Bundle is everything a reviewer is given about one change.
type Bundle struct {
	Version          int            `json:"bundle_version"`
	QuestionsVersion int            `json:"questions_version"`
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

// Receipt confirms a recorded verdict.
type Receipt struct {
	ReviewID       int64          `json:"review_id"`
	Recommendation Recommendation `json:"recommendation"`
	Risk           Risk           `json:"risk"`
	Unchecked      []string       `json:"unchecked"`
	ExpiresAt      time.Time      `json:"expires_at"`
}

// NewBundle adds the prompts to the facts and the material.
func NewBundle(snapshot facts.Snapshot, material Material) (Bundle, error) {
	bundle := Bundle{Version: BundleVersion, QuestionsVersion: QuestionsVersion, Facts: snapshot, Material: material}
	for _, question := range RequiredQuestions() {
		var text strings.Builder
		if err := questionTemplates.ExecuteTemplate(&text, string(question)+".md.tmpl", newPromptData(question, snapshot, material)); err != nil {
			return Bundle{}, err
		}
		bundle.Questions = append(bundle.Questions, Prompt{Question: question, Text: text.String()})
	}
	return bundle, nil
}

type promptData struct {
	Question    Question
	Fence       string
	Update      string
	Diff        string
	Notes       string
	Mentions    string
	Unavailable string
}

func newPromptData(question Question, snapshot facts.Snapshot, material Material) promptData {
	var update, diff, notes, mentions strings.Builder
	_, _ = fmt.Fprintf(&update, "title: %s\n", snapshot.Title)
	for _, change := range snapshot.Updates {
		if change.Indirect {
			continue
		}
		_, _ = fmt.Fprintf(&update, "%s %s: %s %s -> %s %s in %s\n", change.Datasource, change.Package,
			change.OldVersion, change.OldDigest, change.NewVersion, change.NewDigest, strings.Join(change.Files, ", "))
	}
	for _, name := range snapshot.Removed {
		_, _ = fmt.Fprintf(&update, "removed: %s\n", name)
	}
	for _, file := range material.Diff {
		_, _ = fmt.Fprintf(&diff, "file: %s\n%s\n", file.Path, file.Patch)
	}
	for _, note := range material.ReleaseNotes {
		_, _ = fmt.Fprintf(&notes, "%s %s\nsource: %s\n%s\n\n", note.Package, note.Version, note.URL, note.Text)
	}
	for _, mention := range material.Mentions {
		_, _ = fmt.Fprintf(&mentions, "%s:%d: %s\n", mention.Path, mention.Line, mention.Text)
	}
	return promptData{
		Question: question, Fence: rand.Text(), Update: section(update.String()), Diff: section(diff.String()), Notes: section(notes.String()),
		Mentions: section(mentions.String()), Unavailable: section(strings.Join(material.Unavailable, "\n")),
	}
}

func section(text string) string {
	text = strings.TrimSpace(Visible(text))
	if text == "" {
		return nothing
	}
	return Cut(text, promptSectionLimit)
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
