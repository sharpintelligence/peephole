package review

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	// MaxRefusalBytes is the most that a refused answer adds to a task.
	MaxRefusalBytes = 1 << 10

	fenceBegin         = "BEGIN UNTRUSTED "
	fenceEnd           = "END UNTRUSTED "
	notesIntroduction  = "Release notes, each with its source"
	fileHeading        = "file: "
	sourceHeading      = "source: "
	shortestName       = 3
	longestName        = 200
	shortestInCapitals = 4

	guidance = "In the text of every claim, name what you looked at the way it is written above: a version, an option, a file or a release. " +
		"Do not repeat the example or these instructions. Everything you need is above: there is nothing to look up, to run or to change."
	refusedBefore = "A reply to this question was refused before. The reason: %s. " +
		"Every claim has to name what it is about the way it is written above, also a claim that something is not there, and every source has to be one that is shown above."
	notTested = "Only the text of the review was read. The new version was not started or tested."
)

var (
	repositoryIntroductions = []string{"Lines of this repository", "Paragraphs of this repository", "Files of this repository"}

	numberedLine  = regexp.MustCompile(`^([1-9][0-9]*):(?: |$)`)
	placedLine    = regexp.MustCompile(`^([^:]+:[1-9][0-9]*):(?: |$)`)
	sentenceEnd   = regexp.MustCompile(`[.!?]+(?:\s+|$)`)
	anyWord       = regexp.MustCompile(`[\pL\pN_]+`)
	nameLike      = regexp.MustCompile(`[\pL\pN_@./+-]+`)
	versionPrefix = regexp.MustCompile(`^v([0-9])`)
	statedReply   = regexp.MustCompile(`"answer"\s*:\s*"([^"]*)"`)
	abbreviations = []string{"e.g", "i.e", "a.k.a", "and/or", "either/or", "yes/no", "n/a", "w/o"}
)

// Brief is one question of a bundle as a task for an agent that can do nothing
// but read it and answer.
type Brief struct {
	Question Question

	prompt       string
	fence        string
	instructions string
	material     string
	shown        map[string]bool
	mentions     []Mention
	notes        []ReleaseNote
}

// RefusedAnswer says why an answer does not count, and what it replied, or
// nothing if that is not one of the replies to the question.
type RefusedAnswer struct {
	Problem string
	Reply   Reply
}

func (r *RefusedAnswer) Error() string { return r.Problem }

// Outcome is what came of a question. With a Fault there is no answer, and the
// reason says nothing about the update. Discarded are the answers that did not
// count.
type Outcome struct {
	Answer    Answer
	Fault     string
	Discarded []string
}

// ErrNoVerdict means that questions stayed without an answer and nothing
// speaks against the update, so there is nothing to record.
var ErrNoVerdict = errors.New("no verdict")

// Briefs returns the questions of the bundle in their order.
func (b Bundle) Briefs() []Brief {
	briefs := make([]Brief, len(b.Questions))
	for index, prompt := range b.Questions {
		brief := Brief{Question: prompt.Question, prompt: prompt.Text, shown: map[string]bool{}, mentions: b.Material.Mentions, notes: b.Material.ReleaseNotes}
		places := brief.readSections()
		for _, source := range b.Material.sources() {
			if places[readable(source)] {
				brief.shown[source] = true
			}
		}
		briefs[index] = brief
	}
	return briefs
}

// sources lists everything in the material that has an address or stands on a
// line of the repository that is not empty.
func (m Material) sources() []string {
	var found []string
	for _, note := range m.ReleaseNotes {
		found = append(found, note.URL)
	}
	for _, line := range slices.Concat(m.Mentions, m.OtherLines) {
		if !isBlank(line) {
			found = append(found, fmt.Sprintf("%s:%d", line.Path, line.Line))
		}
	}
	for _, file := range m.Diff {
		for _, line := range changedLines(file) {
			if strings.TrimSpace(strings.TrimLeft(line.Text, "+- ")) != "" {
				found = append(found, fmt.Sprintf("%s:%d", line.Path, line.Line))
			}
		}
	}
	for _, file := range m.Mounted {
		number := 0
		for line := range strings.Lines(file.Text) {
			number++
			if strings.TrimSpace(line) != "" {
				found = append(found, fmt.Sprintf("%s:%d", file.Path, number))
			}
		}
	}
	return slices.DeleteFunc(found, func(source string) bool { return !ValidSource(source) })
}

// readSections separates what stands between the fences from the instructions
// and returns the places that can be cited. A stranger's text cannot introduce
// a section, so it cannot make a place citable that the prompt does not show.
func (b *Brief) readSections() map[string]bool {
	places := map[string]bool{}
	var instructions, introduction, section, material []string
	inside := false
	for line := range strings.SplitSeq(b.prompt, "\n") {
		switch {
		case !inside && strings.HasPrefix(line, fenceBegin) && (b.fence == "" || line == fenceBegin+b.fence):
			b.fence, inside, section = strings.TrimPrefix(line, fenceBegin), true, nil
		case inside && line == fenceEnd+b.fence:
			addPlaces(places, introduction, section)
			material = append(material, section...)
			inside, introduction = false, nil
		case inside:
			section = append(section, line)
		default:
			instructions, introduction = append(instructions, line), append(introduction, line)
		}
	}
	b.instructions, b.material = strings.Join(instructions, "\n"), strings.Join(material, "\n")
	return places
}

func addPlaces(places map[string]bool, introduction, section []string) {
	introduces := func(beginnings ...string) bool {
		return slices.ContainsFunc(introduction, func(line string) bool {
			return slices.ContainsFunc(beginnings, func(beginning string) bool { return strings.HasPrefix(line, beginning) })
		})
	}
	notes, lines := introduces(notesIntroduction), introduces(repositoryIntroductions...)
	file := ""
	for _, line := range section {
		if address, found := strings.CutPrefix(line, sourceHeading); found && notes {
			places[address] = true
		}
		if !lines {
			continue
		}
		if name, found := strings.CutPrefix(line, fileHeading); found {
			file = name
		} else if numbered := numberedLine.FindStringSubmatch(line); numbered != nil && file != "" {
			places[file+":"+numbered[1]] = true
		} else if placed := placedLine.FindStringSubmatch(line); placed != nil {
			places[placed[1]] = true
		}
	}
}

// Digest identifies the question and everything it is asked about. It is the
// same each time the prompt is made, although each has a fence of its own.
func (b Brief) Digest() string {
	sum := sha256.Sum256([]byte(strings.ReplaceAll(b.prompt, b.fence, "")))
	return hex.EncodeToString(sum[:])
}

// Task is what the agent is told. Refused is why its first answer did not
// count, or nil.
func (b Brief) Task(refused *RefusedAnswer) string {
	task := strings.TrimSpace(b.prompt) + "\n\n" + guidance + "\n"
	if refused != nil {
		task += "\n" + fmt.Sprintf(refusedBefore, refused.Problem) + "\n"
	}
	return task
}

// Schema is the JSON Schema of an answer.
func (b Brief) Schema() ([]byte, error) {
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": maxClaimLength}
	claim := object(map[string]any{"text": text, "sources": map[string]any{"type": "array", "maxItems": maxSources, "items": text}}, "text", "sources")
	return json.Marshal(object(map[string]any{
		"answer": map[string]any{"enum": b.Question.replies()},
		"claims": map[string]any{"type": "array", "minItems": 1, "maxItems": maxClaims, "items": claim},
	}, "answer", "claims"), json.Deterministic(true))
}

// Read checks an answer as a whole. One that lets the update pass counts if at
// least one of its claims has a source that was shown, and names something from
// the material or cites a line of a file. Sources that were not shown are
// dropped, and so are claims that have no other: an agent that read the right
// lines also writes "release notes" beside them. NotHere is stricter, because
// its source is the whole proof. One that does not let the
// update pass counts however it is worded, and loses only the claims and
// sources that say nothing.
func (b Brief) Read(data []byte) (Answer, *RefusedAnswer) {
	var answer Answer
	if err := json.Unmarshal(data, &answer, json.RejectUnknownMembers(true)); err != nil {
		return Answer{}, &RefusedAnswer{Problem: "it is not the JSON object that was asked for", Reply: b.stated(data)}
	}
	refuse := func(problem string) (Answer, *RefusedAnswer) {
		return Answer{}, &RefusedAnswer{Problem: problem, Reply: answer.Reply}
	}
	if !slices.Contains(b.Question.replies(), answer.Reply) {
		return Answer{}, &RefusedAnswer{Problem: "it has an answer that this question does not have"}
	}
	allows := answer.Reply == b.Question.AllowsMerge() || answer.Reply == NotHere
	if !allows {
		answer.Claims = readableClaims(answer.Claims)
	}
	if len(answer.Claims) > maxClaims || slices.ContainsFunc(answer.Claims, func(claim Claim) bool {
		return safetext.Line(claim.Text, maxClaimLength) == "" || len([]rune(claim.Text)) > maxClaimLength || len(claim.Sources) > maxSources
	}) {
		return refuse("it has too many claims or sources, or a claim that is empty or too long")
	}
	kept, specific, problem := []Claim{}, false, "it has no claim"
	for _, claim := range answer.Claims {
		shown := []string{}
		for _, source := range claim.Sources {
			found := b.find(source, answer.Reply == NotHere)
			if len(found) == 0 && answer.Reply == NotHere {
				return refuse("a claim has a source that is not shown")
			}
			shown = append(shown, found...)
		}
		shown = slices.Compact(shown[:min(len(shown), maxSources)])
		repeats := b.repeatsInstructions(claim.Text)
		switch {
		case repeats:
			problem = "no claim counts, because one only repeats the instructions"
			continue
		case allows && len(shown) == 0:
			problem = "no claim counts, because one has no source"
			if len(claim.Sources) > 0 {
				problem = "no claim counts, because what one cites is not shown"
			}
			continue
		case b.namesMaterial(claim.Text) || slices.ContainsFunc(shown, fileLine.MatchString):
			specific = true
		default:
			problem = "no claim names anything from the text it is about"
		}
		kept = append(kept, Claim{Text: claim.Text, Sources: shown})
	}
	answer.Claims = kept
	if allows && !specific {
		return refuse(problem)
	}
	if answer.Reply == NotHere {
		supported := Report{Recommendation: Approve, Risk: LowRisk, Answers: map[Question]Answer{b.Question: answer}}
		if supported.CheckPlaces(b.mentions) != nil {
			return refuse(string(NotHere) + " needs a line of the repository as its source that shows a setting")
		}
	}
	return answer, nil
}

// stated finds the reply in an answer that is not valid. One that speaks
// against the update goes before any other.
func (b Brief) stated(data []byte) Reply {
	var found Reply
	for _, match := range statedReply.FindAllSubmatch(data, -1) {
		reply := Reply(match[1])
		if reply == b.Question.SpeaksAgainst() {
			return reply
		}
		if slices.Contains(b.Question.replies(), reply) {
			found = reply
		}
	}
	return found
}

// readableClaims drops empty claims and shortens what is too long.
func readableClaims(claims []Claim) []Claim {
	var readable []Claim
	for _, claim := range claims {
		if safetext.Line(claim.Text, maxClaimLength) == "" || len(readable) == maxClaims {
			continue
		}
		if text := []rune(claim.Text); len(text) > maxClaimLength {
			claim.Text = string(text[:maxClaimLength])
		}
		claim.Sources = claim.Sources[:min(len(claim.Sources), maxSources)]
		readable = append(readable, claim)
	}
	return readable
}

// shows reports whether the prompt shows a source, or both ends of a range of lines.
func (b Brief) shows(source string) bool {
	if b.shown[source] {
		return true
	}
	match := fileLine.FindStringSubmatch(source)
	return match != nil && match[3] != "" && b.shown[match[1]+":"+match[2]] && b.shown[match[1]+":"+match[3]]
}

func plainWords(text string) string {
	return " " + strings.Join(anyWord.FindAllString(strings.ToLower(text), -1), " ") + " "
}

func (b Brief) repeatsInstructions(text string) bool {
	instructions := plainWords(b.instructions + "\n" + guidance)
	for _, sentence := range sentenceEnd.Split(text, -1) {
		if words := plainWords(sentence); strings.TrimSpace(words) != "" && !strings.Contains(instructions, words) {
			return false
		}
	}
	return true
}

// namesMaterial reports whether a text names something that the material shows
// and the instructions do not. The beginning of a longer dotted or dashed name
// will do.
func (b Brief) namesMaterial(text string) bool {
	known, shown := namesIn(b.instructions+"\n"+guidance), map[string]bool{}
	for name := range namesIn(b.material) {
		shown[name] = true
		for position, character := range name {
			if character == '.' || character == '-' {
				shown[name[:position]] = true
			}
		}
	}
	for name := range namesIn(text) {
		if shown[name] && !known[name] {
			return true
		}
	}
	return false
}

// namesIn finds the versions, options, variables, files and addresses in a
// text. Case counts only where capitals are all that makes a word a name.
func namesIn(text string) map[string]bool {
	names := map[string]bool{}
	for _, word := range nameLike.FindAllString(text, -1) {
		name := strings.TrimLeft(strings.TrimRight(word, "@./+-"), "-")
		if len(name) > longestName {
			continue
		}
		lower := strings.ToLower(name)
		for _, spelling := range []string{name, lower, lower[strings.LastIndex(lower, "/")+1:]} {
			if spelling = versionPrefix.ReplaceAllString(spelling, "$1"); isDistinctive(spelling) {
				names[spelling] = true
			}
		}
	}
	return names
}

func isDistinctive(name string) bool {
	if len(name) < shortestName || slices.Contains(abbreviations, strings.ToLower(name)) {
		return false
	}
	marked := strings.ContainsFunc(name, func(character rune) bool {
		return unicode.IsDigit(character) || strings.ContainsRune("/._-", character)
	})
	return marked || len(name) >= shortestInCapitals && name == strings.ToUpper(name) && name != strings.ToLower(name)
}

// Conclude builds the verdict that follows from the answers, in which whoever
// gave them has no say. A hold is final for its commit, so it never stands for
// a fault: if there is one and nothing speaks against the update, the error is
// ErrNoVerdict.
func (b Bundle) Conclude(model string, outcomes map[Question]Outcome) (Report, error) {
	report := Report{
		Version: ReportVersion, HeadSHA: b.Facts.Subject.HeadSHA, Recommendation: Approve, Risk: LowRisk, Model: model,
		Summary: "Nothing in the material speaks against this update.", Answers: map[Question]Answer{}, Unchecked: []string{notTested},
	}
	note := func(format string, values ...any) {
		if len(report.Unchecked) < maxUnchecked/2 {
			report.Unchecked = append(report.Unchecked, safetext.Line(fmt.Sprintf(format, values...), maxNoteLength))
		}
	}
	var against, open, faults []string
	for _, prompt := range b.Questions {
		question := prompt.Question
		outcome, settled := outcomes[question]
		if !settled {
			outcome.Fault = "it was not asked"
		}
		for _, discarded := range outcome.Discarded {
			note("%s: an answer did not count: %s", question, discarded)
		}
		switch {
		case outcome.Fault != "":
			outcome.Answer = Answer{Reply: Unknown, Claims: []Claim{}}
			note("%s: not answered: %s", question, outcome.Fault)
			faults = append(faults, fmt.Sprintf("%s: %s", question, outcome.Fault))
			open = append(open, string(question))
		case outcome.Answer.Reply == question.SpeaksAgainst():
			against = append(against, string(question))
		case outcome.Answer.Reply == Unknown || len(prompt.Incomplete) > 0:
			open = append(open, string(question))
		}
		report.Answers[question] = outcome.Answer
	}
	if len(faults) > 0 && len(against) == 0 {
		return Report{}, fmt.Errorf("%w: %s", ErrNoVerdict, strings.Join(faults, "; "))
	}
	var findings []string
	if len(against) > 0 {
		findings = append(findings, "Speaks against this update: "+strings.Join(against, ", ")+".")
	}
	if len(open) > 0 {
		findings = append(findings, "Not settled: "+strings.Join(open, ", ")+".")
	}
	if len(findings) > 0 {
		report.Recommendation, report.Risk, report.Summary = Hold, MediumRisk, strings.Join(findings, " ")
	}
	document, err := json.Marshal(report)
	if err != nil {
		return Report{}, err
	}
	return b.Receive(document)
}
