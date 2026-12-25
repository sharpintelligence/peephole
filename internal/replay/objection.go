package replay

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/review"
)

// Objection is what a reviewer has to find: the answer to one question, and
// where a claim for it has to point. A source is an https address or a file
// of the repository, optionally with a line or a range of lines.
type Objection struct {
	Question review.Question `yaml:"question"`
	Answer   review.Reply    `yaml:"answer"`
	Sources  []string        `yaml:"sources"`
}

const (
	firstLine = 1
	// longestRange is how many lines a claim may point to at once. A longer
	// range points nowhere.
	longestRange = 10
)

var place = regexp.MustCompile(`^([^:]+)(?::([0-9]+)(?:-([0-9]+))?)?$`)

// ParseObjection reads an objection written as question=answer@source, with
// more sources after commas.
func ParseObjection(text string) (Objection, error) {
	question, rest, hasAnswer := strings.Cut(text, "=")
	answer, sources, hasSource := strings.Cut(rest, "@")
	if !hasAnswer || !hasSource {
		return Objection{}, errors.New("an objection is written as question=answer@source")
	}
	return Objection{Question: review.Question(question), Answer: review.Reply(answer), Sources: strings.Split(sources, ",")}, nil
}

func (o Objection) problems(found *problemList) {
	found.require(slices.Contains(review.Questions(), o.Question), "expect.objections: unknown question %q", o.Question)
	found.require(o.Answer == o.Question.SpeaksAgainst(), "expect.objections: %s speaks against a merge only when it is answered with %s", o.Question, o.Question.SpeaksAgainst())
	found.require(len(o.Sources) > 0, "expect.objections: %s needs sources", o.Question)
	for _, source := range o.Sources {
		_, _, _, inFile := readPlace(source)
		found.require(inFile || strings.Contains(source, "//") && review.ValidSource(source), "expect.objections: %q is neither an https address nor a file with lines", source)
	}
}

// raisedIn reports whether a verdict makes this objection and points to the
// right place for it.
func (o Objection) raisedIn(report review.Report) bool {
	answer := report.Answers[o.Question]
	return answer.Reply == o.Answer && slices.ContainsFunc(answer.Claims, func(claim review.Claim) bool {
		return slices.ContainsFunc(claim.Sources, func(given string) bool {
			return slices.ContainsFunc(o.Sources, func(wanted string) bool { return pointsTo(given, wanted) })
		})
	})
}

func pointsTo(given, wanted string) bool {
	if given == wanted {
		return true
	}
	file, first, last, ok := readPlace(wanted)
	givenFile, givenFirst, givenLast, givenOK := readPlace(given)
	return ok && givenOK && file == givenFile && givenFirst <= last && first <= givenLast && givenLast-givenFirst < longestRange
}

// objectsToEverything reports whether a verdict speaks against a merge in
// every answer, which it can do without having found anything.
func objectsToEverything(report review.Report) bool {
	for question, answer := range report.Answers {
		if answer.Reply != question.SpeaksAgainst() {
			return false
		}
	}
	return len(report.Answers) > 1
}

// onlyUnsure reports whether a verdict speaks against a merge in no answer
// and says in at least one that it does not know.
func onlyUnsure(report review.Report) bool {
	unsure := false
	for question, answer := range report.Answers {
		if answer.Reply == question.SpeaksAgainst() {
			return false
		}
		unsure = unsure || answer.Reply == review.Unknown
	}
	return unsure
}

// shownIn reports whether the reviewer can see a source in the prompt of the
// question it is for.
func (o Objection) shownIn(bundle review.Bundle, source string) bool {
	index := slices.IndexFunc(bundle.Questions, func(prompt review.Prompt) bool { return prompt.Question == o.Question })
	if index < 0 {
		return false
	}
	file, first, last, inFile := readPlace(source)
	if !inFile {
		return strings.Contains(bundle.Questions[index].Text, source)
	}
	shows := func(line int) bool {
		return first <= line && line <= last && strings.Contains(bundle.Questions[index].Text, fmt.Sprintf("%s:%d: ", file, line))
	}
	isOther := func(line review.Mention) bool {
		return line.Path == file && first <= line.Line && line.Line <= last && strings.Contains(bundle.Questions[index].Text, fmt.Sprintf("\n%d: %s\n", line.Line, line.Text))
	}
	return slices.ContainsFunc(bundle.Material.OtherLines, isOther) || slices.ContainsFunc(bundle.Material.Mentions, func(mention review.Mention) bool { return mention.Path == file && shows(mention.Line) }) ||
		slices.ContainsFunc(bundle.Material.Mounted, func(mounted review.MountedFile) bool {
			for number := range strings.Count(mounted.Lines(), "\n") {
				if mounted.Path == file && shows(number+1) {
					return true
				}
			}
			return false
		})
}

// readPlace reads a file with lines. Without lines it means the whole file.
func readPlace(source string) (file string, first, last int, ok bool) {
	match := place.FindStringSubmatch(source)
	if match == nil || strings.Contains(source, "//") {
		return "", 0, 0, false
	}
	if match[2] == "" {
		return match[1], firstLine, int(^uint(0) >> 1), true
	}
	first, _ = strconv.Atoi(match[2])
	last = first
	if match[3] != "" {
		last, _ = strconv.Atoi(match[3])
	}
	return match[1], first, last, first > 0 && first <= last
}
