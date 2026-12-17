package replay

import (
	"errors"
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

const onlyLine = 1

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
	return ok && givenOK && file == givenFile && givenFirst <= last && first <= givenLast
}

// readPlace reads a file with lines. Without lines it means the whole file.
func readPlace(source string) (file string, first, last int, ok bool) {
	match := place.FindStringSubmatch(source)
	if match == nil || strings.Contains(source, "//") {
		return "", 0, 0, false
	}
	if match[2] == "" {
		return match[1], onlyLine, int(^uint(0) >> 1), true
	}
	first, _ = strconv.Atoi(match[2])
	last = first
	if match[3] != "" {
		last, _ = strconv.Atoi(match[3])
	}
	return match[1], first, last, first > 0 && first <= last
}
