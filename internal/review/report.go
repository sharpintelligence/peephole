package review

import (
	"cmp"
	_ "embed"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	// ReportVersion is the verdict schema this build accepts.
	ReportVersion = 1
	// MaxReportBytes limits the size of a submitted verdict.
	MaxReportBytes = 256 << 10

	maxModelLength   = 120
	maxSummaryLength = 600
	maxClaimLength   = 600
	maxSourceLength  = 600
	maxClaims        = 20
	maxSources       = 10
	maxUnchecked     = 50
	// maxNoteLength leaves room for the ellipsis of a note that is cut.
	maxNoteLength      = maxClaimLength - 1
	longestPlace       = 10
	secureScheme       = "https"
	noUsableSourceNote = "no usable source: "
)

// ReportSchema is the JSON Schema of a verdict.
//
//go:embed verdict.schema.json
var ReportSchema []byte

var (
	commitHash = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	fileLine   = regexp.MustCompile(`^([^:\\]+):([1-9][0-9]{0,6})(?:-([1-9][0-9]{0,6}))?$`)
)

// Question is something a reviewer is asked because code cannot answer it.
type Question string

// The questions, in the order they are asked. Those that code can answer are
// left out of a review. UnreadChanges is asked only about a change that code
// could not judge as a whole, and alone if code recognised no update in it.
const (
	ShouldExist     Question = "should_exist"
	Migrations      Question = "migrations"
	BreakingChanges Question = "breaking_changes"
	CompanionPins   Question = "companion_pins"
	UnreadChanges   Question = "unread_changes"
)

// Questions lists every question in the order they are asked.
func Questions() []Question {
	return []Question{ShouldExist, Migrations, BreakingChanges, CompanionPins, UnreadChanges}
}

// Reply is the short form of an answer.
type Reply string

// Replies to a question. NotHere is only for Migrations: the release notes
// have one, and a line of the repository shows that it does not concern it.
const (
	Yes     Reply = "yes"
	No      Reply = "no"
	NotHere Reply = "not-here"
	Unknown Reply = "unknown"

	// Explained is only given by code, in a Finding: the question is not asked,
	// and what could not be established about it stands in the finding. It does
	// not mean no.
	Explained Reply = "explained"
)

var replyThatAllowsMerge = map[Question]Reply{
	ShouldExist:     Yes,
	Migrations:      No,
	BreakingChanges: No,
	CompanionPins:   No,
	UnreadChanges:   No,
}

// AllowsMerge is the reply to the question that does not stand in the way of a merge.
func (q Question) AllowsMerge() Reply {
	return replyThatAllowsMerge[q]
}

func (q Question) replies() []Reply {
	if q == Migrations {
		return []Reply{Yes, No, NotHere, Unknown}
	}
	return []Reply{Yes, No, Unknown}
}

// SpeaksAgainst is the reply to the question that speaks against a merge.
func (q Question) SpeaksAgainst() Reply {
	if q.AllowsMerge() == Yes {
		return No
	}
	return Yes
}

// Claim is one statement and where it can be verified: an https URL or a
// path:line in the repository.
type Claim struct {
	Text    string   `json:"text"`
	Sources []string `json:"sources"`
}

// Answer is the reply to one question and the claims behind it.
type Answer struct {
	Reply  Reply   `json:"answer"`
	Claims []Claim `json:"claims"`
}

func (a Answer) checked() bool {
	return a.Reply != Unknown && len(a.Claims) > 0 && !slices.ContainsFunc(a.Claims, func(claim Claim) bool { return len(claim.Sources) == 0 })
}

// Report is the verdict document a reviewer writes.
type Report struct {
	Version        int                 `json:"schema_version"`
	HeadSHA        string              `json:"head_sha"`
	Recommendation Recommendation      `json:"recommendation"`
	Risk           Risk                `json:"risk"`
	Model          string              `json:"model"`
	Summary        string              `json:"summary"`
	Answers        map[Question]Answer `json:"answers"`
	Unchecked      []string            `json:"unchecked"`
}

// Holds reports whether the verdict stands in the way of a merge. A commit
// for which that is true once can never be approved later.
func (r Report) Holds() bool {
	return r.Recommendation != Approve || r.Risk == HighRisk
}

// ParseReport reads a verdict document, which must answer exactly the
// questions that were asked. Unknown, repeated and missing fields
// are refused as Malformed, and a recommendation to merge that the answers do
// not support as UnsupportedMerge. Sources that are neither an https URL nor
// path:line are dropped, and what they should have supported is added to
// Unchecked.
func ParseReport(data []byte, asked []Question) (Report, error) {
	var report Report
	if len(data) > MaxReportBytes {
		return Report{}, Refuse(TooLarge, fmt.Sprintf("a verdict has at most %d bytes", MaxReportBytes))
	}
	if err := json.Unmarshal(data, &report, json.RejectUnknownMembers(true)); err != nil {
		return Report{}, Refuse(Malformed, safetext.Line(err.Error(), maxSummaryLength))
	}
	if problems := report.problems(asked); len(problems) > 0 {
		return Report{}, Refuse(Malformed, strings.Join(problems, "; "))
	}
	report.normalise(asked)
	if gaps := report.gaps(asked); report.Recommendation == Approve && len(gaps) > 0 {
		return Report{}, Refuse(UnsupportedMerge, strings.Join(gaps, "; "))
	}
	return report, nil
}

// ParseReportOn is ParseReport for the review of one commit.
func ParseReportOn(head string, data []byte, asked []Question) (Report, error) {
	report, err := ParseReport(data, asked)
	if err != nil {
		return Report{}, err
	}
	if report.HeadSHA != head {
		return Report{}, Refuse(WrongCommit, "the verdict is for "+report.HeadSHA+", the review for "+head)
	}
	return report, nil
}

// CheckMaterial refuses a verdict that does not hold if the material of a
// question was incomplete.
func (r Report) CheckMaterial(incomplete []string) error {
	if r.Holds() || len(incomplete) == 0 {
		return nil
	}
	return Refuse(UnsupportedMerge, "the material was incomplete for "+strings.Join(incomplete, ", "))
}

// CheckPlaces refuses a verdict that does not hold if it says that a migration
// does not concern the repository and points to none of the lines its
// reviewer was shown. A place of more than 10 lines points to none, and a line
// that only names an image, an action, a step or a Go module, gives one key of
// a workflow, of mise.toml or of a Dockerfile a version, or is a heading, says nothing about how it is used.
func (r Report) CheckPlaces(shown []Mention) error {
	answer := r.Answers[Migrations]
	if r.Holds() || answer.Reply != NotHere {
		return nil
	}
	for _, claim := range answer.Claims {
		for _, source := range claim.Sources {
			if slices.ContainsFunc(shown, func(mention Mention) bool {
				return pointsTo(source, mention) && !mention.Heading && !mention.Title && !change.SaysNothing(mention.Path, mention.Text)
			}) {
				return nil
			}
		}
	}
	return Refuse(UnsupportedMerge, fmt.Sprintf("%s is answered with %s, which needs a line of the repository as its source that was shown and does more than name an image, an action or a Go module, or give a version in a workflow, in mise.toml or in a Dockerfile", Migrations, NotHere))
}

func pointsTo(source string, mention Mention) bool {
	match := fileLine.FindStringSubmatch(source)
	if match == nil || match[1] != mention.Path {
		return false
	}
	first, _ := strconv.Atoi(match[2])
	last, _ := strconv.Atoi(cmp.Or(match[3], match[2]))
	return first <= mention.Line && mention.Line <= last && last-first < longestPlace
}

// Receive reads a verdict on the bundle and refuses what peephole would refuse.
func (b Bundle) Receive(data []byte) (Report, error) {
	report, err := ParseReportOn(b.Facts.Subject.HeadSHA, data, b.Asked())
	if err != nil {
		return Report{}, err
	}
	if err := report.CheckMaterial(b.IncompleteQuestions()); err != nil {
		return report, err
	}
	return report, report.CheckPlaces(b.Material.Mentions)
}

// Combine joins the verdicts on the parts of one change, of which there is at
// least one. An objection in any of them is one in the result, and a question
// has nothing against a merge only if no part has. Summaries and models are
// shortened where they do not fit.
func Combine(parts []Report) Report {
	combined := parts[0]
	combined.Answers = maps.Clone(combined.Answers)
	combined.Unchecked = slices.Clone(combined.Unchecked)
	models, summaries := []string{combined.Model}, []string{combined.Summary}
	for _, part := range parts[1:] {
		if part.Recommendation != Approve {
			combined.Recommendation = part.Recommendation
		}
		combined.Risk = mostSevere(risksBySeverity, combined.Risk, part.Risk)
		for question, answer := range part.Answers {
			earlier, answered := combined.Answers[question]
			if answered {
				answer.Reply = mostSevere(question.repliesBySeverity(), earlier.Reply, answer.Reply)
				answer.Claims = slices.Concat(earlier.Claims, answer.Claims)
			}
			combined.Answers[question] = answer
		}
		for _, entry := range part.Unchecked {
			if !slices.Contains(combined.Unchecked, entry) {
				combined.Unchecked = append(combined.Unchecked, entry)
			}
		}
		if !slices.Contains(models, part.Model) {
			models = append(models, part.Model)
		}
		summaries = append(summaries, part.Summary)
	}
	combined.Model = safetext.Line(strings.Join(models, ", "), maxModelLength)
	combined.Summary = safetext.Line(strings.Join(summaries, " "), maxSummaryLength)
	return combined
}

var risksBySeverity = []Risk{HighRisk, MediumRisk, LowRisk}

func (q Question) repliesBySeverity() []Reply {
	return []Reply{q.SpeaksAgainst(), Unknown, NotHere, q.AllowsMerge()}
}

func mostSevere[Value comparable](bySeverity []Value, first, second Value) Value {
	if slices.Index(bySeverity, second) < slices.Index(bySeverity, first) {
		return second
	}
	return first
}

// VerdictOn returns the verdict a report gives on a change.
func (r Report) VerdictOn(subject facts.Subject) Verdict {
	return Verdict{Subject: subject, Recommendation: r.Recommendation, Summary: r.Summary, Model: r.Model, Risk: r.Risk, Report: &r}
}

func (r *Report) problems(asked []Question) []string {
	var found []string
	require := func(valid bool, format string, values ...any) {
		if !valid {
			found = append(found, fmt.Sprintf(format, values...))
		}
	}
	text := func(value string, limit int) bool {
		return safetext.Line(value, limit) != "" && len([]rune(value)) <= limit
	}
	require(r.Version == ReportVersion, "schema_version must be %d", ReportVersion)
	require(commitHash.MatchString(r.HeadSHA), "head_sha must be a full commit hash")
	require(r.Recommendation == Approve || r.Recommendation == Hold, "recommendation must be %s or %s", Approve, Hold)
	require(slices.Contains([]Risk{LowRisk, MediumRisk, HighRisk}, r.Risk), "risk must be %s, %s or %s", LowRisk, MediumRisk, HighRisk)
	require(text(r.Model, maxModelLength), "model needs 1 to %d characters", maxModelLength)
	require(text(r.Summary, maxSummaryLength), "summary needs 1 to %d characters", maxSummaryLength)
	require(r.Unchecked != nil && len(r.Unchecked) <= maxUnchecked, "unchecked must be a list of at most %d entries", maxUnchecked)
	for _, entry := range r.Unchecked {
		require(text(entry, maxClaimLength), "each entry of unchecked needs 1 to %d characters", maxClaimLength)
	}
	require(len(r.Answers) == len(asked), "answers must hold exactly the %d questions that were asked", len(asked))
	for _, question := range asked {
		answer := r.Answers[question]
		require(slices.Contains(question.replies(), answer.Reply), "answers.%s.answer must be one of %v", question, question.replies())
		require(answer.Claims != nil && len(answer.Claims) <= maxClaims, "answers.%s.claims must be a list of at most %d claims", question, maxClaims)
		for _, claim := range answer.Claims {
			require(text(claim.Text, maxClaimLength), "each claim of %s needs a text of 1 to %d characters", question, maxClaimLength)
			require(claim.Sources != nil && len(claim.Sources) <= maxSources, "each claim of %s needs a list of at most %d sources", question, maxSources)
		}
	}
	return found
}

func (r *Report) normalise(asked []Question) {
	r.Model = safetext.Line(r.Model, maxModelLength)
	r.Summary = safetext.Line(r.Summary, maxSummaryLength)
	for index, entry := range r.Unchecked {
		r.Unchecked[index] = safetext.Line(entry, maxClaimLength)
	}
	for _, question := range asked {
		for index, claim := range r.Answers[question].Claims {
			claim.Text = safetext.Line(claim.Text, maxClaimLength)
			claim.Sources = slices.DeleteFunc(slices.Clone(claim.Sources), func(source string) bool { return !ValidSource(RestoreSource(source)) })
			for position, source := range claim.Sources {
				claim.Sources[position] = RestoreSource(source)
			}
			r.Answers[question].Claims[index] = claim
			if len(claim.Sources) == 0 {
				r.Unchecked = append(r.Unchecked, fmt.Sprintf("%s: %s%s", question, noUsableSourceNote, claim.Text))
			}
		}
	}
}

func (r *Report) gaps(asked []Question) []string {
	var found []string
	for _, question := range asked {
		answer := r.Answers[question]
		switch {
		case !answer.checked():
			found = append(found, fmt.Sprintf("%s is unchecked: it needs an answer whose every claim has a source", question))
		case answer.Reply != question.AllowsMerge() && answer.Reply != NotHere:
			found = append(found, fmt.Sprintf("%s is answered with %s", question, answer.Reply))
		}
	}
	return found
}

// ValidSource reports whether a source is an https URL or a path:line inside
// the repository. It does not check that the source exists.
func ValidSource(source string) bool {
	if source == "" || len(source) > maxSourceLength || strings.ContainsFunc(source, func(character rune) bool { return unicode.IsSpace(character) || !unicode.IsPrint(character) }) {
		return false
	}
	if strings.Contains(source, "://") {
		parsed, err := url.Parse(source)
		return err == nil && parsed.Scheme == secureScheme && parsed.Hostname() != "" && parsed.User == nil
	}
	match := fileLine.FindStringSubmatch(source)
	if match == nil {
		return false
	}
	file := match[1]
	return path.Clean(file) == file && !path.IsAbs(file) && file != "." && file != ".." && !strings.HasPrefix(file, "../")
}
