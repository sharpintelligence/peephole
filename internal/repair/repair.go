// Package repair asks an agent to change an update until it can be merged, and
// reads what came of it.
package repair

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/template"

	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	maxTitle   = 300
	maxReason  = 1000
	maxReasons = 20
	maxSummary = 2000
)

// ErrNotRepaired means that the agent did not get the update to work.
var ErrNotRepaired = errors.New("the agent could not repair the update")

//go:embed task.md.tmpl
var taskText string

var task = template.Must(template.New("task").Parse(taskText))

// Order is an update that cannot be merged the way it is. Reasons are what
// speaks against it: checks that failed, or what a reviewer objects to. They
// and the title contain text from strangers.
type Order struct {
	Repository string
	Number     int
	Title      string
	HeadSHA    string
	BaseBranch string
	Reasons    []string
}

// Task is what the agent is told.
func (o Order) Task() (string, error) {
	if len(o.Reasons) == 0 {
		return "", errors.New("nothing speaks against the update, so there is nothing to repair")
	}
	shown := o
	shown.Title = safetext.Line(o.Title, maxTitle)
	shown.Reasons = nil
	for _, reason := range o.Reasons[:min(len(o.Reasons), maxReasons)] {
		shown.Reasons = append(shown.Reasons, safetext.Line(reason, maxReason))
	}
	var text bytes.Buffer
	err := task.Execute(&text, struct {
		Order
		Fence string
		More  int
	}{shown, rand.Text(), len(o.Reasons) - len(shown.Reasons)})
	return text.String(), err
}

// Schema is the JSON Schema of the result.
func Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["repaired","summary"],"properties":{"repaired":{"type":"boolean"},"commit":{"type":"string","pattern":"^[0-9a-f]{40}$"},"summary":{"type":"string","minLength":1,"maxLength":2000}}}`)
}

// Read returns the commit that the agent pushed and what it says it changed, or an error that wraps
// ErrNotRepaired with what it says is in the way. An agent wrote it: whether it
// is true shows only when the result is checked like every other update.
func Read(result []byte) (commit, summary string, err error) {
	var said struct {
		Repaired *bool  `json:"repaired"`
		Commit   string `json:"commit"`
		Summary  string `json:"summary"`
	}
	decoder := json.NewDecoder(bytes.NewReader(result))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&said); err != nil || said.Repaired == nil {
		return "", "", errors.New("the result is not the JSON object that was asked for")
	}
	summary = safetext.Line(said.Summary, maxSummary)
	if strings.TrimSpace(summary) == "" {
		return "", "", errors.New("the result does not say what was done")
	}
	if !*said.Repaired {
		return "", "", fmt.Errorf("%w: %s", ErrNotRepaired, summary)
	}
	if said.Commit == "" {
		return "", "", errors.New("the result does not name the commit that was pushed")
	}
	return said.Commit, summary, nil
}
