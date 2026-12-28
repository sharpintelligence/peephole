package facts

import "time"

// FailedStep is a step of gathering the facts about a change that did not
// work. Cause can hold text of a server or of the change.
type FailedStep struct {
	Step  string
	Cause string
}

// Failing says what fails and since when gathering the facts of one commit
// has failed at every examination. It is empty if nothing fails.
type Failing struct {
	Since time.Time
	Steps []FailedStep
}
