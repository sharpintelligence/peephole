package review

import "time"

// claimsWorthTelling is how many claims end without a verdict before somebody
// should look. One or two can be a restart.
const claimsWorthTelling = 3

// Unanswered counts the claims of a commit's review that ended without a
// verdict since the last one that had one. Since is when the first of them
// was made.
type Unanswered struct {
	Claims int
	Since  time.Time
}

// WorthTelling reports whether the claims are more than bad luck, or all that
// a review gets within a day.
func (u Unanswered) WorthTelling(maxAttempts int) bool {
	return u.Claims >= max(1, min(claimsWorthTelling, maxAttempts))
}
