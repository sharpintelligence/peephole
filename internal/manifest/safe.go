package manifest

import "strings"

const withheld = "(the message may hold a secret and is not shown)"

// SafeMessage shortens the first line of a tool's error message, or withholds
// it if it may contain a secret.
func SafeMessage(message string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(message), "\n")
	if sensitiveLine.MatchString(line) {
		return withheld
	}
	return shortened(addressLogin.ReplaceAllString(line, "://"+hiddenValue+"@"))
}
