package manifest

import (
	"regexp"
	"strings"
)

var quoted = regexp.MustCompile("\"[^\"]*\"|'[^']*'|`[^`]*`")

const withheld = "(the message may hold a secret and is not shown)"

// SafeMessage shortens the first line of a tool's error message and leaves out
// what it quotes, or withholds it if it may contain a secret.
func SafeMessage(message string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(message), "\n")
	if sensitiveLine.MatchString(line) {
		return withheld
	}
	words := strings.Fields(quoted.ReplaceAllString(line, hiddenValue))
	for index, word := range words {
		if addressLogin.MatchString(word) || looksSecret(word) {
			words[index] = hiddenValue
		}
	}
	return shortened(strings.Join(words, " "))
}
