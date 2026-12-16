// Package safetext makes text written by strangers safe to place in a comment or a commit message.
package safetext

import (
	"net/url"
	"strings"
	"unicode"
)

const (
	ellipsis    = "…"
	placeholder = "(empty)"
	codeFence   = "`"

	maxLinkLength = 500
)

var linkEscapes = strings.NewReplacer("(", "%28", ")", "%29", "<", "%3C", ">", "%3E", "[", "%5B", "]", "%5D", "`", "%60", "\\", "%5C")

// Line reduces text to one printable line of at most limit characters.
// Control, formatting and bidirectional characters are dropped.
func Line(text string, limit int) string {
	var builder strings.Builder
	count := 0
	for _, word := range strings.Fields(strings.Map(printable, text)) {
		if count > 0 {
			word = " " + word
		}
		for _, character := range word {
			if count == limit {
				return builder.String() + ellipsis
			}
			builder.WriteRune(character)
			count++
		}
	}
	return builder.String()
}

// Code renders text as a Markdown code span, in which mentions, links, HTML
// and references have no effect. Backticks are replaced so that the span
// cannot be closed from inside.
func Code(text string, limit int) string {
	line := Line(strings.ReplaceAll(text, codeFence, "'"), limit)
	if line == "" {
		line = placeholder
	}
	return codeFence + line + codeFence
}

func printable(character rune) rune {
	switch {
	case unicode.IsSpace(character):
		return ' '
	case !unicode.IsPrint(character), character == unicode.ReplacementChar:
		return -1
	default:
		return character
	}
}

// Link renders text as a code span that links to address. An address that is
// not an absolute http or https URL without credentials, or that is very
// long, is left out and only the span is returned, so that a stranger cannot
// choose where a link goes except to a web address.
func Link(text, address string, limit int) string {
	span := Code(text, limit)
	parsed, err := url.Parse(address)
	valid := err == nil && len(address) <= maxLinkLength && parsed.Host != "" && parsed.User == nil &&
		(parsed.Scheme == "https" || parsed.Scheme == "http") && !strings.ContainsFunc(address, unprintableOrSpace)
	if !valid {
		return span
	}
	return "[" + span + "](" + linkEscapes.Replace(parsed.String()) + ")"
}

func unprintableOrSpace(character rune) bool {
	return printable(character) != character || character == ' '
}
