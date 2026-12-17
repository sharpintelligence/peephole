package manifest

import (
	"encoding/base64"
	"encoding/pem"
	"maps"
	"regexp"
	"strings"
)

var generatedToken = regexp.MustCompile(`^[A-Za-z0-9+/_-]{6,512}={0,2}$`)

// Rendering is the output of the same program on the same input, run twice.
// What differs between both runs is generated at random. Second may be empty
// for a program that always gives the same output.
type Rendering struct {
	First  []Resource
	Second []Resource
}

func (r Rendering) repeated(wanted identity) object {
	for _, resource := range r.Second {
		if resource.identity == wanted {
			return resource.content
		}
	}
	return nil
}

func settle(before, after Rendering) (settled []Resource, generated int) {
	previous := map[identity]*Resource{}
	for index := range before.First {
		previous[before.First[index].identity] = &before.First[index]
	}
	for _, resource := range after.First {
		if counterpart := previous[resource.identity]; counterpart != nil {
			content := settleValue(counterpart.content, resource.content, before.repeated(resource.identity), after.repeated(resource.identity), &generated)
			resource.content, _ = content.(object)
		}
		settled = append(settled, resource)
	}
	return settled, generated
}

func settleValue(before, after, beforeAgain, afterAgain any, generated *int) any {
	if sameValue(before, after) {
		return after
	}
	switch current := after.(type) {
	case object:
		settled := maps.Clone(current)
		for key, child := range current {
			settled[key] = settleValue(at(before, key), child, at(beforeAgain, key), at(afterAgain, key), generated)
		}
		return settled
	case []any:
		previous, previousAgain, currentAgain := list(before), list(beforeAgain), list(afterAgain)
		if len(previous) != len(current) || len(previousAgain) != len(current) || len(currentAgain) != len(current) {
			return after
		}
		settled := make([]any, len(current))
		for index, child := range current {
			settled[index] = settleValue(previous[index], child, previousAgain[index], currentAgain[index], generated)
		}
		return settled
	case string:
		old, oldAgain, newAgain := text(before), text(beforeAgain), text(afterAgain)
		if old != oldAgain && current != newAgain && oldAgain != "" && newAgain != "" && looksGenerated(old, current) {
			*generated++
			return before
		}
	}
	return after
}

func looksGenerated(before, after string) bool {
	if isKeyMaterial(before) && isKeyMaterial(after) {
		return true
	}
	return len(before) == len(after) && generatedToken.MatchString(before) && generatedToken.MatchString(after) && !readableInside(before) && !readableInside(after)
}

func readableInside(encoded string) bool {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	return err == nil && strings.ContainsAny(string(decoded), " \n:=") && isText(string(decoded))
}

func isText(decoded string) bool {
	return strings.ToValidUTF8(decoded, "") == decoded && !strings.ContainsFunc(decoded, func(character rune) bool {
		return character < ' ' && character != '\n' && character != '\r' && character != '\t'
	})
}

func isKeyMaterial(value string) bool {
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		value = string(decoded)
	}
	rest, blocks := []byte(strings.TrimSpace(value)), 0
	for len(rest) > 0 {
		block, following := pem.Decode(rest)
		if block == nil || !strings.HasPrefix(string(rest), "-----BEGIN ") {
			return false
		}
		rest, blocks = []byte(strings.TrimSpace(string(following))), blocks+1
	}
	return blocks > 0
}
