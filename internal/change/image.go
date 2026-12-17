package change

import "regexp"

const (
	namePattern   = `[A-Za-z0-9][A-Za-z0-9.-]*(?::\d+)?(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)+|[a-z0-9]+(?:[._-]+[a-z0-9]+)*`
	tagPattern    = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`
	digestPattern = `sha256:[0-9a-f]{64}`
)

var (
	imageReference = regexp.MustCompile(`^(` + namePattern + `)(?::(` + tagPattern + `))?(?:@(` + digestPattern + `))?$`)
	imageName      = regexp.MustCompile(`^(?:` + namePattern + `)$`)
	imageTag       = regexp.MustCompile(`^` + tagPattern + `$`)
	imageDigest    = regexp.MustCompile(`^` + digestPattern + `$`)
)

// movedImage reads two references to the same image in the same form: a tag or
// a digest is in both or in neither.
func movedImage(old, next string) (name string, before, after reference, ok bool) {
	from, to := imageReference.FindStringSubmatch(old), imageReference.FindStringSubmatch(next)
	if from == nil || to == nil || from[1] != to[1] || (from[2] == "") != (to[2] == "") || (from[3] == "") != (to[3] == "") {
		return "", reference{}, reference{}, false
	}
	return to[1], reference{version: from[2], digest: from[3]}, reference{version: to[2], digest: to[3]}, true
}
