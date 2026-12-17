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

func parseImage(text string) (name string, found reference, ok bool) {
	match := imageReference.FindStringSubmatch(text)
	if match == nil {
		return "", reference{}, false
	}
	return match[1], reference{version: match[2], digest: match[3]}, true
}
