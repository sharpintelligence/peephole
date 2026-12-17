package imagescan

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"regexp"
	"strings"
)

const (
	tokenPrefix = "peephole_scan_"
	hashPrefix  = "sha256:"
)

var (
	tokenPattern     = regexp.MustCompile(`^` + tokenPrefix + `[A-Z2-7]{26,}$`)
	tokenHashPattern = regexp.MustCompile(`^` + hashPrefix + `[0-9a-f]{64}$`)
)

// NewToken returns a random scan token and the hash that goes into the configuration.
func NewToken() (token, hash string) {
	token = tokenPrefix + rand.Text()
	return token, hashToken(token)
}

// ValidTokenHash reports whether text has the form NewToken returns.
func ValidTokenHash(text string) bool {
	return tokenHashPattern.MatchString(text)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hashPrefix + hex.EncodeToString(sum[:])
}

func authorized(header string, hashes []string) bool {
	token, isBearer := strings.CutPrefix(header, "Bearer ")
	if !isBearer || !tokenPattern.MatchString(token) {
		return false
	}
	presented := hashToken(token)
	allowed := 0
	for _, hash := range hashes {
		allowed |= subtle.ConstantTimeCompare([]byte(presented), []byte(hash))
	}
	return allowed == 1
}
