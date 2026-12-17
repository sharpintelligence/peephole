package config

import (
	"fmt"
	"slices"

	"github.com/sharpintelligence/peephole/internal/imagescan"
)

// Scan lets scan workers connect. Without it, every image update is unscanned.
type Scan struct {
	TokenHashes []string `yaml:"token_hashes"`
	Platforms   []string `yaml:"platforms"`
}

func (s *Scan) applyDefaults() {
	if s != nil && s.Platforms == nil {
		s.Platforms = slices.Clone(imagescan.Platforms)
	}
}

func (s *Scan) problems() []string {
	if s == nil {
		return nil
	}
	var found []string
	if len(s.TokenHashes) == 0 {
		found = append(found, "scan.token_hashes is required")
	}
	for index, hash := range s.TokenHashes {
		if !imagescan.ValidTokenHash(hash) {
			found = append(found, fmt.Sprintf("scan.token_hashes: entry %d is not a hash printed by scan-token", index+1))
		}
	}
	if len(s.Platforms) == 0 {
		found = append(found, "scan.platforms must not be empty")
	}
	for index, platform := range s.Platforms {
		if !slices.Contains(imagescan.Platforms, platform) || slices.Contains(s.Platforms[:index], platform) {
			found = append(found, fmt.Sprintf("scan.platforms: %q is unknown or repeated", platform))
		}
	}
	return found
}
