package pinfix

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	actionsIssuer   = "https://token.actions.githubusercontent.com"
	gitHubPrefix    = "https://github.com/"
	tagRefPrefix    = "refs/tags/"
	branchRefPrefix = "refs/heads/"
	rootLifetime    = 24 * time.Hour
	requiredWitness = 1
	sha256Algorithm = "sha256"
)

// ErrSignature means that a file of a release lacks a signature it needs, or
// has one that does not prove that the project signed the file.
var ErrSignature = errors.New("the signature does not verify")

var errNoTrust = errors.New("no Sigstore trust root")

// Signer is who signed a checksum file: the workflow and the ref it ran for.
type Signer struct {
	Workflow string
	Ref      string
}

// Sigstore verifies Sigstore bundles against the public-good instance. Only a
// GitHub Actions workflow of the same repository, run for the release's tag or
// on the default branch, is accepted as the signer.
type Sigstore struct {
	Trust func() (root.TrustedMaterial, error)
}

// Verify checks that signature is a bundle that signs file, made by a workflow
// of repository that ran for tag or on branch.
func (s Sigstore) Verify(file, signature []byte, repository, tag, branch string) (Signer, error) {
	return s.verify(verify.WithArtifact(bytes.NewReader(file)), signature, repository, tag, branch)
}

// VerifyDigest is Verify for a file of which only the SHA-256 in hex is known.
func (s Sigstore) VerifyDigest(sum string, signature []byte, repository, tag, branch string) (Signer, error) {
	digest, err := hex.DecodeString(sum)
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	return s.verify(verify.WithArtifactDigest(sha256Algorithm, digest), signature, repository, tag, branch)
}

func (s Sigstore) verify(signed verify.ArtifactPolicyOption, signature []byte, repository, tag, branch string) (Signer, error) {
	material, err := s.Trust()
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w: %w", ErrSignature, errNoTrust, err)
	}
	var parsed bundle.Bundle
	if err := parsed.UnmarshalJSON(signature); err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	verifier, err := verify.NewVerifier(material,
		verify.WithSignedCertificateTimestamps(requiredWitness), verify.WithTransparencyLog(requiredWitness), verify.WithObserverTimestamps(requiredWitness))
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	refs := "(?:" + regexp.QuoteMeta(tagRefPrefix+tag) + "|" + regexp.QuoteMeta(branchRefPrefix+branch) + ")"
	workflows, err := verify.NewSANMatcher("", "^"+regexp.QuoteMeta(gitHubPrefix+repository+"/.github/workflows/")+`[^@]+@`+refs+"$")
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	issuer, err := verify.NewIssuerMatcher(actionsIssuer, "")
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	identity, err := verify.NewCertificateIdentity(workflows, issuer, certificate.Extensions{SourceRepositoryURI: gitHubPrefix + repository})
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	result, err := verifier.Verify(&parsed, verify.NewPolicy(signed, verify.WithCertificateIdentity(identity)))
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	by := result.Signature.Certificate
	if by.SourceRepositoryRef != tagRefPrefix+tag && by.SourceRepositoryRef != branchRefPrefix+branch {
		return Signer{}, fmt.Errorf("%w: signed for %s", ErrSignature, by.SourceRepositoryRef)
	}
	return Signer{Workflow: by.SubjectAlternativeName, Ref: by.SourceRepositoryRef}, nil
}

// PublicTrust returns the trust root of Sigstore's public-good instance,
// fetched through TUF and kept for a day.
func PublicTrust(now func() time.Time) func() (root.TrustedMaterial, error) {
	return CachedTrust(func() (root.TrustedMaterial, error) {
		return root.FetchTrustedRootWithOptions(tuf.DefaultOptions().WithDisableLocalCache())
	}, now)
}

// CachedTrust keeps what fetch returns for a day, and asks again after a failure.
func CachedTrust(fetch func() (root.TrustedMaterial, error), now func() time.Time) func() (root.TrustedMaterial, error) {
	var mutex sync.Mutex
	var cached root.TrustedMaterial
	var fetchedAt time.Time
	return func() (root.TrustedMaterial, error) {
		mutex.Lock()
		defer mutex.Unlock()
		if cached != nil && now().Sub(fetchedAt) < rootLifetime {
			return cached, nil
		}
		material, err := fetch()
		if err != nil {
			return nil, err
		}
		cached, fetchedAt = material, now()
		return cached, nil
	}
}
