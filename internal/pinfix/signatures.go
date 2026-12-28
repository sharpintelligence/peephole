package pinfix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"math/big"
	"strings"

	"github.com/sharpintelligence/peephole/internal/github"
)

var errUnread = errors.New("the signature was judged before the end of the file")

type fetchedSignature struct {
	asset   github.Asset
	content []byte
}

func lacksOpenPGP(download Download, file github.Asset) error {
	return fmt.Errorf("%w: fixes.keys lists keys for %s, and release %s has no OpenPGP signature for %s", ErrSignature, download.Repository, download.Tag, file.Name)
}

// openPGPSignatures fetches the files that are named like OpenPGP signatures.
// It leaves out a signature of cosign that has its certificate and a Sigstore
// bundle beside it, and says so in setAside: the caller must verify the bundle.
func (r Resolver) openPGPSignatures(ctx context.Context, beside Beside) (signatures []fetchedSignature, setAside bool, err error) {
	for _, asset := range beside.Signatures {
		content, err := r.Downloads.Fetch(ctx, asset.URL, maxBundleBytes)
		if err != nil {
			return nil, false, fmt.Errorf("download %s: %w", asset.Name, err)
		}
		if beside.Certificate && beside.Bundle != nil && strings.HasSuffix(asset.Name, cosignSuffix) && madeByCosign(content) {
			setAside = true
			continue
		}
		signatures = append(signatures, fetchedSignature{asset: asset, content: content})
	}
	return signatures, setAside, nil
}

// madeByCosign reports whether content is what cosign writes for a key of a
// certificate: an ECDSA signature in base64 and nothing else. No OpenPGP
// signature is, and neither is one that was damaged.
func madeByCosign(content []byte) bool {
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(bytes.TrimSpace(content)))
	if err != nil {
		return false
	}
	var signature struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(decoded, &signature)
	return err == nil && len(rest) == 0 && signature.R.Sign() > 0 && signature.S.Sign() > 0
}

// verifyKeys checks every OpenPGP signature of a checksum file and reports
// the key behind each. A bundle beside the file must have been verified.
func (r Resolver) verifyKeys(ctx context.Context, file []byte, beside Beside, keys Keyring) ([]KeySignature, error) {
	signatures, _, err := r.openPGPSignatures(ctx, beside)
	if err != nil {
		return nil, err
	}
	var verified []KeySignature
	for _, signature := range signatures {
		fingerprint, err := r.OpenPGP.Verify(bytes.NewReader(file), signature.content, keys)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", signature.asset.Name, err)
		}
		verified = append(verified, KeySignature{Asset: signature.asset, Fingerprint: fingerprint})
	}
	return verified, nil
}

func (r Resolver) verifyBundle(ctx context.Context, credentialRepository string, download Download, file []byte, bundle github.Asset) (*Signer, error) {
	return r.withBundle(ctx, credentialRepository, download, bundle, func(signature []byte, branch string) (Signer, error) {
		return r.Signatures.Verify(file, signature, download.Repository, download.Tag, branch)
	})
}

func (r Resolver) withBundle(ctx context.Context, credentialRepository string, download Download, bundle github.Asset, verify func(signature []byte, branch string) (Signer, error)) (*Signer, error) {
	signature, err := r.Downloads.Fetch(ctx, bundle.URL, maxBundleBytes)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", bundle.Name, err)
	}
	branch, err := r.Releases.DefaultBranch(ctx, credentialRepository, download.Repository)
	if err != nil {
		return nil, err
	}
	signer, err := verify(signature, branch)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", bundle.Name, err)
	}
	return &signer, nil
}

// digest downloads a file once and returns its SHA-256 with the key behind
// each OpenPGP signature beside it, every one of which must verify.
func (r Resolver) digest(ctx context.Context, credentialRepository string, download Download, address string, beside Beside, keys Keyring) (string, []KeySignature, error) {
	signatures, setAside, err := r.openPGPSignatures(ctx, beside)
	if err != nil {
		return "", nil, err
	}
	sum, verified, err := r.digestSigned(ctx, address, signatures, keys)
	if err != nil {
		return "", nil, fmt.Errorf("download %s: %w", download.Asset, err)
	}
	if setAside {
		if _, err := r.withBundle(ctx, credentialRepository, download, *beside.Bundle, func(signature []byte, branch string) (Signer, error) {
			return r.Signatures.VerifyDigest(sum, signature, download.Repository, download.Tag, branch)
		}); err != nil {
			return "", nil, err
		}
	}
	return sum, verified, nil
}

func (r Resolver) digestSigned(ctx context.Context, address string, signatures []fetchedSignature, keys Keyring) (string, []KeySignature, error) {
	if len(signatures) == 0 {
		sum, err := r.Downloads.Digest(ctx, address, maxArtifactBytes)
		return sum, nil, err
	}
	hash := sha256.New()
	readers := []io.Writer{hash}
	var checks []*streamedCheck
	for _, signature := range signatures {
		check := newStreamedCheck(func(file io.Reader) (string, error) {
			fingerprint, err := r.OpenPGP.Verify(file, signature.content, keys)
			if err != nil {
				return "", fmt.Errorf("%s: %w", signature.asset.Name, err)
			}
			return fingerprint, nil
		})
		defer check.stop()
		if err := check.start(); err != nil {
			return "", nil, err
		}
		checks, readers = append(checks, check), append(readers, check)
	}
	if err := r.Downloads.Stream(ctx, address, maxArtifactBytes, io.MultiWriter(readers...)); err != nil {
		return "", nil, err
	}
	var verified []KeySignature
	for index, check := range checks {
		fingerprint, err := check.finish()
		if err != nil {
			return "", nil, err
		}
		verified = append(verified, KeySignature{Asset: signatures[index].asset, Fingerprint: fingerprint})
	}
	return hex.EncodeToString(hash.Sum(nil)), verified, nil
}

// streamedCheck runs a check that reads a file while the file is written to
// it, so that several checks share one download and none keeps it. The check
// runs only inside start, Write and finish, so a panic in it reaches their
// caller.
type streamedCheck struct {
	resume      func() (struct{}, bool)
	stop        func()
	chunk       []byte
	ended       bool
	fingerprint string
	err         error
}

func newStreamedCheck(verify func(file io.Reader) (string, error)) *streamedCheck {
	check := &streamedCheck{}
	check.resume, check.stop = iter.Pull(func(wait func(struct{}) bool) {
		check.fingerprint, check.err = verify(chunkReader{check: check, wait: wait})
	})
	return check
}

type chunkReader struct {
	check *streamedCheck
	wait  func(struct{}) bool
}

func (r chunkReader) Read(into []byte) (int, error) {
	for len(r.check.chunk) == 0 {
		if r.check.ended {
			return 0, io.EOF
		}
		if !r.wait(struct{}{}) {
			return 0, io.ErrClosedPipe
		}
	}
	read := copy(into, r.check.chunk)
	r.check.chunk = r.check.chunk[read:]
	return read, nil
}

func (c *streamedCheck) start() error {
	if _, waiting := c.resume(); waiting {
		return nil
	}
	if c.err != nil {
		return c.err
	}
	return errUnread
}

func (c *streamedCheck) Write(chunk []byte) (int, error) {
	c.chunk = chunk
	if err := c.start(); err != nil {
		return 0, err
	}
	return len(chunk), nil
}

func (c *streamedCheck) finish() (string, error) {
	c.ended = true
	c.resume()
	return c.fingerprint, c.err
}
