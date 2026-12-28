package material

import (
	"context"
	"errors"
	"fmt"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// upstream reads one release source where it is: on GitHub with the
// credential of a watched repository, or on the Forgejo host the policy names
// without any.
type upstream struct {
	desk       *Desk
	credential string
	source     policy.ReleaseSource
}

func (d *Desk) upstream(credentialRepository string, source policy.ReleaseSource) upstream {
	return upstream{desk: d, credential: credentialRepository, source: source}
}

func (u upstream) repository(ctx context.Context) (github.Repository, error) {
	if host := u.source.Forgejo; host != "" {
		return u.desk.Forge.Repository(ctx, host, u.source.Repository)
	}
	return u.desk.GitHub.Repository(ctx, u.credential, u.source.Repository)
}

func (u upstream) tags(ctx context.Context, prefix string) ([]github.Tag, error) {
	if host := u.source.Forgejo; host != "" {
		return u.desk.Forge.Tags(ctx, host, u.source.Repository, prefix)
	}
	return u.desk.GitHub.Tags(ctx, u.credential, u.source.Repository, prefix)
}

func (u upstream) release(ctx context.Context, tag string) (github.Release, error) {
	if host := u.source.Forgejo; host != "" {
		return u.desk.Forge.Release(ctx, host, u.source.Repository, tag)
	}
	return u.desk.GitHub.Release(ctx, u.credential, u.source.Repository, tag)
}

// file reads the changelog file of the source at the object of a tag. The
// policy names such a file only for a repository on GitHub.
func (u upstream) file(ctx context.Context, object string) (github.File, error) {
	if host := u.source.Forgejo; host != "" {
		return github.File{}, fmt.Errorf("read a file on %s: %w", host, errors.ErrUnsupported)
	}
	return u.desk.GitHub.File(ctx, u.credential, u.source.Repository, object, u.source.Changelog)
}

// Source reads the repository of a release source where the policy says it
// is. For a source on GitHub it uses the credential of credentialRepository.
func (d *Desk) Source(ctx context.Context, credentialRepository string, source policy.ReleaseSource) (github.Repository, error) {
	return d.upstream(credentialRepository, source).repository(ctx)
}
