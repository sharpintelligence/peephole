package pinfix

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

const (
	helmTag    = "helm/helm@v4.3.3"
	helmOldTag = "helm/helm@v4.3.2"
)

func helmUpdate() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "helm/helm", OldVersion: "4.3.2", NewVersion: "4.3.3",
		Tool: &facts.ToolInput{Argument: "HELM_VERSION", ReleaseTag: facts.DefaultToolTag},
		LockedArtifacts: []facts.LockedArtifact{
			{File: "Dockerfile", Line: 29, URL: helmAMD64, Checksum: "sha256:" + helmNewAMD64, OldChecksum: "sha256:" + helmOldAMD64},
			{File: "Dockerfile", Line: 35, URL: helmARM64, Checksum: "sha256:" + helmNewARM64, OldChecksum: "sha256:" + helmOldARM64},
		},
	}
}

// countedDownloads answers for one address with an error, and counts the files
// that are downloaded whole.
type countedDownloads struct {
	recordedDownloads
	address string
	err     error
	whole   *int
}

func (d countedDownloads) Digest(ctx context.Context, address string, limit int64) (string, error) {
	*d.whole++
	if address == d.address {
		return "", d.err
	}
	return d.recordedDownloads.Digest(ctx, address, limit)
}

func (d countedDownloads) Fetch(ctx context.Context, address string, limit int64) ([]byte, error) {
	if address == d.address {
		return nil, d.err
	}
	return d.recordedDownloads.Fetch(ctx, address, limit)
}

type downReleases struct {
	recordedReleases
	err error
}

func (r downReleases) Release(context.Context, string, string, string) (github.Release, error) {
	return github.Release{}, r.err
}

type judged struct {
	*Judge
	log   *bytes.Buffer
	whole *int
}

func helmJudge(t *testing.T) judged {
	t.Helper()
	log, whole := &bytes.Buffer{}, new(int)
	resolver := signedHelm(t)
	resolver.Now = clockAt(helmVerifiedAt)
	resolver.Downloads = countedDownloads{recordedDownloads: resolver.Downloads.(recordedDownloads), whole: whole}
	return judged{&Judge{Resolver: resolver, CredentialRepository: "acme/shop", Logger: slog.New(slog.NewTextHandler(log, nil))}, log, whole}
}

func (j judged) fails(address string, err error) {
	downloads := j.Resolver.Downloads.(countedDownloads)
	downloads.address, downloads.err = address, err
	j.Resolver.Downloads = downloads
}

func (j judged) rewrite(tag string, change func(*github.Release)) {
	releases := j.Resolver.Releases.(recordedReleases).releases
	release := releases[tag]
	change(&release)
	releases[tag] = release
}

func (j judged) files() map[string][]byte {
	return j.Resolver.Downloads.(countedDownloads).files
}

// TestTheChecksumsThatWereWrittenByHandForHelmAreConfirmed reads the Dockerfile
// of this repository before an update of helm and after a person completed it.
func TestTheChecksumsThatWereWrittenByHandForHelmAreConfirmed(t *testing.T) {
	t.Parallel()

	result := change.Analyze([]change.File{{
		Path: "Dockerfile", Status: "modified", Regular: true, Before: recorded(t, "helm-4.3.3/base.txt"), After: recorded(t, "helm-4.3.3/fixed.txt"),
		Arguments: []change.ToolArgument{{Argument: "HELM_VERSION", Repository: "helm/helm", ReleaseTag: facts.DefaultToolTag, Hosts: []string{helmHost}}},
	}})
	if len(result.Updates) != 1 || len(result.Unexpected) != 0 || !slices.Equal(result.Updates[0].LockedArtifacts, helmUpdate().LockedArtifacts) {
		t.Fatalf("result = %+v", result)
	}
	judge, update := helmJudge(t), result.Updates[0]
	if problem, err := judge.JudgeDownloads(t.Context(), update, update.LockedArtifacts); problem != "" || err != nil {
		t.Fatalf("%q, %v", problem, err)
	}
	upper := helmUpdate()
	upper.Package = "Helm/helm"
	if problem, err := judge.JudgeDownloads(t.Context(), upper, upper.LockedArtifacts); problem != "" || err != nil {
		t.Errorf("a repository in other letters: %q, %v", problem, err)
	}
}

// TestWhatTheJudgeSendsToAPerson changes one thing at a time of an update that
// would be confirmed.
func TestWhatTheJudgeSendsToAPerson(t *testing.T) {
	t.Parallel()

	const line = "line 29 of Dockerfile: "
	other := strings.Repeat("ab", 32)
	withoutSignatures := func(j judged) {
		for _, tag := range []string{helmTag, helmOldTag} {
			j.rewrite(tag, func(release *github.Release) { *release = unsigned(*release) })
		}
	}
	certificate := &url.Error{Op: "Get", URL: "https://internal.example/?token=secret", Err: &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: &x509.Certificate{}, Host: "x"}}}
	const unread = "a release or a file could not be read, and the log of peephole says why"
	for name, test := range map[string]struct {
		change func(judged, *facts.Update)
		want   string
	}{
		"no download":      {func(_ judged, u *facts.Update) { u.LockedArtifacts = nil }, "no download was given to compare"},
		"no tool":          {func(_ judged, u *facts.Update) { u.Tool = nil }, "no download was given to compare"},
		"another checksum": {func(_ judged, u *facts.Update) { u.LockedArtifacts[0].Checksum = "sha256:" + other }, line + "the sources disagree about the checksum: the project states and signs " + helmNewAMD64},
		"another checksum on the second line": {func(_ judged, u *facts.Update) {
			u.LockedArtifacts[1].Checksum = u.LockedArtifacts[0].Checksum
		}, "line 35 of Dockerfile: the sources disagree about the checksum: the project states and signs " + helmNewARM64},
		"another old checksum": {func(_ judged, u *facts.Update) { u.LockedArtifacts[0].OldChecksum = "sha256:" + other }, line + "the sources disagree about the checksum: the pinned sum is not the one"},
		"no old checksum":      {func(_ judged, u *facts.Update) { u.LockedArtifacts[0].OldChecksum = "" }, line + "the sources disagree about the checksum: the pinned sum is not the one"},
		"notes with another sum": {func(j judged, _ *facts.Update) {
			j.rewrite(helmTag, func(release *github.Release) { release.Body = strings.ReplaceAll(release.Body, helmNewAMD64, other) })
		}, line + "the sources disagree about the checksum: "},
		"notes without the file": {func(j judged, _ *facts.Update) {
			j.rewrite(helmTag, func(release *github.Release) { release.Body = "" })
		}, line + ErrNotes.Error()},
		"no keys listed":                   {func(j judged, _ *facts.Update) { j.Resolver.Keys = nil }, line + "the configuration lists no keys of helm/helm"},
		"no keys listed and no signatures": {func(j judged, _ *facts.Update) { j.Resolver.Keys = nil; withoutSignatures(j) }, line + "the configuration lists no keys of helm/helm"},
		"keys of another project": {func(j judged, _ *facts.Update) {
			j.Resolver.Keys = map[string]Keyring{"acme/tool": j.Resolver.Keys["helm/helm"]}
		}, line + "the configuration lists no keys of helm/helm"},
		"no signatures": {func(j judged, _ *facts.Update) { withoutSignatures(j) }, line + ErrSignature.Error()},
		"a signature that does not verify": {func(j judged, _ *facts.Update) {
			address := releaseFileOf(j, "helm-v4.3.3-linux-amd64.tar.gz.sha256.asc")
			j.files()[address] = []byte("nothing")
		}, line + "helm-v4.3.3-linux-amd64.tar.gz.sha256.asc: " + ErrSignature.Error()},
		"a signature on the host": {func(j judged, _ *facts.Update) { j.files()[helmAMD64+".asc"] = []byte("x") }, line + ErrHostedSignature.Error()},
		"another content":         {func(j judged, _ *facts.Update) { j.Resolver.Downloads.(countedDownloads).digests[helmAMD64] = other }, line + ErrMismatch.Error()},
		"no host listed":          {func(j judged, _ *facts.Update) { j.Resolver.Hosts = nil }, line + "the configuration does not list get.helm.sh"},
		"a host of another project": {func(j judged, _ *facts.Update) {
			j.Resolver.Hosts[helmHost] = Host{Repository: "acme/tool", Tag: "v{version}"}
		}, line + "the configuration lists get.helm.sh for acme/tool and not for helm/helm"},
		"another form of tag": {func(j judged, _ *facts.Update) {
			j.Resolver.Hosts[helmHost] = Host{Repository: "helm/helm", Tag: "{version}"}
		}, line + "the configuration and the policy give the release of helm/helm different tags"},
		"a file on github.com": {func(_ judged, u *facts.Update) {
			u.LockedArtifacts[0].URL = "https://github.com/helm/helm/releases/download/v4.3.3/helm.tar.gz"
		}, line + "https://github.com/helm/helm/releases/download/v4.3.3/helm.tar.gz is not a plain https address of a file"},
		"a new version that names no release":  {func(_ judged, u *facts.Update) { u.NewVersion = "4.3/3" }, line + `version "4.3/3" cannot name a release`},
		"an old version that names no release": {func(_ judged, u *facts.Update) { u.OldVersion = "4.3/2" }, line + `version "4.3/2" cannot name a release`},
		"no release of the old version": {func(j judged, _ *facts.Update) {
			delete(j.Resolver.Releases.(recordedReleases).releases, helmOldTag)
		}, line + github.ErrNotFound.Error()},
		"a download that is not there": {func(j judged, _ *facts.Update) { j.fails(helmAMD64, &DownloadStatusError{Status: 404}) }, line + "download helm-v4.3.3-linux-amd64.tar.gz: answered 404"},
		"a download that is refused": {func(j judged, _ *facts.Update) {
			j.fails(helmAMD64, fmt.Errorf("%w: 10.0.0.1 is not a public address", guardedhttp.ErrRefused))
		}, line + refusedAddress},
		"a certificate of another host": {func(j judged, _ *facts.Update) { j.fails(helmAMD64, certificate) }, line + unread},
		"an error that nobody listed":   {func(j judged, _ *facts.Update) { j.fails(helmAMD64, errors.New("secret of a host")) }, line + unread},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			judge, update := helmJudge(t), helmUpdate()
			test.change(judge, &update)
			problem, err := judge.JudgeDownloads(t.Context(), update, update.LockedArtifacts)
			if err != nil || !strings.HasPrefix(problem, test.want) || strings.Contains(problem, "secret") || strings.Contains(problem, "10.0.0.1") {
				t.Errorf("%q, %v, want %q", problem, err, test.want)
			}
			if logged := strings.Contains(judge.log.String(), "secret"); logged != strings.HasSuffix(test.want, unread) {
				t.Errorf("logged %q", judge.log.String())
			}
		})
	}
}

func releaseFileOf(j judged, name string) string {
	asset, _ := findAsset(j.Resolver.Releases.(recordedReleases).releases[helmTag].Assets, name)
	return asset.URL
}

// TestWhatTheJudgeAsksAgain has failures that can pass by themselves, for which
// there is no answer yet, neither good nor bad. The text of the error can get
// into a comment, so it does not repeat the failure, which callers still find.
func TestWhatTheJudgeAsksAgain(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(judged){
		"the host is down":              func(j judged) { j.fails(helmAMD64, &DownloadStatusError{Status: 503}) },
		"a checksum file is late":       func(j judged) { j.fails(helmAMD64+".sha256", io.ErrUnexpectedEOF) },
		"the second file does not come": func(j judged) { j.fails(helmARM64, context.DeadlineExceeded) },
		"GitHub is down": func(j judged) {
			j.Resolver.Releases = downReleases{err: &github.StatusError{Status: 502}}
		},
		"files are not uploaded yet": func(j judged) { j.Resolver.Releases = downReleases{err: ErrNotUploaded} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			judge, update := helmJudge(t), helmUpdate()
			change(judge)
			if problem, err := judge.JudgeDownloads(t.Context(), update, update.LockedArtifacts); problem != "" || err == nil || !strings.HasPrefix(err.Error(), "Dockerfile line ") {
				t.Errorf("%q, %v", problem, err)
			}
		})
	}
	limited := &github.RateLimitError{}
	redirected := &url.Error{Op: "Get", URL: "https://internal.example/secret", Err: context.DeadlineExceeded}
	for name, failure := range map[string]error{"a host that redirected": redirected, "GitHub's rate limit": fmt.Errorf("secret: %w", limited)} {
		judge, update := helmJudge(t), helmUpdate()
		judge.fails(helmAMD64, failure)
		_, err := judge.JudgeDownloads(t.Context(), update, update.LockedArtifacts)
		if want := "Dockerfile line 29: a release or a file could not be read, and the log of peephole says why"; !errors.Is(err, failure) || err.Error() != want {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
		if !strings.Contains(judge.log.String(), "secret") {
			t.Errorf("%s: logged %q", name, judge.log.String())
		}
	}
	ended, end := context.WithCancel(t.Context())
	end()
	judge, update := helmJudge(t), helmUpdate()
	judge.fails(helmAMD64, context.Canceled)
	if problem, err := judge.JudgeDownloads(ended, update, update.LockedArtifacts); problem != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("at the end of the program: %q, %v", problem, err)
	}
}

// TestAConfirmedDownloadIsNotFetchedAgain counts the files that are downloaded
// whole. A release that changed, a day that passed and every answer but a
// confirmation have them downloaded again.
func TestAConfirmedDownloadIsNotFetchedAgain(t *testing.T) {
	t.Parallel()

	judge, update := helmJudge(t), helmUpdate()
	at := helmVerifiedAt
	judge.Resolver.Now = func() time.Time { return at }
	ask := func(step string, update facts.Update, confirmed bool, whole int) {
		t.Helper()
		*judge.whole = 0
		problem, err := judge.JudgeDownloads(t.Context(), update, update.LockedArtifacts)
		if err != nil || (problem == "") != confirmed || *judge.whole != whole {
			t.Errorf("%s: %q, %v, %d files", step, problem, err, *judge.whole)
		}
	}
	ask("the first time", update, true, 2)
	ask("again", update, true, 0)
	other := helmUpdate()
	other.LockedArtifacts[1].Checksum = "sha256:" + strings.Repeat("ab", 32)
	ask("another checksum", other, false, 1)
	ask("another checksum again", other, false, 1)
	judge.rewrite(helmOldTag, func(release *github.Release) { release.Body += "\nmore" })
	ask("the old release changed", update, true, 2)
	judge.rewrite(helmTag, func(release *github.Release) { release.Body = "" })
	ask("the notes are gone", update, false, 0)
	judge.rewrite(helmTag, func(release *github.Release) { *release = judge.recordedAgain(t) })
	ask("the notes are back", update, true, 0)
	at = at.Add(24 * time.Hour)
	ask("a day later", update, true, 2)
	for index := range maxConfirmed {
		judge.remember(strconv.Itoa(index))
	}
	if len(judge.confirmed) > maxConfirmed {
		t.Errorf("%d answers are kept", len(judge.confirmed))
	}
	ask("after many others", update, true, 2)
}

func (j judged) recordedAgain(t *testing.T) github.Release {
	t.Helper()
	return signedHelm(t).Releases.(recordedReleases).releases[helmTag]
}

// TestAnAnswerAboutAnotherDownloadConfirmsNothing has answers that Resolver
// does not give today.
func TestAnAnswerAboutAnotherDownloadConfirmsNothing(t *testing.T) {
	t.Parallel()

	file := helmUpdate().LockedArtifacts[0]
	release := Download{Repository: "helm/helm", Tag: "v4.3.3"}
	good := Evidence{Pin: Pin{URL: helmAMD64}, Host: helmHost, Download: Download{Repository: "helm/helm", Tag: "v4.3.3", Asset: "helm"}, New: helmNewAMD64, Keys: []KeySignature{{Fingerprint: helmFingerprint}}}
	if err := confirms(good, helmHost, release, file); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Evidence){
		"a file of a GitHub release": func(e *Evidence) { e.Host = "" },
		"another host":               func(e *Evidence) { e.Host = "dl.example.org" },
		"another file":               func(e *Evidence) { e.Pin.URL = helmARM64 },
		"another repository":         func(e *Evidence) { e.Download.Repository = "acme/tool" },
		"another release":            func(e *Evidence) { e.Download.Tag = "v4.3.2" },
		"no signature":               func(e *Evidence) { e.Keys = nil },
		"another checksum":           func(e *Evidence) { e.New = helmNewARM64 },
		"nothing":                    func(e *Evidence) { *e = Evidence{} },
	} {
		answer := good
		change(&answer)
		if err := confirms(answer, helmHost, release, file); err == nil || Transient(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
