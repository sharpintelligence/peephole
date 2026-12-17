package runnerapi_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestWrongCommitCostsNoGitHubRequest(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	reads := 0
	f.gitHub.hook = func() { reads++ }
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document := storetest.Report()
	document["head_sha"] = strings.Repeat("2", 40)
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, document), http.StatusConflict, review.WrongCommit)
	if reads != 0 {
		t.Errorf("%d GitHub reads for another commit", reads)
	}
}

func TestAClaimEndsAfterTooManyRefusedVerdicts(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	for range 10 {
		f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, "nonsense"), http.StatusUnprocessableEntity, review.Malformed)
	}
	if answer := f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()); answer.status == http.StatusCreated {
		t.Errorf("the eleventh try was accepted: %d %s", answer.status, answer.body)
	}
	if offers := f.offers(t, f.token); len(offers) != 1 || offers[0].Attempts != 1 {
		t.Errorf("offers = %+v, want the review back", offers)
	}
}

func (f *fixture) stall(t *testing.T, id int64, token string) net.Conn {
	t.Helper()
	connection, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(f.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	if _, err := fmt.Fprintf(connection, "POST /runner/v1/reviews/%d/verdict HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: 1000\r\n\r\n{", id, token); err != nil {
		t.Fatal(err)
	}
	return connection
}

func TestStalledBodiesDoNotBlockOthers(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7, 8)
	offers := f.offers(t, f.token)
	assignment := f.claim(t, offers[0].ID)
	var stalled []net.Conn
	for range 40 {
		stalled = append(stalled, f.stall(t, assignment.ReviewID, assignment.VerdictToken), f.stall(t, assignment.ReviewID, "junk"))
	}
	time.Sleep(200 * time.Millisecond)
	second := f.claim(t, offers[1].ID)
	if answer := f.submit(t, second.ReviewID, second.VerdictToken, storetest.Report()); answer.status != http.StatusCreated {
		t.Errorf("an honest verdict got %d %s", answer.status, answer.body)
	}
	for _, connection := range stalled {
		_ = connection.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.Copy(io.Discard, connection); err != nil {
			t.Fatalf("a stalled connection is kept open: %v", err)
		}
	}
}

func TestWrongTokensNeverLockOutAValidOne(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	for index := range 60 {
		f.call(t, http.MethodGet, "reviews", "peephole_runner_"+strings.Repeat("A", 24)+fmt.Sprintf("%02d", index), nil)
	}
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	if answer := f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()); answer.status != http.StatusCreated {
		t.Errorf("answer = %d %s", answer.status, answer.body)
	}
}

func TestARevokedRunnersReviewIsOfferedToOthers(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	f.claim(t, f.offers(t, f.token)[0].ID)
	_, other := f.newToken(t, "other")
	if err := f.database.RevokeToken(t.Context(), f.tokenID); err != nil {
		t.Fatal(err)
	}
	answer := f.call(t, http.MethodGet, "reviews", other, nil)
	var list struct{ Reviews []review.Offer }
	if err := json.Unmarshal(answer.body, &list); err != nil || len(list.Reviews) != 1 {
		t.Errorf("offers = %s, %v", answer.body, err)
	}
}
