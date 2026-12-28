package facts_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestSoakStart(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	confirmed := func(release facts.Release) facts.Release {
		release.Availability, release.Content = facts.Available, facts.ContentMatches
		return release
	}
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	pushed := before.AddDate(0, 0, 2)
	longBefore := before.AddDate(0, 0, -5)
	for name, test := range map[string]struct {
		release facts.Release
		want    time.Time
	}{
		"published before it was seen":          {confirmed(facts.Release{FirstSeenAt: seen, PublishedAt: &before}), seen},
		"no publish date":                       {confirmed(facts.Release{FirstSeenAt: seen}), seen},
		"published after it was seen":           {confirmed(facts.Release{FirstSeenAt: seen, PublishedAt: &after}), after},
		"later date of the publisher":           {confirmed(facts.Release{FirstSeenAt: seen, ClaimedAt: &after}), after},
		"older date of the publisher":           {confirmed(facts.Release{FirstSeenAt: seen, ClaimedAt: &before}), seen},
		"never seen":                            {confirmed(facts.Release{PublishedAt: &before}), time.Time{}},
		"missing":                               {facts.Release{Availability: facts.Missing, Content: facts.ContentUnverified, FirstSeenAt: seen}, time.Time{}},
		"other content":                         {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen}, time.Time{}},
		"pinned before it was seen":             {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before}), before},
		"pinned after it was seen":              {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: after}), seen},
		"pinned before it was pushed":           {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before.AddDate(0, 0, -1), PushedAt: &before}), before},
		"pinned before it was published":        {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before, PublishedAt: &after}), after},
		"pinned after it was published":         {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before, PublishedAt: &longBefore}), before},
		"pinned, never seen":                    {confirmed(facts.Release{PinnedAt: before}), time.Time{}},
		"pinned, other content":                 {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen, PinnedAt: before}, time.Time{}},
		"uploaded long before it was seen":      {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &before}), before},
		"uploaded, never seen":                  {confirmed(facts.Release{UploadedAt: &before}), before},
		"uploaded after it was seen":            {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &after}), after},
		"uploaded, later date of the publisher": {confirmed(facts.Release{UploadedAt: &before, ClaimedAt: &after}), after},
		"uploaded, pinned earlier":              {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &before, PinnedAt: before.AddDate(0, 0, -1)}), before},
		"uploaded, other content":               {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen, UploadedAt: &before}, time.Time{}},
		"uploaded, missing":                     {facts.Release{Availability: facts.Missing, Content: facts.ContentDiffers, UploadedAt: &before}, time.Time{}},
		"uploaded, received earlier":            {confirmed(facts.Release{FirstSeenAt: seen, UploadedAt: &after, ReceivedAt: &before}), after},
		"received before it was seen":           {confirmed(facts.Release{FirstSeenAt: seen, PublishedAt: &before, ReceivedAt: &before}), before},
		"received before it was pinned":         {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: seen.AddDate(0, 0, -1), ReceivedAt: &before}), before},
		"received after it was pinned":          {confirmed(facts.Release{FirstSeenAt: seen, PinnedAt: before.AddDate(0, 0, -1), ReceivedAt: &before}), before.AddDate(0, 0, -1)},
		"received after it was seen":            {confirmed(facts.Release{FirstSeenAt: seen, PublishedAt: &after, ReceivedAt: &after}), after},
		"received after it was seen, undated":   {confirmed(facts.Release{FirstSeenAt: seen, ReceivedAt: &after}), seen},
		"received, never seen":                  {confirmed(facts.Release{PublishedAt: &before, ReceivedAt: &before}), time.Time{}},
		"received, the tag moved on":            {facts.Release{Availability: facts.Available, Content: facts.ContentMoved, FirstSeenAt: seen, ReceivedAt: &before}, seen},
		"received, other content":               {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, FirstSeenAt: seen, ReceivedAt: &before}, time.Time{}},
		"received, not compared":                {facts.Release{Availability: facts.Available, Content: facts.ContentUnverified, FirstSeenAt: seen, ReceivedAt: &before}, time.Time{}},
		"received before a remembered push":     {confirmed(facts.Release{FirstSeenAt: seen, ReceivedAt: &before, PushedAt: &after}), after},
		"received before a push before the pin": {confirmed(facts.Release{FirstSeenAt: seen, ReceivedAt: &before, PushedAt: &pushed}), pushed},
		"received before the publisher's date":  {confirmed(facts.Release{FirstSeenAt: seen, ReceivedAt: &before, ClaimedAt: &after}), after},
		"received at no time":                   {confirmed(facts.Release{FirstSeenAt: seen, ReceivedAt: &time.Time{}}), seen},
		"gone and back":                         {confirmed(facts.Release{Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), seen},
		"gone and back, pinned earlier":         {confirmed(facts.Release{PinnedAt: longBefore, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), seen},
		"gone and back, pinned in the gap":      {confirmed(facts.Release{PinnedAt: pushed, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), seen},
		"gone and back, received earlier":       {confirmed(facts.Release{PublishedAt: &longBefore, ReceivedAt: &longBefore, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), seen},
		"gone and back, received in the gap":    {confirmed(facts.Release{PublishedAt: &pushed, ReceivedAt: &pushed, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), seen},
		"gone and back, published later":        {confirmed(facts.Release{PublishedAt: &after, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), after},
		"gone and back, pushed later":           {confirmed(facts.Release{Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen, PushedAt: &after}}), after},
		"gone and back, the tag moved on":       {facts.Release{Availability: facts.Available, Content: facts.ContentMoved, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}, seen},
		"gone and back, uploaded":               {confirmed(facts.Release{UploadedAt: &before, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), seen},
		"gone and back, uploaded later":         {confirmed(facts.Release{UploadedAt: &after, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}), after},
		"gone now":                              {facts.Release{Availability: facts.Available, Content: facts.ContentMoved, Gone: "gone", Sightings: facts.Sightings{FirstSeenAt: before}}, time.Time{}},
		"gone and back, other content":          {facts.Release{Availability: facts.Available, Content: facts.ContentDiffers, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}, time.Time{}},
	} {
		if got, started := test.release.SoakStart(); !got.Equal(test.want) || started == test.want.IsZero() {
			t.Errorf("%s: soak starts at %v (%t), want %v", name, got, started, test.want)
		}
	}
}

func TestSoaksFromReceipt(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	for name, test := range map[string]struct {
		release facts.Release
		want    bool
	}{
		"received first":              {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, PinnedAt: seen.AddDate(0, 0, -1), PublishedAt: &before, ReceivedAt: &before}, true},
		"pinned first":                {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, PinnedAt: before.AddDate(0, 0, -1), PublishedAt: &before, ReceivedAt: &before}, true},
		"received after it was seen":  {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, PublishedAt: &after, ReceivedAt: &after}, true},
		"seen first":                  {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, ReceivedAt: &after}, false},
		"pushed again since":          {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, ReceivedAt: &before, PushedAt: &after}, false},
		"no date of the registry":     {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen}, false},
		"no time in the date":         {facts.Release{Content: facts.ContentMatches, FirstSeenAt: seen, ReceivedAt: &time.Time{}}, false},
		"never seen":                  {facts.Release{Content: facts.ContentMatches, ReceivedAt: &before}, false},
		"the tag moved on":            {facts.Release{Content: facts.ContentMoved, FirstSeenAt: seen, ReceivedAt: &before}, false},
		"the tag moved on, seen then": {facts.Release{Content: facts.ContentMoved, FirstSeenAt: before, ReceivedAt: &before}, false},
		"gone and back since":         {facts.Release{Content: facts.ContentMatches, PublishedAt: &before, ReceivedAt: &before, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}, false},
		"gone and back before":        {facts.Release{Content: facts.ContentMatches, PublishedAt: &after, ReceivedAt: &after, Sightings: facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}}, true},
	} {
		if got := test.release.SoaksFromReceipt(); got != test.want {
			t.Errorf("%s: SoaksFromReceipt() = %t, want %t", name, got, test.want)
		}
	}
}

func TestSoaksFromReturn(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	gone := facts.Sightings{FirstSeenAt: before, ReturnedAt: seen}
	for name, test := range map[string]struct {
		release facts.Release
		want    bool
	}{
		"gone and back":             {facts.Release{Content: facts.ContentMatches, Sightings: gone}, true},
		"pinned before":             {facts.Release{Content: facts.ContentMatches, PinnedAt: before.AddDate(0, 0, -1), Sightings: gone}, true},
		"received before":           {facts.Release{Content: facts.ContentMatches, PublishedAt: &before, ReceivedAt: &before, Sightings: gone}, true},
		"the tag moved on since":    {facts.Release{Content: facts.ContentMoved, Sightings: gone}, true},
		"published since":           {facts.Release{Content: facts.ContentMatches, PublishedAt: &after, Sightings: gone}, false},
		"never missing":             {facts.Release{Content: facts.ContentMatches, Sightings: facts.Sightings{FirstSeenAt: seen}}, false},
		"other content":             {facts.Release{Content: facts.ContentDiffers, Sightings: gone}, false},
		"uploaded before":           {facts.Release{Content: facts.ContentMatches, UploadedAt: &before, Sightings: gone}, true},
		"uploaded since":            {facts.Release{Content: facts.ContentMatches, UploadedAt: &after, Sightings: gone}, false},
		"never missing, never seen": {facts.Release{Content: facts.ContentMatches}, false},
	} {
		if got := test.release.SoaksFromReturn(); got != test.want {
			t.Errorf("%s: SoaksFromReturn() = %t, want %t", name, got, test.want)
		}
	}
}

func TestOnlyAnOfficialImageIsDatedByItsRegistry(t *testing.T) {
	t.Parallel()

	const pinned = "sha256:pinned"
	for name, test := range map[string]struct {
		update facts.Update
		want   bool
	}{
		"short name":                     {facts.Update{Datasource: facts.Container, Package: "golang", NewDigest: pinned}, true},
		"with its namespace":             {facts.Update{Datasource: facts.Container, Package: "library/golang", NewDigest: pinned}, true},
		"with the registry":              {facts.Update{Datasource: facts.Container, Package: "docker.io/library/golang", NewDigest: pinned}, true},
		"in capitals":                    {facts.Update{Datasource: facts.Container, Package: "Docker.io/Library/Golang", NewDigest: pinned}, true},
		"another name of the registry":   {facts.Update{Datasource: facts.Container, Package: "index.docker.io/library/golang", NewDigest: pinned}, true},
		"the registry alone":             {facts.Update{Datasource: facts.Container, Package: "docker.io/golang", NewDigest: pinned}, true},
		"a name nobody resolves":         {facts.Update{Datasource: facts.Container, Package: "docker.com/library/golang", NewDigest: pinned}, false},
		"a publisher's repository":       {facts.Update{Datasource: facts.Container, Package: "acme/app", NewDigest: pinned}, false},
		"a publisher named like it":      {facts.Update{Datasource: facts.Container, Package: "librarian/golang", NewDigest: pinned}, false},
		"a repository named like it":     {facts.Update{Datasource: facts.Container, Package: "acme/library/golang", NewDigest: pinned}, false},
		"another registry":               {facts.Update{Datasource: facts.Container, Package: "ghcr.io/library/golang", NewDigest: pinned}, false},
		"another registry named like it": {facts.Update{Datasource: facts.Container, Package: "docker.io.example/library/golang", NewDigest: pinned}, false},
		"a registry on this machine":     {facts.Update{Datasource: facts.Container, Package: "localhost/library/golang", NewDigest: pinned}, false},
		"no digest":                      {facts.Update{Datasource: facts.Container, Package: "golang", NewVersion: "1.26.0"}, false},
		"an action":                      {facts.Update{Datasource: facts.GitHubActions, Package: "library/golang", NewDigest: pinned}, false},
		"a chart":                        {facts.Update{Datasource: facts.Helm, Package: "library/golang", Registry: "https://docker.io", NewDigest: pinned}, false},
		"a module":                       {facts.Update{Datasource: facts.Go, Package: "docker.io/library/golang", NewDigest: pinned}, false},
	} {
		if got := test.update.DatedByItsRegistry(); got != test.want {
			t.Errorf("%s: DatedByItsRegistry() = %t, want %t", name, got, test.want)
		}
	}
}

func TestSinceWhenANewerTagIsThere(t *testing.T) {
	t.Parallel()

	seen := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	before, after := seen.AddDate(0, 0, -5), seen.AddDate(0, 0, 5)
	for name, test := range map[string]struct {
		tag               facts.NewerTag
		since, bySighting time.Time
	}{
		"in the line, never missing":                {facts.NewerTag{TagDates: facts.TagDates{FirstSeenAt: seen}}, time.Time{}, time.Time{}},
		"in the line, once missing":                 {facts.NewerTag{TagDates: facts.TagDates{AbsentAt: before, FirstSeenAt: seen}}, before, before},
		"in the line, received later":               {facts.NewerTag{UploadedAt: &seen, TagDates: facts.TagDates{AbsentAt: before, FirstSeenAt: after}}, seen, before},
		"other suffix, never dated":                 {facts.NewerTag{OtherSuffix: true}, time.Time{}, time.Time{}},
		"other suffix, first seen":                  {facts.NewerTag{OtherSuffix: true, TagDates: facts.TagDates{FirstSeenAt: seen}}, seen, seen},
		"other suffix, its line listed long before": {facts.NewerTag{OtherSuffix: true, TagDates: facts.TagDates{AbsentAt: before, FirstSeenAt: seen}}, seen, seen},
		"other suffix, received before":             {facts.NewerTag{OtherSuffix: true, UploadedAt: &before, TagDates: facts.TagDates{FirstSeenAt: seen}}, before, seen},
		"other suffix, received after":              {facts.NewerTag{OtherSuffix: true, UploadedAt: &after, TagDates: facts.TagDates{FirstSeenAt: seen}}, seen, seen},
		"other suffix, received and never dated":    {facts.NewerTag{OtherSuffix: true, UploadedAt: &before}, before, time.Time{}},
	} {
		if got := test.tag.Since(); !got.Equal(test.since) {
			t.Errorf("%s: Since() = %s, want %s", name, got, test.since)
		}
		if got := test.tag.SeenSince(); !got.Equal(test.bySighting) {
			t.Errorf("%s: SeenSince() = %s, want %s", name, got, test.bySighting)
		}
	}
}
