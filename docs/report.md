# The weekly report

`peephole report` prints what peephole decided during one week. With `report.enabled`, `peephole serve` also publishes it once a week. The report is built by code from the decision log and the poll record; no model writes it.

```sh
peephole report --config config.yaml                    # the last finished week
peephole report --config config.yaml --week 2026-W51    # a named ISO week
peephole report --config config.yaml --week current     # the week so far
```

The command only reads the database, and prints the complete report without the limits that apply to the issue. It needs the database that `peephole serve` has migrated. Weeks run from Monday 00:00 UTC up to, not including, the next Monday; the boundaries are computed in UTC and passed to the database as instants.

## Two parts

**State at the end of the week.** Every pull request that was open at the end of the week is listed once, under the outcome of its newest decision recorded before then: would have merged, held, or needs a person. Because pull requests remember when they closed, a past week shows what was open then, not what is open now. Reviews that end without a verdict, security fixes and oldest waiting are views of the same pull requests.

**Events of the week.** How many pull requests were decided and how many decisions differed from the one before for the same pull request (an approval that is logged again unchanged is not a change, and a pull request that flips back and forth counts every flip; only watched repositories count), which pull requests opened or closed, which changed outcome since the start of the week, and the merger's deployments (merged, failed or rolled back).

**Reviews that end without a verdict** lists the updates that wait for a verdict although runners [claimed their review again and again](runners.md#claims-without-a-verdict) before the end of the week.

The deployment section shows "unavailable" until a merger records its history, so that an empty list never passes for a quiet week. The security section covers image and Go module updates. What the scanner reports as fixed is information, not proof, and the section says so. An update that no scan has reported on counts as "not scanned", never as "nothing found", and updates for which something disappeared from the image or the scanner could not establish everything are counted.

The report reads only the rows and columns it needs: the newest decision of each open pull request with its reasons and the fixed advisories, never the facts of every decision.

A quiet week still produces a report, and the counts of waiting work are always in it. If the weekly report does not arrive, something broke.

Every line links to the pull request or advisory it is about and names the decision in the log (`decision 412`) that it rests on. Text that came from a pull request, a registry or a scanner is shortened and placed in a code span, so that mentions, links and HTML do nothing. In the issue a section shows at most twenty lines and counts the rest.

## Health

The first line under the title of the issue, and the first words after the week in the webhook text, say **healthy**, **not healthy** or **not known**, with the reasons. Healthy is only said when all of this holds:

- every watched repository had a successful poll within the last three poll intervals,
- at least 90 percent of the polls of the week succeeded,
- a poll succeeded in at least 97 percent of the hours of the week (counted from the first recorded poll, for a new installation), and no run of more than three hours went by without a successful poll. With a `poll_interval` above 50 minutes a poll cannot reach every hour, because the interval starts only after a round over all watched repositories, and the time of that round comes on top. The 97 percent then apply to the number of polls that fit into the week at the interval plus ten minutes, so at `1h` that is 140 of 168 hours. The ten minutes are for the whole round, not for each repository: if your rounds regularly take longer, a week without a failure can still read as not healthy, and a `poll_interval` that stays below an hour together with the round avoids that. The Health section always prints the hours and the longest gap,
- the previous week's report reached every configured output,
- an image scan worker, when one is configured, reported on every open image update, and the deployment history, when there is one, could be read.

A repository without any recorded poll, or a previous delivery that cannot be checked, makes the health "not known". Failed polls are shown as a fixed category (`rate limited`, `credentials`, `GitHub error`, `timeout`, `database`, `lease lost`, `other`) and a count. The text of the error of a failed poll is never stored or published, because it can name internal addresses; it stays in the log. An update that [keeps failing for a day](architecture.md#when-something-keeps-failing) is different: its reason quotes the error. peephole records every poll in the `poll_results` table, one row per repository, hour and outcome.

## Configuration

```yaml
report:
  enabled: true
  hour: 7
  issue:
    repository: acme/reports
    in_place: true
  webhook:
    url: https://chat.example/hooks/peephole
    token_file: /run/secrets/report-webhook-token
```

| Field | Default | Meaning |
| --- | --- | --- |
| `report.enabled` | `false` | Publish the report of each finished week. Needs an issue repository, a webhook, or both. |
| `report.hour` | `7` | Hour of Monday, UTC, from which the report of the week that just ended is published |
| `report.issue.repository` | none | `owner/name`: the report becomes an issue there, one per week unless `in_place` is set. Without it no issue is created. |
| `report.issue.in_place` | `false` | Keep one open issue there, titled `peephole weekly report`, and replace its body with each week's report instead of opening an issue per week. |
| `report.webhook.url` | none | A URL that accepts a JSON `POST`: `https`, or `http` to a Kubernetes Service by its cluster name (see below) |
| `report.webhook.token_file` | none | File with a token, sent as `Authorization: Bearer <token>`. It is read again for every request. |

The webhook receives a short summary. Redirects are not followed, so the token only goes to the URL you configured.

Plain `http` is accepted only for a Service in the same cluster, named in full in the default cluster domain: `<service>.<namespace>.svc.cluster.local`, with an optional port and path, such as `http://ntfy.notify.svc.cluster.local/peephole`. Any other host, an IP address, a short name such as `ntfy.notify` and a cluster domain other than `cluster.local` need `https`; the configuration is refused otherwise. Such a request ignores `HTTP_PROXY` and the pod's DNS search domains, and peephole connects only if every address the name resolves to is private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), such as the Service's cluster IP, and not the metadata address `fd00:ec2::254`. Public, loopback, link-local, multicast and unspecified addresses are refused, so an `ExternalName` Service that points outside the cluster does not work over `http`. Over `http` the token and the summary travel unencrypted across the cluster network, so anyone who can watch that network can read them; choose it only for a network you trust, or put the receiver behind `https`.

```json
{"text": "peephole 2026-W51: Health: healthy. At the end of the week: 1 would have merged, 1 held, 1 need a person. During the week: 3 pull requests had 4 decisions that differed from the one before, and 3 pull requests were opened, closed or changed outcome. Full report: https://github.com/acme/reports/issues/17", "week": "2026-W51", "health": "healthy", "url": "https://github.com/acme/reports/issues/17"}
```

The summary and the issue are separate outputs with their own record. The summary links to the issue whenever there is one, waits while the issue is being created or retried, and says "The issue with the full report could not be published." when the issue has failed for good. `url` is left out then, and when no issue is configured.

## Permissions and privacy

Opening or rewriting an issue needs **Issues: write**, which peephole does not need for anything else. It is requested only when `report.enabled` is set with an issue repository, and with a GitHub App only for the token of that repository. With `token_file`, one token serves every repository, so grant it yourself, preferably to a credential that is limited to the issue repository. With `token_endpoint`, peephole asks for a token per repository (`?repo=owner/name`), so the endpoint can give the issue repository a token of its own, with Issues: write and Metadata: read and nothing else, while the watched repositories keep theirs without Issues: write. This needs an issue repository that peephole does not also watch, because a repository gets one token. peephole uses only the issue endpoints with that token. Without an issue repository peephole needs no extra permission, and the webhook needs none at all.

The issue shows repository names and the titles of pull requests, so the issue repository should be at least as private as the repositories it watches.

## Once per week

Each output of a week is delivered at most once, after a restart and with several replicas. The state lives in the database's `leases` table and in the issue itself, and needs no table of its own:

1. A short lock per week and output keeps two replicas from publishing at the same time.
2. Before it creates the issue, a replica records that it started. After the issue exists, it records that the week is done, for a year. That record is written even while peephole shuts down.
3. A replica that finds the week done sends nothing. One that finds an earlier start without a done record, because the process died between creating the issue and noting it, first looks through the repository's issues for the week's title and marker, and does not create another if it finds one.
4. Creating the issue is safe to repeat, because an earlier one is found by its title and marker. After a failure it is retried every hour for as long as the week is within the catch-up window, whatever the cause: an outage, a rate limit, a missing permission that gets fixed. After six real failures the summary goes out without waiting, and says that the issue could not be published.
5. A webhook send can be a duplicate, so it is limited: thirty minutes between attempts and six attempts at most, counted only when a request is really about to be sent. A report that could not be built, a failed read of the database, a token file that is missing, empty or has a line break or another control character inside the token, or a stopping process never use up an attempt; with an unusable token file the send is tried again every thirty minutes, and works once the file holds a usable token. Each failed attempt is logged at warn level (`report attempt failed`) with the week, target, the attempt number (webhook only) and the cause, such as a DNS failure, a refused connection, a TLS error or the HTTP status. The log never holds the webhook URL's query or the token; after the last attempt `report given up on` follows once at error level, and that week is not sent to the webhook again.

With `in_place`, there is one open issue for all weeks instead. peephole looks through the open issues of the repository, oldest first, for one titled `peephole weekly report` whose body starts with a report marker, and replaces its title and body. If there is none, it opens one, which you can pin. One lock per repository keeps replicas that publish different weeks from writing the issue at the same time. Replacing a body is safe to repeat, so a crash before the done record only rewrites the same text. A week older than the one the issue shows does not replace it: a late catch-up leaves the newer report standing, and its summary links to it. A marker that names a week that has not ended yet, or no week at all, is not trusted and is replaced. Closing the issue makes peephole open a new one the next week. The history of earlier weeks is in the issue's edit history and from `peephole report --week`.

A week that was missed, because peephole was down or an output failed, is caught up at the next start or tick, oldest first, for up to three earlier weeks. No week is reported that ended before the first recorded poll, so a new installation does not open an issue for a week in which it was not running. A week that could not be delivered is named in the next report's health. A webhook cannot be asked whether it received a message, so a crash between its answer and the done record can send that summary once more.

The marker is an HTML comment at the top of the issue body. Anyone who can open issues in that repository could write the same marker, so keep issue creation there limited to people you trust.

## Example

The week of 2026-W51, as the issue shows it:

````markdown
<!-- peephole-report:2026-W51 -->
# peephole weekly report 2026-W51

Health: healthy.

From 2026-12-14 00:00 to 2026-12-20 23:59 UTC. Generated 2026-12-21 07:00 UTC. peephole runs in shadow mode: it decides and reports, and merges nothing.

At the end of the week: 1 would have merged, 1 held, 1 need a person. During the week: 3 pull requests had 4 decisions that differed from the one before, and 3 pull requests were opened, closed or changed outcome.

# State at the end of the week

Every open pull request is listed once, under the outcome of its newest decision.

## Would have merged (1)

- [`acme/shop#44`](https://github.com/acme/shop/pull/44) `Update registry.example/web to v1.4.3` (decision 444)

## Held, and why (1)

- [`acme/shop#43`](https://github.com/acme/shop/pull/43) `Update postgres to v17.7`. Why: soaking: `soaked 2d of 7d` (decision 443)

## Needs a person (1)

- [`acme/shop#38`](https://github.com/acme/shop/pull/38) `Update deploy tooling`. Why: unexpected-change: `deploy/web.yaml: line 12 changed` (decision 438)

## Reviews that end without a verdict (0)

No review keeps ending without a verdict.

## Security fixes the scanner reports (1)

- [`GHSA-xxxx-yyyy-zzzz`](https://github.com/advisories/GHSA-xxxx-yyyy-zzzz) (high) in `libexample`, reported as fixed by [`acme/shop#44`](https://github.com/acme/shop/pull/44), would merge (decision 444)

What the scanner reports as fixed is information, not proof.

## Oldest waiting (3)

- [`acme/shop#38`](https://github.com/acme/shop/pull/38) `Update deploy tooling`: waiting 18 days, needs a person (decision 438)
- [`acme/shop#44`](https://github.com/acme/shop/pull/44) `Update registry.example/web to v1.4.3`: waiting 12 days, would merge (decision 444)
- [`acme/shop#43`](https://github.com/acme/shop/pull/43) `Update postgres to v17.7`: waiting 4 days, hold (decision 443)

# Events of the week

## What changed (3)

- [`acme/shop#44`](https://github.com/acme/shop/pull/44) `Update registry.example/web to v1.4.3`: was hold, now would merge (decision 444)
- [`acme/shop#43`](https://github.com/acme/shop/pull/43) `Update postgres to v17.7`: opened, now hold (decision 443)
- [`acme/shop#40`](https://github.com/acme/shop/pull/40) `Update cache to v2`: closed, last decision: hold (decision 440)

## Merged, failed or rolled back

Unavailable: nothing records deployments yet, so this section cannot say what was merged.

## Health

- [`acme/shop`](https://github.com/acme/shop): last successful poll 2026-12-21 06:59 UTC, 2010 polls succeeded, a successful poll in 168 of 168 hours, longest gap 0 hours, failed: `GitHub error` 2

Repositories covered: 1. The numbers come from the poll record in peephole's database. Failures are counted by category; the log has the details.
````

The summary that goes to the webhook:

> peephole 2026-W51: Health: healthy. At the end of the week: 1 would have merged, 1 held, 1 need a person. During the week: 3 pull requests had 4 decisions that differed from the one before, and 3 pull requests were opened, closed or changed outcome. Full report: https://github.com/acme/reports/issues/17
