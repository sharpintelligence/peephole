# The weekly report

`peephole report` prints what peephole decided during one week. With `report.enabled`, `peephole serve` also publishes it once a week. The report is built by code from the decision log; no model writes it.

```sh
peephole report --config config.yaml                    # the last finished week
peephole report --config config.yaml --week 2026-W51    # a named ISO week
peephole report --config config.yaml --week current     # the week so far
```

The command only reads the database. It needs the database that `peephole serve` has migrated. Weeks run from Monday 00:00 UTC to the next Monday.

## What it says

| Section | Contents |
| --- | --- |
| Would have merged | Pull requests whose newest decision during the week was `merge`. While peephole runs in shadow mode, nothing is merged. |
| Held, and why | Open pull requests whose newest decision is `hold`, with the first reasons |
| Needs a person | Open pull requests whose newest decision is `needs-person`, with the first reasons |
| Security fixes | Advisories that an update fixed, from the scan stored with the decision |
| Oldest waiting | The ten open pull requests peephole has known longest |
| What changed since last week | Pull requests opened or closed during the week, and those whose outcome differs from a week ago |
| Merged, failed or rolled back | The merger's deployment history. It shows "unavailable" until a merger records deployments, so that an empty list never passes for a quiet week. |
| Health | Per repository: last successful poll, polls that succeeded and failed during the week, the last error |

A quiet week still produces a report. If the weekly report does not arrive, something broke.

Health is marked as a problem when no poll has ever succeeded, when the last success is older than three poll intervals, or when no poll succeeded during the week. peephole records every poll in the `poll_results` table, one row per repository and hour.

Every line links to the pull request or advisory it is about and names the decision in the log (`decision 412`) that it rests on. Text that came from a pull request, a registry or a scanner is shortened and placed in a code span, so that mentions, links and HTML do nothing. A section shows at most twenty lines and counts the rest.

## Configuration

```yaml
report:
  enabled: true
  hour: 7
  issue:
    repository: acme/reports
  webhook:
    url: https://chat.example/hooks/peephole
    token_file: /run/secrets/report-webhook-token
```

| Field | Default | Meaning |
| --- | --- | --- |
| `report.enabled` | `false` | Publish the report of each finished week. Needs an issue repository, a webhook, or both. |
| `report.hour` | `7` | Hour of Monday, UTC, from which the report of the week that just ended is published. A peephole that was down then publishes when it starts. |
| `report.issue.repository` | none | `owner/name`: one issue per week is opened there. Without it no issue is created. |
| `report.webhook.url` | none | An `https` URL that accepts a JSON `POST` |
| `report.webhook.token_file` | none | File with a token, sent as `Authorization: Bearer <token>`. It is read again for every request. |

The webhook receives a short summary. Redirects are not followed, so the token only goes to the URL you configured.

```json
{"text": "peephole 2026-W51: healthy, 2 would have merged, 1 held, 1 need a person, 1 security fixes, 3 decisions recorded. Full report: https://github.com/acme/reports/issues/17", "week": "2026-W51", "healthy": true, "url": "https://github.com/acme/reports/issues/17"}
```

`url` is left out when no issue was created.

## Permissions

Opening an issue needs **Issues: write**, which peephole does not need for anything else. It is requested only when `report.enabled` is set with an issue repository, and with a GitHub App only for the token of that repository. With `token_file` or `token_endpoint`, grant it yourself, preferably to a credential that is limited to the issue repository. Without an issue repository peephole needs no extra permission, and the webhook needs none at all.

## Once per week

A week is published at most once per output, after a restart and with several replicas. The state lives in the database's `leases` table and in the issue itself, and needs no table of its own:

1. A short lease per week and output keeps two replicas from publishing at the same time.
2. Before it creates the issue, a replica records that it started. After the issue exists, it records that the week is done, for a year.
3. A replica that finds the week done sends nothing. One that finds an earlier start without a done record, because the process died between creating the issue and noting it, first looks through the repository's issues for the week's title and marker, and does not create another if it finds one.

A failing output is retried every ten minutes until it works, and does not hold up the other. A webhook cannot be asked whether it received a message, so a crash between its answer and the done record can send that summary once more.

The marker is an HTML comment at the top of the issue body. Anyone who can open issues in that repository could write the same marker, so keep issue creation there limited to people you trust.

## Example

The week of 2026-W51, as the issue shows it:

````markdown
<!-- peephole-report:2026-W51 -->
# peephole weekly report 2026-W51

From 2026-12-14 00:00 to 2026-12-20 23:59 UTC. Generated 2026-12-21 07:00 UTC. peephole runs in shadow mode: it decides and reports, and merges nothing.

Healthy. 2 would have merged, 1 held, 1 need a person, 1 security fixes, 3 decisions recorded.

## Would have merged (2)

- [`acme/shop#41`](https://github.com/acme/shop/pull/41) `Update registry.example/web to v1.4.3`: `registry.example/web 1.4.2 to 1.4.3` (decision 412)
- [`acme/shop#44`](https://github.com/acme/shop/pull/44) `Update libexample to v2.0.2`: `libexample 2.0.1 to 2.0.2` (decision 418)

## Held, and why (1)

- [`acme/shop#43`](https://github.com/acme/shop/pull/43) `Update postgres to v17.7`: `postgres 17.6 to 17.7`. Why: soaking: `soaked 2d of 7d` (decision 415)

## Needs a person (1)

- [`acme/shop#38`](https://github.com/acme/shop/pull/38) `Update deploy tooling`. Why: unexpected-change: `deploy/web.yaml: line 12 changed` (decision 399)

## Security fixes (1)

- [`GHSA-xxxx-yyyy-zzzz`](https://github.com/advisories/GHSA-xxxx-yyyy-zzzz) (high) in `libexample` fixed by [`acme/shop#44`](https://github.com/acme/shop/pull/44), would merge (decision 418)

## Oldest waiting (4)

- [`acme/shop#38`](https://github.com/acme/shop/pull/38) `Update deploy tooling`: waiting 18 days, needs a person (decision 399)
- [`acme/shop#41`](https://github.com/acme/shop/pull/41) `Update registry.example/web to v1.4.3`: waiting 12 days, would merge (decision 412)
- [`acme/shop#43`](https://github.com/acme/shop/pull/43) `Update postgres to v17.7`: waiting 4 days, hold (decision 415)
- [`acme/shop#44`](https://github.com/acme/shop/pull/44) `Update libexample to v2.0.2`: waiting 3 days, would merge (decision 418)

## What changed since last week (3)

- [`acme/shop#41`](https://github.com/acme/shop/pull/41) `Update registry.example/web to v1.4.3`: was hold, now would merge (decision 412)
- [`acme/shop#43`](https://github.com/acme/shop/pull/43) `Update postgres to v17.7`: opened, now hold (decision 415)
- [`acme/shop#44`](https://github.com/acme/shop/pull/44) `Update libexample to v2.0.2`: opened, now would merge (decision 418)

## Merged, failed or rolled back

Unavailable: nothing records deployments yet, so this section cannot say what was merged.

## Health

- [`acme/shop`](https://github.com/acme/shop): last successful poll 2026-12-21 06:59 UTC, 2010 polls succeeded and 2 failed this week, the last error was `GitHub answered 502: Bad Gateway`

Repositories covered: 1. The numbers come from the poll record in peephole's database.
````

The summary that goes to the webhook:

> peephole 2026-W51: healthy, 2 would have merged, 1 held, 1 need a person, 1 security fixes, 3 decisions recorded. Full report: https://github.com/acme/reports/issues/17
