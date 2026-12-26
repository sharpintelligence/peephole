# 0012: A replay case records what the Go services served, and its checksum log is signed for the run

- Status: Accepted
- Date: 2026-12-25

## Context

`peephole replay` runs recorded updates through the code checks of production and scores a reviewer on them. A case supplies every answer production would get from outside, and the format is strict: what is asked for and not recorded, or recorded and never asked for, is an error.

For an image, a case states facts: what the registry served for a tag, which other tags it had. For a Go module that does not work the same way. Production does not look one fact up. It repeats the version selection of the go command from the `go.mod` files on the module proxy, compares every new hash in `go.sum` with the checksum database, reads retractions from the `go.mod` file of the latest version, and searches the vulnerability database. Most of what can go wrong with a module update is in that code, so a replay that skips it shows little.

Two things have to be decided, and both are expensive to change. The first is the shape of the public case format, in which private cases are recorded and kept. The second is a statement of trust. The client of the checksum database verifies a signed log with keys that are built in, and a recorded case cannot be signed by the real database's key for a module that does not exist, nor for a state of the log at an earlier moment without recording the log itself.

## Decision

A case may have a directory `go` that holds what the three services served, each in the layout of the service:

- `go/proxy/<module path>/@v/list`, `<version>.info` and `<version>.mod`, and `go/proxy/<module path>/@latest` for a module without a tagged version, as a module proxy serves them, with the path and version escaped the same way;
- `go/sums`, the records of the checksum database, written as the lines of a `go.sum` file, with both lines of every version;
- `go/vulnerabilities/index/db.json`, `index/modules.json` and `ID/<id>.json`, as the vulnerability database serves them.

A replay runs the clients of production over these files, unchanged: the version selection and the comparison of `go.sum`, the lookup of dates, retractions and later versions, and the search for vulnerabilities. The files of the proxy and of the vulnerability database are served byte for byte. A path that is neither recorded nor listed as absent fails as a broken connection would, never as "not found", because the clients take that answer for a fact about a module, and the case is refused with the name of the path. A file or a record that nothing asks for is an error, as for every other part of a case. Under a policy without a rule for Go modules in the repository, production asks none of the services, so the directory and the entries of `releases` for modules are left alone.

What a service did not have or did not answer is written in two lists in `case.yaml`: `not_found` for paths it answered with "not found", and `no_answer` for paths it did not answer. An entry is the path the file would have in the case, such as `go/proxy/<module path>/@v/<version>.info`. The hashes of one version, which share the file `go/sums`, are `go/sums/<module path>@<version>`. The lists also cover the directory `pypi`, which holds the answers of pypi.org in the same way. A path that is recorded and listed, listed twice, or of no service is refused, and one that nothing asks for is an error like a file.

The checksum database of a replay is a log that is built in memory from `go/sums` and signed with a key that is made for that one replay. The public half of the key is the only key the client is given. The client then does everything it does in production: it verifies the signature of the tree and that each record is in it. The key exists only in memory, only in the replay package, and is never written to a case or anywhere else. `serve` builds its own client with the built-in keys and cannot reach the code that signs.

So a replay shows what peephole does with the recorded hashes. It does not show that they are the hashes the real checksum database has.

An entry of `releases` for a module holds only what peephole itself remembered, which no service says: the sightings that start the soak. Every other field is refused for a module.

## Options considered

### A. The answers of the services in their own layouts, read by the clients of production (chosen)

Pros:
- Everything that decides about a module update runs in a replay as it runs in production. A change to that code shows in the cases.
- The real go command can read the same files, so a test lets it judge whether a hand-written case describes a build that exists.
- A case is made by copying files a service serves. Nothing has to be worked out from them.
- No seam is added to production code: the clients already take the addresses, the keys and the HTTP client.

Cons:
- A case of a real update has many small files, one or more for every module in the graph.
- A case breaks when production asks for one file more than before. That is the strictness the format has everywhere, and it costs work on every such change.
- The vulnerability index of a real case has to be cut down to the modules of the case, or it is large.

### B. Facts about each update in `case.yaml`, as for images

Pros:
- A case stays one short file.
- Changes to what production asks do not break cases.

Cons:
- The version selection, the comparison with the checksum database and the reading of retractions are skipped, or need a second way into the module client that only a replay uses.
- Whoever writes the case has to work out by hand what production would conclude, which is the thing to be tested.
- The go command cannot judge such a case.

### C. A log signed with a key made for the replay (chosen)

Pros:
- The verifying client runs unchanged, and no code in production accepts an unsigned hash.
- Synthetic cases can use modules that do not exist.
- Nothing secret is stored: the key is gone when the replay ends.

Cons:
- A replay proves nothing about where the hashes in `go/sums` come from. Whoever writes a case is believed, as for what a registry served.
- The log is built with a server the library provides for tests. It fails badly when asked for more than it has, which the replay turns into a failed request.
- A log that changes or contradicts itself between two lookups cannot be shown.

### D. The real signed tree and its tiles, verified with the built-in keys

Pros:
- A replay of a real case would show that the hashes are the ones the public database signed.

Cons:
- Synthetic cases need another way, because nobody can sign for invented modules. Two ways to verify would exist side by side.
- Every case carries tiles of the log, which say nothing a person can read.
- The log as it was at an earlier moment has to be rebuilt from the one of today.

### E. An interface in the module client through which a replay supplies hashes

Pros:
- The least code in the replay.

Cons:
- Production code gets a way around the verification of the log. Whatever can reach it can make peephole believe any hash.

### F. Lists in `case.yaml` of the paths that were not found or not answered (chosen)

Pros:
- An entry is written on purpose and cannot be taken for a file somebody forgot.
- All absent answers of a case stand in one place, next to what is expected.

Cons:
- The answers of a service are in two places, its directory and the lists.

### G. A marker file beside the path that is absent

Pros:
- Everything about a service stays in its directory.

Cons:
- The layout is no longer the one of the service, and the go command reads the same directory.
- The hashes of one version have no file beside which a marker could stand.

### H. No way to record an absent answer

Pros:
- The format stays smaller.

Cons:
- What peephole does with a missing version or a silent service is shown only by the tests of the clients, not by a whole decision.

Options A, C and F were chosen. A keeps the code that decides inside the replay and lets the go command judge the cases, at the price of more files and stricter cases. C leaves the verification in place and puts the only code that signs where production cannot reach it. What it gives up, proof of where the hashes come from, a replay never had for any other source. D can be added next to `go/sums` as another directory if that proof is wanted. E was rejected because it weakens production to make a test easier. F was chosen over G because a list leaves the layouts of the services as they are, and over H because a missing version is one of the things peephole has to decide about.

## Consequences

A change of Go modules can be replayed, and the synthetic cases cover what the code checks do with one: a plain update, a soak, a module that another one raises, a new vulnerability, a hash the checksum database does not confirm, a quick replacement, a retraction, a version the module proxy does not have and a proxy that does not answer.

A case with modules depends on what production asks. When the module client or the vulnerability search asks for another file, the cases have to be extended.

`replay capture` writes these files for a real pull request. The services answer with what they have today, so it leaves out what their dates show to be later, and names in `gaps` what no date settles. Hashes from the real checksum database are verified with the built-in keys while they are recorded, and only then.

A listed absence holds for the whole replay. A service that fails once and answers the next request cannot be recorded. `replay capture` writes neither list: an answer that is missing today does not say that it was missing then, so it still stops.

A build from before the two lists refuses a case that has one, because it knows no such field. Cases without them stay as they are, so the version of the format does not change.

The patterns for private modules in `config.yaml` do not reach a replay, which reads no configuration. Only the built-in rules for private modules apply, so a case whose repository relies on such a pattern is judged differently from production.

A hash in `go/sums` is believed as written. A case that claims a hash the real database never had passes the replay, so a replayed case is no evidence about a module, only about peephole.
