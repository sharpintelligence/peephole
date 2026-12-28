# 0016: The proof of a forked checksum log is kept, and a saved head is set aside by command

- Status: Accepted
- Date: 2026-12-28

## Context

peephole accepts the hash of a Go module only if the public checksum database has it in its signed log. For each of the two keys it saves the newest signed tree it has seen, the head, and every later answer must continue it. The saved head is a trust anchor: without it, whoever answers in place of the database can show a log of their own.

If the log has another history, the client library of the go command can prove it, but only in a process that still remembers parts of the earlier log. A process that started later, another replica, or one that dropped those parts to save memory failed with an unclear error before any two trees were compared. Updates were held, but nothing was logged that an alert could find, the proof was in the log of one process at most, and that process forgot it at its next start. If the database then served the first log again, updates went on as if nothing had happened.

The way out was SQL that an operator copied from the documentation, against the row that is both the anchor and the evidence.

Two things constrain the answer. What the database signs can be held against it, while an unsigned wrong answer can come from any cache or proxy on the way. And the names of a command and the stored rows are public once released.

## Decision

The saved head is never replaced or set aside by peephole itself.

**A proof is stored and holds.** When the log of a key has another history, the proof is stored in the table `checksum_log_forks`, the first one for each key: both signed trees, and the hashes that show that one does not continue the other. A process whose client library cannot give the proof derives it by comparison. It opens the saved head and the tree served now with the key, computes from hashes that are checked against the served tree what that tree has at the saved size, and stores a proof only if that differs from the saved hash and the consistency proof passes the check of the same library. Every process reads the stored proof before it asks the database anything. While there is one, every Go update is held on every replica, also if the database serves the first log again.

**A marker is stored and holds too.** If the database answers every request but its hashes for the saved head do not belong to it, and no proof can be made, a marker is stored, the first one for each key. It has the saved head, the served tree if the key signed it, and fixed words, but nothing that was not signed. Every process reads it and holds every Go update as with a proof, also once the database serves the saved head again. Unlike with a proof, the database is still asked, so that a proof can follow.

**A request that fails establishes nothing.** The update is held and nothing is stored.

**A person sets a key aside with a command.** `peephole checksum-log show` prints the saved heads, proofs and markers. `peephole checksum-log set-aside <key>` takes one key, written as `show` prints it, and renames its head, proof and marker together to `<key> set aside <time>`. It deletes nothing. The next tree of the database is then trusted as the first one was. There is no other way to end the hold of a proof or a marker.

## Options considered

### A. Only log the proof, in the process that has it

Pros:
- No table, no command, and no request more than the lookup needs.

Cons:
- An alert misses the fork on every replica but one, and after each restart.
- The proof is lost with the log of that process.
- A database that returns to its first log is believed again.

### B. Recognise a fork by the error text of the client library

Pros:
- Little code, and it works in every process.

Cons:
- Reads meaning into the wording of another project, which can change with any update of it.
- The same text appears for a broken cache and for a fork, so it proves nothing.

### C. Store only a marker in a process without the earlier log

Pros:
- Simpler than deriving a proof.

Cons:
- After a restart, which is when most forks would be met, there is nothing that could be shown to anyone else.
- Deciding when to write a marker needs most of the same comparison.

### D. Derive the proof by comparing the signed trees, and let only a proof hold

Pros:
- Every process can give the proof, and it is the text the go command itself prints.
- It rests on two signatures and a check of the library, so nobody without the key can cause the lasting hold.
- A mistake in the comparison can only hold.

Cons:
- A failed lookup costs a few more requests.
- A served tree smaller than the saved one gives no proof, so that case has a marker at most.
- A marker does not keep updates held once the database answers correctly again.

### E. Derive the proof as in D, and let a marker hold like a proof (chosen)

Pros:
- One rule for both kinds, and no fork without a proof is forgotten.
- A replica that does not meet the inconsistency itself holds and logs it as well.

Cons:
- One wrong answer of a cache holds every Go update until a person acts, and the only way out is to set the trust anchor aside. Operators could learn to do that as routine, and it is the one step that gives up security.

### F. Replace the saved head automatically, after a time or once both keys agree

Pros:
- No hold needs a person.

Cons:
- An attacker who controls the answers only has to wait.
- Both keys sign the same tree of the same operator, so their agreement says nothing about a fork.

### G. Keep the SQL in the documentation, or set all keys aside with one command

Pros:
- SQL needs no code, and one command for all keys saves a step.

Cons:
- Hand-written SQL can delete the evidence or miss a table.
- Resetting both anchors would be the easiest thing to do, also when only one key is affected.

Option E was chosen, with a command that takes one key. A stored record makes the inconsistency visible and lasting on every replica. peephole cannot tell a broken cache from a log whose fork it cannot prove, so a person decides, although a network fault can then force a reset of the anchor. The documentation asks for the cause first. The extra requests occur only after a failure, or while a marker holds.

## Consequences

An alert on one message works on every replica and after a restart, and the proof can be handed to others long after the database has stopped serving it.

A key that signed two histories holds every Go update until a person acts, even if the cause was a database restored from another installation. So does a marker, even if the cause was a cache that has been repaired. That is meant to be noticed.

After a key is set aside, the next answer is trusted without anything to compare it with. The command cannot tell whether the cause is known, and it does not check that the replicas are stopped; the documentation asks for both. A proof or marker is not stored for a key without a saved head, so a replica that found one just before does not bring the hold back. A replica that keeps running can still save the old head again from its memory, and then the updates are held again.

A shorter rewritten log can look like an outage: if the database says that a part of the saved log is missing, nothing is stored and updates are only held. Only the first marker of a key is kept, so a later one with another cause is in the log of the process alone.

The table, the names in it and the command are part of what an installation relies on. A build that does not know the table stops when it meets the migration, so it cannot ignore a proof or a marker.
