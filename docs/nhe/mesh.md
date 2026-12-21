# NHE Mesh: draft-ruvalcaba-nhe-mesh-00

Module: `shi_agent/nhe/mesh.py`. Tests: `tests/test_nhe_mesh.py`. The draft text is `specs/draft-ruvalcaba-nhe-mesh-00.txt`.

The -00 draft fixes the message set and the task state machine and defers the wire format (section 5). This module implements the data model and the state machine as written, plus one documented transport binding so that two participants can exchange messages and tasks in a test.

## 1. What is implemented, section by section

**Section 2 (relationship to the architecture).** The Mesh conveys actions but grants no authority. A `Participant` cannot be built without a grant function, `authorize(actor, operation, task_id)`, and only an answer of exactly `True` counts. The function is checked by the acting participant before it acts, and again by every reader for every operation in a task chain, so a peer that skips its own check is still refused by everyone else. Peer identity comes from the identity interface: a participant is named by its identity key hash (draft-ruvalcaba-nhe-identity-00 section 3), and keys use the shared `ed25519+ml-dsa-65` suite from `common.py`.

**Section 3 (terminology) and section 4 (overview).** The message set is HEARTBEAT, SEND, CREATE, CLAIM and COMPLETE, all carried in one common envelope. Inbox retrieval is `Participant.receive()` and enumeration of open tasks is `Participant.open_tasks()`.

**Section 4.1 (messaging).**
- HEARTBEAT carries the sender identity and a sequence that increases with every heartbeat. `PresenceTable` refuses any heartbeat whose sequence does not exceed the last one seen from that sender, except a re-read of the identical announcement. Liveness is the time since the sender's last signed heartbeat, against a window the operator sets.
- SEND carries sender, recipient, message identifier and an opaque payload. Delivery is to the recipient's inbox.
- The envelope signature covers every field but the signature itself, and `verify_envelope` refuses any message whose signature does not verify, both halves, against the key of the sender it names. A key whose hash does not equal the claimed sender name never verifies.

**Section 4.2 (task lifecycle).**
- CREATE posts a task identifier, a scope, an opaque descriptor and a claim time limit.
- CLAIM moves OPEN to CLAIMED. It is atomic with at most one winner: every task is a chain of operations and the next operation can only occupy version N if version N is empty. Concurrent claimants race for the same slot, exactly one write lands, and the others re-read and observe the task as already claimed (`ClaimOutcome.won` is False and `ClaimOutcome.task.claimant` names the winner).
- COMPLETE moves CLAIMED to COMPLETED and carries an opaque result.
- A claim whose creator-specified limit has passed returns the task to OPEN, and a new CLAIM may then be appended. The stale claimant's COMPLETE is then refused.

**Section 6 (security).**
- Every message and task operation is authenticated to the acting participant; anything that cannot be verified is refused (`NHEError`).
- Replay of CLAIM or COMPLETE is detected by task-state versioning, the mechanism the draft itself suggests: each operation carries its version (its index in the chain) and `prior`, the SHA3-256 of the whole signed operation before it. A replayed operation carries a stale version and prior, so readers refuse the chain.
- Scope is enforced at CLAIM, both by the claimant and by every reader.
- A replayed SEND is refused once its identifier has been acknowledged.

**Section 7 (IANA).** `MESSAGE_TYPES` and `TASK_STATES` hold the values the future registries would start with. An unknown message type is refused.

## 2. Where the draft is silent or ambiguous, and the choice made

| Gap | Section | Choice | Why |
|---|---|---|---|
| How a participant is named | 3 | The lowercase hex identity key hash, 32 octets | identity-00 section 3 calls it "the stable identifier for the entity" |
| How a verifier gets a sender's key | 4.1, 6 | A `PeerKeys` table supplied by the caller; an unknown sender is refused | Discovery of unknown peers is out of scope (section 1), and an unverifiable message MUST be rejected |
| Envelope encoding | 5 | A JSON object in the shared canonical form (RFC 8785, restricted): `protocol`, `type`, `id`, `sender`, `recipient`, `created_at`, `body`, `sig`. Exactly these members, no others | Section 5 intends a compact binary envelope in -01; JSON in canonical form is unambiguous to sign today and maps one-to-one onto a later binary layout |
| Version marker | 5 | `protocol` is the string `nhe-mesh-00`; any other value is refused | Section 5 calls for a version in the envelope |
| What is signed | 4.1, 5 | The octets `nhe-mesh-00`, one zero octet, then the canonical form of the envelope without `sig` | The context prefix keeps a Mesh signature from being valid as any other NHE document's signature |
| Identifier sizes | 5 | Message id and task id are 16 random octets; names are 32 octets; all hex | Section 5 defers sizes; 16 random octets makes collision negligible |
| Opaque payload, descriptor, result | 4.1, 4.2 | Octet strings, carried as lowercase hex | "Opaque" means the Mesh does not interpret them; hex keeps them octets |
| Recipient for non-SEND messages | 4.1 | `null`. HEARTBEAT is an announcement; task operations go to the task's chain, not to a participant | Only SEND is described as addressed to a recipient |
| Scope format | 4.2 | Exactly one of `{"any": true}` or `{"peers": [names]}`, the list sorted and without duplicates | The draft names an "addressing scope (which peers may claim it)" without a form; sorting keeps the canonical form unique |
| Claim deadline form | 4.2 | `claim_ttl_s`: a positive integer number of seconds, measured from each CLAIM's signed time, or `null` for no expiry | "after a creator-specified deadline" could be an absolute time or a per-claim duration; a per-claim duration is the only form that keeps working after a task is reclaimed, which is the purpose the draft gives ("so that a failed claimant does not strand the work") |
| Deadline boundary | 4.2 | A claim at time t with limit L is live through t+L inclusive; it has expired at any time after | One rule used both for COMPLETE (allowed through t+L) and for re-CLAIM (allowed after t+L), so the two can never both be legal |
| Whose clock decides expiry | 4.2 | Each operation's own signed `created_at`. Readers refuse a chain whose timestamps go backwards or whose operations are dated more than `max_skew_s` (default 30 seconds) after the reader's clock | Deterministic for every reader. The future check stops a claimant from post-dating its CLAIM to stretch its deadline, which is the starvation abuse section 6 names |
| Who may COMPLETE | 4.2 | Only the current claimant | The draft says a task is "executed by at most one claimant"; a COMPLETE from anyone else would contradict that |
| Who may CLAIM | 4.2, 6 | Any participant inside the scope and holding a CLAIM grant, the creator included | Section 6 says scope SHOULD be set; section 2 says authority comes from outside the Mesh |
| How CLAIM is atomic without a coordinator | 4.2, 5 | A compare-and-set on the next version slot, provided by the transport (`append_op`) | Section 5 defers "the atomic-claim mechanism on the wire"; a conditional append is the smallest primitive that gives exactly one winner |
| Retry-safe CLAIM | 5 | Re-submitting the identical signed operation to its slot reports success; calling `claim()` again when the task is already claimed by the caller reports a win | Section 5 asks that "a lost response cannot cause a double assignment" |
| Inbox acknowledgment | 4.1, 5 | Delivery is at least once: a message stays in the inbox until the recipient calls `ack(id)`. A message that fails verification, is addressed to someone else, or repeats an acknowledged id is removed and recorded in `Participant.rejected`, never returned | Section 4.1 points to section 5 for this, and section 5 defers it |
| Heartbeat cadence and liveness window | 5 | The cadence is the caller's; the liveness window is a required parameter (`presence_window_s`) | Deferred by section 5; making it required avoids an invented default |
| Heartbeat sequence start after restart | 4.1 | The caller passes `heartbeat_seq`, the last value used. A participant that restarts at a lower value is refused by peers until it passes its old value | Section 4.1 requires a monotonic sequence and gives no reset rule |
| Which operations need authority | 2, 6 | CREATE, CLAIM and COMPLETE. HEARTBEAT and SEND need authentication only | Section 2 and section 6 speak of authority to "create or claim tasks" |
| Invalid task chains in enumeration | 4 | Left out of `open_tasks()` and recorded in `Participant.rejected` | One malicious chain must not block enumeration of the rest; it is still a refusal, not a default |

### The transport binding

`Transport` is a small interface of eight methods: `deliver`, `fetch`, `ack` for inboxes, `announce`, `announcements` for heartbeats, and `append_op`, `read_ops`, `task_ids` for tasks. Everything a transport moves is already signed, so a transport is trusted for availability only, never for integrity: a store that injects, replays or reorders operations produces a chain every reader refuses. A later layer (the private shi-mesh fork) can add its own transport or management layer behind this interface without touching the state machine.

Two bindings are provided:

- `MemoryTransport`, in process. One lock makes `append_op` atomic.
- `DirectoryTransport`, a shared directory usable by several processes on one filesystem:
  - `inbox/<recipient>/<msg_id>.json`, one file per unacknowledged message;
  - `presence/<sender>.json`, the latest heartbeat per sender;
  - `tasks/<task_id>/<version>.json`, one file per operation, never rewritten.

  Each file is written whole into `tmp/` first. Inbox and presence files are moved into place with `os.replace`. A task operation is published with `os.link`, which fails if the target exists: that hard link is the atomic claim, so two processes can never both write version N, and a reader never sees a half-written operation. Only lowercase hex names ever become path components. An unreadable inbox or presence file is turned into a placeholder that verification refuses, so it is rejected and removed rather than blocking the inbox. Network filesystems that do not honour hard-link atomicity are not supported by this binding.

## 3. Deferred or not implemented

- **The binary wire format** (section 5): envelope layout, message-type octet, identifier sizes on the wire. Waiting on -01.
- **A secure channel.** Confidentiality and peer authentication belong to the underlying transport (section 6). The directory binding offers none; it is for tests and single-host use.
- **AEAD as the binding mechanism.** Section 5 allows "a signature or AEAD"; only the signature is implemented.
- **Revocation in history.** The grant function is evaluated at read time. A grant revoked after an operation was written makes every later reader refuse that task. Whether authority should be judged at the operation's time needs the authorization document, not this one.
- **Persistence of acknowledged ids and of the heartbeat counter.** Held in memory; a caller that restarts must persist them to keep replay detection and heartbeat monotonicity across restarts.
- **Task cancellation, reassignment by the creator, and task garbage collection.** Not in the draft.
- **Routing topology and peer discovery.** Out of scope (section 1).
- **Registries** (section 7): no IANA action in -00.

## 4. Possible inconsistencies in the draft, as review input for -01

1. **Section 4.1 points to section 5 for retrieval and acknowledgment, but section 5 defers both.** The forward reference should say "to be specified in -01" or the semantics should move into section 4.1.
2. **"At most one claimant" versus expiry.** Section 3 defines a task as executed by "at most one claimant", but section 4.2 lets an expired claim return to OPEN and be claimed again, while the first claimant may still be running. Section 4.2 then narrows the guarantee to "no more than one claimant at a time". The terminology entry should carry the same "at a time" qualifier, and the draft should say whether a stale claimant's late COMPLETE is refused (this implementation refuses it).
3. **"Exactly one succeeds" versus "at most one".** Section 4.2 says concurrent claims "MUST resolve so that exactly one succeeds". If the task is no longer OPEN, or every claimant is outside the scope, none can succeed. "At most one, and exactly one if the task is OPEN and a claimant is eligible" would be precise.
4. **"Without a central coordinator" versus an atomic mutual-exclusion primitive.** The abstract promises distribution "without a central coordinator", yet mutually distrusting peers cannot agree on a single winner without some agreed point of linearization (a shared store, a consensus protocol, or the creator acting as arbiter). The draft should name which one it intends, since it determines who can censor or reorder claims.
5. **Whose clock governs expiry is unstated.** With mutually distrusting peers, a deadline measured on the claimant's clock invites post-dating and one measured on each reader's clock lets readers disagree. The draft should fix the time source.
6. **Who may COMPLETE is unstated.** The state machine shows CLAIMED to COMPLETED without saying that only the claimant may perform it.
7. **The heartbeat sequence has no reset rule.** "Monotonically increasing" across a restart requires either persisted state or a time-derived sequence; the draft should say which.
8. **Typographical.** Section 6 reads "unauther- ticated" for "unauthenticated", and the informative reference cites draft-ruvalcaba-hctp-00 while the current HCTP revision is -01.
