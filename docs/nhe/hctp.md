# HCTP in shi-agent (draft-ruvalcaba-hctp-01)

`shi_agent/nhe/hctp.py` implements the Hash-Chain Context Transfer Protocol as specified in
draft-ruvalcaba-hctp-01 (26 November 2026, the copy in `specs/`). It was written from the draft text
alone, as an independent second implementation: no other HCTP implementation was read. Tests are in
`tests/test_nhe_hctp.py`. Section numbers below are the draft's.

The library is pure. It opens no sockets, reads no clock and starts no threads. The caller owns the
transport, the scope instance and the retransmit timer, and feeds packets in and out as octets.

## 1. What is implemented, section by section

**Section 3.1, context blocks.** `Block(seq, role, content_hash, summary)` validates on construction:
seq is an integer in 0 to 2^32 - 1 (a bool or a float is refused), role is well-formed UTF-8 of 1 to
MAX_ROLE_LEN octets, content_hash is exactly 64 lowercase hexadecimal digits, summary is well-formed
UTF-8 of at most MAX_SUMMARY_LEN code points (a character outside the BMP counts once). An unpaired
surrogate is refused in role, summary and raw text. `make_block` and `content_hash_of` hash the UTF-8
of the raw text with no Unicode normalization. `canonical_block` is the RFC 8785 serialization, using
the shared `common.jcs`, which already does exactly what a block needs (see section 2, choice 1).
`canonical_array` is the bracketed, comma-joined array with no whitespace.

**Section 3.2 and Section 4, rolling root.** `GENESIS_ROOT` is SHA256("hctp-genesis-v1").
`fold(R, B)` is SHA256(R || SHA256(canonical(B))). `root_over` folds a list in order.

**Section 5, wire format.** `encode_sync` builds a SYNC (version, ptype 0x53, seq of the last block,
static_root, dynamic_len, one zlib stream with no preset dictionary, combined_hash).
`parse_sync_frame` is the framing and version check: version 0x01, ptype 0x53, dynamic_len compared
with the local bound before dynamic_data is touched, and the unit exactly 74 + dynamic_len octets.
`sync_length_from_prefix` serves a stream reader that has read only the 42-octet prefix (Section 10).
`encode_ack` and `parse_ack` handle the 38-octet ACK.

**Section 6.1, per-role state.** `Receiver` holds local_root, last_seen_seq, last_block_seq,
has_seen and ack_cache, the last being one fixed-size entry: the ACK octets, the pre-fold root and
SHA-256 of the received SYNC octets. `Sender` holds static_root, the dynamic window, the queue,
next_seq, pending_seq, last_acked_seq (None until the first ACK, never a numeric sentinel), the
retained SYNC octets, a timer flag and a retransmit counter. The sender holds no cached ACK.

**Section 6.2, sending.** `Sender.originate` assigns next_seq at origination. While the window is
frozen the new block goes to the queue with its seq already assigned. `next_sync` freezes the window
and emits the SYNC for its first part, refusing if a SYNC is outstanding. The static root is not
advanced at send time. A window that does not fit the baselines is divided into consecutive parts,
each sent over the root left by the previous ACK, with at most one part outstanding. The window
stays frozen until the ACK of the last part; only then is the queue promoted.

**Section 6.3, receiving.** `Receiver.receive` applies the seven steps in the stated order and
reports which step decided: 1 framing and version, 2 integrity, 3 replay, 4 duplicate (resend the
cached ACK only if SHA-256 of the received octets equals the cached digest, otherwise silence),
5 alignment (the only fatal step), 6 ingest validation, 7 accept. Ingest validation checks one
complete zlib stream with FDICT clear and nothing after it, aborts inflation past the accepted bound,
parses the JSON with duplicate members, non-integer numbers and non-JSON constants refused, validates
every block, re-encodes the blocks canonically and rejects octets that differ, enforces the block
bound, contiguous ascending seq from last_block_seq + 1 (or 0), and P.seq equal to the last block.
Every rejection leaves state untouched and sends nothing. The fold uses canonical(B), not the
received octets. A receiver's bounds may be raised above the baselines but never set below them.

**Section 6.4, ACKs.** `Sender.on_ack` discards an ACK whose seq is not pending_seq or is not above
a defined last_acked_seq, computes a candidate root over exactly the outstanding part without
touching state, ends the session at once on a mismatch, and otherwise commits, removes the part,
sets last_acked_seq, clears pending_seq, stops the timer, and either promotes the queue (last part)
or returns the SYNC for the next part.

**Section 6.5, retransmission.** `Sender.on_timeout` returns the retained SYNC octet for octet. When
the bounded count is exhausted it discards all sender state and raises `HCTPTransportFailure`.

**Section 6.6, errors.** A static-root mismatch at either role discards all state and raises
`HCTPFatal`; the object is then ended and every later call raises `HCTPSessionEnded`. A new session
is a new object, which starts from the fixed genesis root. A sender that would need a seq above
2^32 - 1 ends the session.

**Section 7, bidirectional sessions.** `Endpoint(originates, receives)` holds a Sender for the chain
it originates and a Receiver for the chain the peer originates. Every unit passed to
`Endpoint.receive` arrived on the channel from the peer, so its chain follows from direction alone:
a SYNC there belongs to the peer's chain, an ACK there to this endpoint's chain. The role member is
never read for routing. Each chain numbers from 0. A fatal error or transport failure on either
chain ends the whole session and discards the state of both chains.

**Section 8, verifiable summaries.** `verify_content(block, raw_text)` recomputes content_hash.

**Section 9, constants.** Every named constant is a module constant, and a test extracts each value
from the Section 9 text of the draft and compares.

**Appendix A.** The tests extract every value of A.1 to A.4 from the draft text by code (checking
each declared octet count) and reproduce all of them: the genesis root, the three ASCII canonical
encodings and roots, the non-ASCII block and its root (and that the ASCII-escaped form is rejected
and gives a different root), the uncompressed SYNC content, the 320-octet SYNC (accepted, answered
with exactly the 38-octet ACK of A.4), and the ACK completing our own sender's exchange.

## 2. Where the draft is silent or ambiguous, and the choice made

1. **Canonical encoder (3.1).** The shared `common.jcs` serializes strings with Python's json
   encoder with `ensure_ascii=False`, which escapes exactly the quotation mark, the reverse solidus
   and U+0000 to U+001F, uses the short forms for U+0008, 0009, 000A, 000C, 000D and lowercase
   `\u00xx` for the rest, and leaves `<`, `>`, `&`, U+2028, U+2029 and U+007F raw. That is the -01
   rule, so no local encoder was needed. A test checks this against an escape table written out
   independently of the json module. Unpaired surrogates are refused before encoding.
2. **The dynamic_len bound (Section 9, 11, 6.3 step 1).** The receiver bounds dynamic_len by its
   accepted decompressed bound, following Section 11 ("against the same accepted bound"), since
   Section 9 leaves the value local.
3. **The sender's dynamic_len (6.2, 9).** Because a receiver may bound dynamic_len by its
   decompressed bound, which a sender only knows to be at least 65536, the sender also keeps
   dynamic_len within 65536 when choosing a part. Within today's baselines this check never binds in
   practice, but it closes the gap described in section 4, item 2, rather than relying on it.
4. **Part selection (6.2).** The sender takes the longest prefix of the remaining frozen window that
   fits its limits (block count, decompressed octets, dynamic_len, and an optional whole-SYNC cap for
   the channel). The draft allows any parts within the baselines.
5. **Compression level (5.1).** The sender compresses at zlib level 9. Any level conforms; receivers
   only check combined_hash over the octets received.
6. **Block bound timing (6.3 step 6, Section 11).** Inflation is aborted once output passes the
   decompressed bound; the block count is checked after parsing that bounded output. Counting blocks
   inside a partial stream would need a streaming JSON parser and bounds nothing further.
7. **ACK framing at the sender (6.4, 5.2).** Section 6.4 has no framing step. A unit that is not
   exactly 38 octets with version 0x01 and ptype 0x41 is discarded without state change, by analogy
   with step 1 of Section 6.3.
8. **Routing on an endpoint (7, 10).** The direction is the channel from the peer; within it, the
   packet type decides between the peer's chain (SYNC) and this endpoint's chain (ACK). A unit that
   belongs to no chain the endpoint holds is discarded.
9. **What "fatal" looks like to the caller (6.6).** State is discarded first, then `HCTPFatal` is
   raised, so a caller cannot keep using a diverged chain by ignoring a return value.
10. **next_sync while a SYNC is outstanding (6.2).** Refused with an error, since at most one part may
    be outstanding. With an empty window it returns None, since an empty SYNC is prohibited.
11. **Retransmit timer and count (6.1, 6.5).** The draft fixes neither. The caller runs the timer and
    calls `on_timeout`; the default bound is 5 retransmissions, configurable.
12. **Seq exhaustion (6.6).** A block with seq 2^32 - 1 may still be originated and sent; the session
    ends when a further block is originated, which is the point at which a larger seq would be needed.
13. **Configuration may only narrow.** Sender limits cannot exceed the baselines, receiver bounds
    cannot fall below them, and a whole-SYNC cap must exceed the 74-octet fixed overhead.

## 3. Deferred or not implemented

- **Scope instance and transport (Section 10).** Binding a session to a connection or an enclosing
  session, the per-direction channels, HTTP and WebSocket mappings, and session freshness are the
  caller's, as the draft assigns them to the layer beneath. Only the 42-octet prefix helper is given
  for stream framing.
- **Timers.** The library has no clock; the caller decides when the retransmit timer fires.
- **Deterministic summarization and equivalence predicates (Section 8).** Out of scope in the draft;
  summaries are treated as unverified assertions, and only the content_hash check is provided.
- **Abandoning an outstanding SYNC** other than through retransmit exhaustion. The draft never says
  when or how one is abandoned, and its two statements about the queue on abandonment conflict
  (section 4, item 1). Exhaustion ends the session, which settles the queue either way.
- **IANA and media type (Section 12).** Nothing to implement.
- **vectors-01.json.** Appendix A names a complete vector file with a SHA-256 digest. As of
  2026-12-21 the saluca-labs/hctp repository's `test-vectors` directory holds `vectors-00.json`, the
  `rfc8785-237` package (written against -00 under the -01 string rule) and a generator, but no
  `vectors-01.json`, so the 21 rejection contents it describes could not be checked. The tests cover
  equivalent cases built from the draft's rules.

## 4. Places where the draft text seems inconsistent (review input)

1. **The queue on abandonment.** Section 6.1 says the queue "is discarded when the outstanding SYNC
   is abandoned"; Section 6.2 says queued blocks are "admitted to the window only after the ACK ...
   is accepted or the outstanding SYNC is abandoned". Both cannot hold. "Abandoned" is also never
   defined as an event; the only defined end of an outstanding SYNC without an ACK is retransmit
   exhaustion, after which Section 6.5 discards all state anyway.
2. **The dynamic_len bound and the sender.** Section 9 says no constant bounds dynamic_len and the
   bound is local; Section 11 says it is bounded against the same accepted bound as decompressed
   output. Under the second reading a baseline receiver rejects dynamic_len above 65536, yet nothing
   requires a sender to keep dynamic_len that small. Today the gap is latent rather than live: the
   64-block baseline together with MAX_ROLE_LEN and MAX_SUMMARY_LEN keeps a part far below it
   (measured here: 64 blocks of maximal-entropy non-BMP text give 42231 octets that compress to
   31059; 64 blocks of maximal-length escaped control characters give 78071 octets that compress to
   14556). It would surface if the block baseline were raised or peers could signal larger limits, an
   open question in Appendix B, because zlib expands incompressible input slightly. Suggest either a
   sender rule on dynamic_len or a receiver bound of at least the decompressed baseline plus zlib's
   worst-case expansion, and one consistent statement in Sections 9 and 11.
3. **The sender's cached ACK.** Appendix B ("Sender procedure") says the sender discards "the queued
   blocks and the cached ACK"; Sections 6.1 and 6.5 say the sender holds no cached ACK.
4. **An empty or malformed SYNC can be fatal.** dynamic_len zero passes step 1 and is first refused at
   step 6, after alignment at step 5. A zero-length or garbage SYNC with a wrong static_root therefore
   tears the session down instead of being silently discarded. This follows the stated order and may
   be intended (Section 11 discusses the teardown oracle), but a reader may expect the "MUST NOT emit"
   rule of Section 5.1 to be enforced at framing.
5. **Redundant ACK condition.** In Section 6.4 step 1 the second condition (A.seq at or below a
   defined last_acked_seq) can never fire when the first passes, since pending_seq is always above
   last_acked_seq. Harmless, but it reads as if it covered a separate case.
6. **Small editorial points.** Appendix B cites "(Section 6 and Section 6)"; several Appendix B
   bullets cite "Section 3" or "Section 6" where a subsection is meant; the offset ruler above the
   packet diagrams of Section 5 does not match octet offsets; and draft-ruvalcaba-nhe-arch-00 still
   cites draft-ruvalcaba-hctp-00.

## 5. Agreement with the published vectors

Checked read-only against `saluca-labs/hctp/test-vectors` on 2026-12-21 (no -01 vector file is
published there). `vectors-00.json`: genesis root, both sequences, every canonical form and root,
and the ASCII-escaped root of the non-ASCII sequence differing and being rejected, all agree. The
`rfc8785-237` package, files 01, 02, 03 and 05 (fold, encoding, number lexemes, packets and frames,
summaries): 305 checks agree. Two cases differ only because -01 is stricter than -00: fold-15 uses
an empty role, which -01 forbids (the fold arithmetic agrees), and summary-11 uses an uppercase
content_hash, which -01 makes invalid, where that package expects "mismatch" (both give no match).
Files 04 (state machine) and 06 (readings) were not run: they encode -00 readings that -01 changed
(limits of 1 MiB and 1024 blocks, replay before integrity, state kept after transport failure, and a
turn-token strategy -01 removed).
