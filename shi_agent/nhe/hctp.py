# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/hctp.py - the Hash-Chain Context Transfer Protocol, draft-ruvalcaba-hctp-01.

An independent implementation written from the text of draft-ruvalcaba-hctp-01 (26 November 2026)
alone. Section numbers below are the draft's. Every choice made where the draft is silent is listed
in docs/nhe/hctp.md.

Pieces:
  * Block, make_block, canonical_block, canonical_array  (Section 3.1)
  * GENESIS_ROOT, fold, root_over                         (Section 4)
  * encode_sync, parse_sync_frame, encode_ack, parse_ack  (Section 5, Section 10)
  * Receiver: the ordered SYNC checks of Section 6.3, with the ack_cache of Section 6.1
  * Sender: frozen window, queue, sequential parts, ACK handling and retransmission (6.2, 6.4, 6.5)
  * Endpoint: one-way or bidirectional sessions with per-direction chains (Section 7, Section 6.6)

The library is pure: no network, no clock, no threads. The caller owns the transport and the timer.
"""
from __future__ import annotations

import hashlib
import json
import struct
import zlib
from dataclasses import dataclass

from .common import NHEError, jcs

# --------------------------------------------------------------------------- Section 9 constants

PROTO_VERSION = 0x01
PTYPE_SYNC = 0x53
PTYPE_ACK = 0x41
GENESIS_SEED = b"hctp-genesis-v1"
MAX_SUMMARY_LEN = 120
MAX_ROLE_LEN = 64
MAX_BLOCKS_PER_SYNC_BASE = 64
MAX_DECOMPRESSED_LEN_BASE = 65536
SYNC_FIXED_OVERHEAD = 74
SYNC_HEADER_PREFIX = 42
ACK_SIZE = 38
SEQ_MAX = 2**32 - 1

_HEXLOWER = frozenset("0123456789abcdef")
_MEMBERS = ("content_hash", "role", "seq", "summary")


class HCTPFatal(NHEError):
    """A fatal session error (Section 6.6): a static-root mismatch. The session has ended."""


class HCTPTransportFailure(NHEError):
    """The bounded retransmit count was exhausted (Section 6.5). The session has ended."""


class HCTPSessionEnded(NHEError):
    """An operation on a session whose state has been discarded (Section 6.6)."""


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


GENESIS_ROOT = _sha256(GENESIS_SEED)          # Section 4: root_0 = SHA256(GENESIS_SEED)


# --------------------------------------------------------------------------- Section 3.1 blocks

def _well_formed_utf8(s: str, what: str) -> bytes:
    try:
        return s.encode("utf-8")              # strict: an unpaired surrogate raises
    except UnicodeEncodeError:
        raise NHEError(f"{what}: not well-formed UTF-8 (unpaired surrogate)") from None


@dataclass(frozen=True)
class Block:
    """A context block (Section 3.1). Construction validates every rule of Section 3.1 and 9."""
    seq: int
    role: str
    content_hash: str
    summary: str

    def __post_init__(self):
        if type(self.seq) is not int or not 0 <= self.seq <= SEQ_MAX:
            raise NHEError(f"seq {self.seq!r}: must be an integer in 0..2^32-1")
        if not isinstance(self.role, str):
            raise NHEError("role: must be a string")
        r = _well_formed_utf8(self.role, "role")
        if not 1 <= len(r) <= MAX_ROLE_LEN:
            raise NHEError(f"role: UTF-8 encoding is {len(r)} octets, must be 1..{MAX_ROLE_LEN}")
        if not isinstance(self.content_hash, str) or len(self.content_hash) != 64 \
                or not set(self.content_hash) <= _HEXLOWER:
            raise NHEError("content_hash: must be exactly 64 ASCII lowercase hexadecimal digits")
        if not isinstance(self.summary, str):
            raise NHEError("summary: must be a string")
        _well_formed_utf8(self.summary, "summary")
        if len(self.summary) > MAX_SUMMARY_LEN:      # Python str length counts code points
            raise NHEError(f"summary: {len(self.summary)} code points, at most {MAX_SUMMARY_LEN}")

    def as_object(self) -> dict:
        return {"content_hash": self.content_hash, "role": self.role, "seq": self.seq, "summary": self.summary}


def content_hash_of(raw_text: str) -> str:
    """SHA-256 of the UTF-8 encoding of the raw turn text, lowercase hex (Section 3.1). No
    normalization is applied."""
    return _sha256(_well_formed_utf8(raw_text, "raw text")).hex()


def make_block(seq: int, role: str, raw_text: str, summary: str) -> Block:
    return Block(seq, role, content_hash_of(raw_text), summary)


def canonical_block(b: Block) -> bytes:
    """canonical(B): the RFC 8785 serialization of the four-member object (Section 3.1).

    common.jcs covers exactly what a block needs: string members escaped per RFC 8785 section
    3.2.2.2 and an integer seq, which RFC 8785 section 3.2.2.3 writes as plain ASCII digits for any
    value in 0..2^32-1. Block construction has already refused every value outside that set."""
    return jcs(b.as_object())


def canonical_array(blocks) -> bytes:
    """The canonical block array of Section 3.1: '[' blocks joined by ',' ']' with no whitespace."""
    return b"[" + b",".join(canonical_block(b) for b in blocks) + b"]"


def verify_content(b: Block, raw_text: str) -> bool:
    """Section 8: a block verifies against raw text if content_hash matches."""
    return content_hash_of(raw_text) == b.content_hash


# --------------------------------------------------------------------------- Section 4 rolling root

def fold(root: bytes, b: Block) -> bytes:
    """fold(R, B) = SHA256(R || SHA256(canonical(B)))."""
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise NHEError("root: must be 32 octets")
    return _sha256(bytes(root) + _sha256(canonical_block(b)))


def root_over(blocks, root: bytes = GENESIS_ROOT) -> bytes:
    for b in blocks:
        root = fold(root, b)
    return root


# --------------------------------------------------------------------------- receiver-side parsing

def _refuse_constant(s):
    raise ValueError(f"non-JSON constant {s}")


def _refuse_float(s):
    raise ValueError(f"number {s} is not an integer")


def _no_duplicates(pairs):
    names = [k for k, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("duplicate member name")
    return dict(pairs)


def parse_block_array(octets: bytes, max_blocks: int = MAX_BLOCKS_PER_SYNC_BASE) -> list[Block]:
    """Validate decompressed SYNC content (Section 6.3 step 6, bullets 2 to 4): a non-empty array of
    valid blocks whose canonical encoding is exactly these octets. Raises NHEError on any failure."""
    try:
        text = octets.decode("utf-8")
    except UnicodeDecodeError:
        raise NHEError("decompressed content is not well-formed UTF-8") from None
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates,
                           parse_float=_refuse_float, parse_constant=_refuse_constant)
    except (ValueError, RecursionError) as e:
        raise NHEError(f"decompressed content is not valid JSON for HCTP: {e}") from None
    if not isinstance(value, list) or not value:
        raise NHEError("decompressed content must be a non-empty array")
    if len(value) > max_blocks:
        raise NHEError(f"{len(value)} blocks exceeds the accepted bound {max_blocks}")
    blocks = []
    for i, obj in enumerate(value):
        if not isinstance(obj, dict) or tuple(sorted(obj)) != _MEMBERS:
            raise NHEError(f"element {i}: must be an object with exactly {', '.join(_MEMBERS)}")
        try:
            blocks.append(Block(obj["seq"], obj["role"], obj["content_hash"], obj["summary"]))
        except NHEError as e:
            raise NHEError(f"element {i}: {e}") from None
    if canonical_array(blocks) != octets:
        raise NHEError("decompressed content is not the canonical encoding of its blocks")
    return blocks


def _inflate_exact(data: bytes, bound: int) -> bytes:
    """Section 5.1 / 6.3 step 6 bullet 1 and Section 11: exactly one complete zlib stream, FDICT
    clear, ending at the last octet, with decompression aborted once output exceeds `bound`."""
    if len(data) == 0:
        raise NHEError("dynamic_len is zero")
    if len(data) < 2:
        raise NHEError("dynamic_data is shorter than a zlib header")
    cmf, flg = data[0], data[1]
    if flg & 0x20:
        raise NHEError("zlib FDICT flag is set")
    if cmf & 0x0F != 8 or ((cmf << 8) | flg) % 31 != 0:
        raise NHEError("not a zlib DEFLATE header")
    d = zlib.decompressobj()
    try:
        out = d.decompress(data, bound + 1)
    except zlib.error as e:
        raise NHEError(f"zlib stream is invalid: {e}") from None
    if len(out) > bound:
        raise NHEError(f"decompressed output exceeds the accepted bound {bound}")
    if not d.eof:
        raise NHEError("zlib stream is truncated")
    if d.unused_data or d.unconsumed_tail:
        raise NHEError("octets follow the end of the zlib stream")
    return out


# --------------------------------------------------------------------------- Section 5 wire format

@dataclass(frozen=True)
class SyncFrame:
    seq: int
    static_root: bytes
    dynamic_data: bytes
    combined_hash: bytes


def encode_sync(static_root: bytes, blocks, level: int = 9) -> bytes:
    """Build a SYNC (Section 5.1, Section 6.2 steps 1 to 3) carrying `blocks` over `static_root`."""
    blocks = list(blocks)
    if not blocks:
        raise NHEError("a SYNC must carry at least one block")
    if len(static_root) != 32:
        raise NHEError("static_root must be 32 octets")
    for a, b in zip(blocks, blocks[1:]):
        if b.seq != a.seq + 1:
            raise NHEError("blocks of a SYNC must have ascending, contiguous seq values")
    dyn = zlib.compress(canonical_array(blocks), level)     # no preset dictionary: FDICT clear
    seq = blocks[-1].seq
    return (bytes([PROTO_VERSION, PTYPE_SYNC]) + struct.pack(">I", seq) + bytes(static_root)
            + struct.pack(">I", len(dyn)) + dyn + _sha256(bytes(static_root) + dyn))


def sync_length_from_prefix(prefix: bytes, max_dynamic_len: int) -> int:
    """For a stream reader (Section 10): from the 42-octet prefix, the total packet length. Raises
    NHEError if version, ptype or dynamic_len (against the local bound) fail, before any allocation."""
    if len(prefix) < SYNC_HEADER_PREFIX:
        raise NHEError("prefix shorter than 42 octets")
    if prefix[0] != PROTO_VERSION or prefix[1] != PTYPE_SYNC:
        raise NHEError("not an HCTP/1 SYNC")
    (dyn_len,) = struct.unpack(">I", prefix[38:42])
    if dyn_len > max_dynamic_len:
        raise NHEError(f"dynamic_len {dyn_len} exceeds the local bound {max_dynamic_len}")
    return SYNC_FIXED_OVERHEAD + dyn_len


def parse_sync_frame(unit: bytes, max_dynamic_len: int) -> SyncFrame:
    """Section 6.3 step 1: framing and version. The unit must hold exactly one SYNC."""
    total = sync_length_from_prefix(unit, max_dynamic_len)
    if len(unit) != total:
        raise NHEError(f"transport unit is {len(unit)} octets, the SYNC it frames is {total}")
    (seq,) = struct.unpack(">I", unit[2:6])
    return SyncFrame(seq, bytes(unit[6:38]), bytes(unit[42:total - 32]), bytes(unit[total - 32:]))


def encode_ack(seq: int, new_root: bytes) -> bytes:
    if type(seq) is not int or not 0 <= seq <= SEQ_MAX or len(new_root) != 32:
        raise NHEError("ACK fields out of range")
    return bytes([PROTO_VERSION, PTYPE_ACK]) + struct.pack(">I", seq) + bytes(new_root)


def parse_ack(unit: bytes) -> tuple[int, bytes]:
    """Section 5.2: exactly 38 octets, version 0x01, ptype 0x41."""
    if len(unit) != ACK_SIZE or unit[0] != PROTO_VERSION or unit[1] != PTYPE_ACK:
        raise NHEError("not an HCTP/1 ACK of 38 octets")
    return struct.unpack(">I", unit[2:6])[0], bytes(unit[6:38])


# --------------------------------------------------------------------------- Section 6.3 receiver

@dataclass(frozen=True)
class Outcome:
    """Result of receiving one SYNC. kind: 'accepted' (ack set), 'resent' (cached ack set), or
    'discarded' (step names the check of Section 6.3 that discarded it; no state changed)."""
    kind: str
    ack: bytes | None = None
    step: int | None = None
    reason: str = ""
    blocks: tuple = ()


class Receiver:
    """Receiver state for one directional chain (Section 6.1)."""

    def __init__(self, max_decompressed: int = MAX_DECOMPRESSED_LEN_BASE,
                 max_blocks: int = MAX_BLOCKS_PER_SYNC_BASE):
        if type(max_decompressed) is not int or max_decompressed < MAX_DECOMPRESSED_LEN_BASE:
            raise NHEError("accepted decompressed bound must be at least MAX_DECOMPRESSED_LEN_BASE")
        if type(max_blocks) is not int or max_blocks < MAX_BLOCKS_PER_SYNC_BASE:
            raise NHEError("accepted block bound must be at least MAX_BLOCKS_PER_SYNC_BASE")
        self.max_decompressed = max_decompressed
        self.max_blocks = max_blocks
        self.ended = False
        self._reset()

    def _reset(self):
        self.local_root = GENESIS_ROOT
        self.last_seen_seq = None
        self.last_block_seq = None
        self.has_seen = False
        self.ack_cache = None           # (ack octets, pre_fold_root, sha256 of received SYNC octets)

    def end(self):
        """Discard all receiver state (Section 6.6)."""
        self._reset()
        self.ended = True

    def receive(self, unit: bytes) -> Outcome:
        if self.ended:
            raise HCTPSessionEnded("this HCTP session has ended; start a new one from genesis")
        unit = bytes(unit)
        # 1. framing and version; dynamic_len is bounded (by the same bound as decompressed output,
        #    Section 11) before dynamic_data is read.
        try:
            p = parse_sync_frame(unit, self.max_decompressed)
        except NHEError as e:
            return Outcome("discarded", step=1, reason=str(e))
        # 2. integrity
        if _sha256(p.static_root + p.dynamic_data) != p.combined_hash:
            return Outcome("discarded", step=2, reason="combined_hash mismatch")
        # 3. replay
        if self.has_seen and p.seq < self.last_seen_seq:
            return Outcome("discarded", step=3, reason="replay of superseded state")
        # 4. duplicate
        if self.has_seen and p.seq == self.last_seen_seq:
            if self.ack_cache is not None and _sha256(unit) == self.ack_cache[2]:
                return Outcome("resent", ack=self.ack_cache[0], step=4)
            return Outcome("discarded", step=4, reason="equal seq, different octets")
        # 5. alignment: the only fatal check
        if p.static_root != self.local_root:
            self.end()
            raise HCTPFatal("static_root does not equal local_root: fatal session error")
        # 6. ingest validation
        try:
            raw = _inflate_exact(p.dynamic_data, self.max_decompressed)
            blocks = parse_block_array(raw, self.max_blocks)
            first = 0 if self.last_block_seq is None else self.last_block_seq + 1
            for i, b in enumerate(blocks):
                if b.seq != first + i:
                    raise NHEError(f"block seq {b.seq} where {first + i} was expected")
            if blocks[-1].seq != p.seq:
                raise NHEError("packet seq does not equal the seq of the last block")
        except NHEError as e:
            return Outcome("discarded", step=6, reason=str(e))
        # 7. accept
        pre_fold_root = self.local_root
        root = pre_fold_root
        for b in blocks:
            root = fold(root, b)
        ack = encode_ack(p.seq, root)
        self.local_root = root
        self.last_block_seq = blocks[-1].seq
        self.last_seen_seq = p.seq
        self.has_seen = True
        self.ack_cache = (ack, pre_fold_root, _sha256(unit))
        return Outcome("accepted", ack=ack, step=7, blocks=tuple(blocks))


# --------------------------------------------------------------------------- Sections 6.2, 6.4, 6.5 sender

@dataclass(frozen=True)
class AckOutcome:
    """kind: 'accepted' or 'discarded'. next_sync: the SYNC for the next part, when one remains."""
    kind: str
    next_sync: bytes | None = None
    reason: str = ""


class Sender:
    """Sender state for one directional chain (Section 6.1).

    Limits may only narrow the baselines: max_blocks <= 64, max_decompressed <= 65536.
    max_sync_octets optionally caps a whole SYNC to the usable channel size (Section 6.2, 10).
    max_retransmits bounds retransmissions of one SYNC (Section 6.5)."""

    def __init__(self, max_blocks: int = MAX_BLOCKS_PER_SYNC_BASE,
                 max_decompressed: int = MAX_DECOMPRESSED_LEN_BASE,
                 max_sync_octets: int | None = None, max_retransmits: int = 5):
        if type(max_blocks) is not int or not 1 <= max_blocks <= MAX_BLOCKS_PER_SYNC_BASE:
            raise NHEError("sender block limit must be 1..MAX_BLOCKS_PER_SYNC_BASE")
        if type(max_decompressed) is not int or not 2 <= max_decompressed <= MAX_DECOMPRESSED_LEN_BASE:
            raise NHEError("sender decompressed limit must be at most MAX_DECOMPRESSED_LEN_BASE")
        if max_sync_octets is not None and (type(max_sync_octets) is not int
                                            or max_sync_octets <= SYNC_FIXED_OVERHEAD):
            raise NHEError("max_sync_octets must exceed the 74-octet fixed overhead")
        if type(max_retransmits) is not int or max_retransmits < 0:
            raise NHEError("max_retransmits must be a non-negative integer")
        self.max_blocks = max_blocks
        self.max_decompressed = max_decompressed
        self.max_sync_octets = max_sync_octets
        self.max_retransmits = max_retransmits
        self.ended = False
        self._reset()

    def _reset(self):
        self.static_root = GENESIS_ROOT
        self.dynamic: list[Block] = []
        self.queue: list[Block] = []
        self.next_seq = 0
        self.pending_seq = None
        self.last_acked_seq = None          # undefined until the first ACK; never a numeric sentinel
        self.frozen = False
        self._part: list[Block] = []
        self._last_sync = None
        self.timer_running = False
        self.retransmits = 0

    def end(self):
        """Discard all sender state (Section 6.5, 6.6)."""
        self._reset()
        self.ended = True

    def _live(self):
        if self.ended:
            raise HCTPSessionEnded("this HCTP session has ended; start a new one from genesis")

    @property
    def last_sync(self) -> bytes | None:
        return self._last_sync

    def originate(self, role: str, summary: str, raw_text: str | None = None,
                  content_hash: str | None = None) -> Block:
        """Originate a block: it takes next_seq now (Section 6.1), and joins the window, or the
        queue while the window is frozen (Section 6.2). Give exactly one of raw_text, content_hash."""
        self._live()
        if (raw_text is None) == (content_hash is None):
            raise NHEError("give exactly one of raw_text or content_hash")
        if self.next_seq > SEQ_MAX:
            self.end()
            raise HCTPSessionEnded("seq space exhausted: the session has ended (Section 6.6)")
        ch = content_hash if content_hash is not None else content_hash_of(raw_text)
        b = Block(self.next_seq, role, ch, summary)
        self.next_seq += 1
        (self.queue if self.frozen else self.dynamic).append(b)
        return b

    def _fits(self, blocks) -> bool:
        if len(blocks) > self.max_blocks:
            return False
        raw = canonical_array(blocks)
        if len(raw) > self.max_decompressed:
            return False
        dyn_len = len(zlib.compress(raw, 9))
        # A receiver bounds dynamic_len by its decompressed bound (Section 11), which is only
        # known to be at least the baseline, so dynamic_len is kept within the baseline too.
        if dyn_len > MAX_DECOMPRESSED_LEN_BASE:
            return False
        if self.max_sync_octets is not None and SYNC_FIXED_OVERHEAD + dyn_len > self.max_sync_octets:
            return False
        return True

    def _first_part(self) -> list[Block]:
        """The longest prefix of the remaining frozen window that fits (Section 6.2)."""
        w = self.dynamic
        if not self._fits(w[:1]):
            raise NHEError("a single block does not fit the configured limits")
        lo, hi = 1, min(len(w), self.max_blocks)
        while lo < hi:                       # fitting is monotone in prefix length
            mid = (lo + hi + 1) // 2
            if self._fits(w[:mid]):
                lo = mid
            else:
                hi = mid - 1
        return w[:lo]

    def _emit(self) -> bytes:
        part = self._first_part()
        sync = encode_sync(self.static_root, part)
        self._part = part
        self.pending_seq = part[-1].seq
        self._last_sync = sync
        self.retransmits = 0
        self.timer_running = True
        return sync

    def next_sync(self) -> bytes | None:
        """Freeze the window and emit the SYNC for its first part, or None if nothing is pending.
        Refuses while a SYNC is outstanding: at most one part is outstanding (Section 6.2)."""
        self._live()
        if self.pending_seq is not None:
            raise NHEError("a SYNC is outstanding; wait for its ACK or retransmit it")
        if not self.dynamic:
            return None
        self.frozen = True
        return self._emit()

    def on_timeout(self) -> bytes:
        """The retransmit timer expired (Section 6.5): the octet-identical SYNC to resend. When the
        bound is exhausted, all state is discarded and HCTPTransportFailure is raised."""
        self._live()
        if self.pending_seq is None:
            raise NHEError("no SYNC is outstanding")
        if self.retransmits >= self.max_retransmits:
            self.end()
            raise HCTPTransportFailure("retransmit count exhausted; session state discarded")
        self.retransmits += 1
        self.timer_running = True
        return self._last_sync

    def on_ack(self, unit: bytes) -> AckOutcome:
        """Section 6.4."""
        self._live()
        try:
            seq, new_root = parse_ack(bytes(unit))
        except NHEError as e:
            return AckOutcome("discarded", reason=str(e))
        # 1. stale or duplicate
        if self.pending_seq is None or seq != self.pending_seq:
            return AckOutcome("discarded", reason="seq does not equal pending_seq")
        if self.last_acked_seq is not None and seq <= self.last_acked_seq:
            return AckOutcome("discarded", reason="seq not above last_acked_seq")
        # 2. candidate root over exactly the outstanding part, without modifying state
        candidate = root_over(self._part, self.static_root)
        # 3. divergence is fatal; end at once
        if new_root != candidate:
            self.end()
            raise HCTPFatal("ACK new_root does not equal the candidate root: fatal divergence")
        # 4. commit
        self.static_root = candidate
        del self.dynamic[:len(self._part)]
        self.last_acked_seq = seq
        self.pending_seq = None
        self._part = []
        self._last_sync = None
        self.timer_running = False
        self.retransmits = 0
        if not self.dynamic:
            self.frozen = False
            self.dynamic, self.queue = self.queue, []
            return AckOutcome("accepted")
        return AckOutcome("accepted", next_sync=self._emit())


# --------------------------------------------------------------------------- Section 7 sessions

class Endpoint:
    """One endpoint of an HCTP session within one scope instance (Section 6.6, 7, 10).

    originates: this endpoint sends a chain (holds Sender state).
    receives:   the peer sends a chain to this endpoint (holds Receiver state).
    Both true is a bidirectional session with two independent chains. Every unit given to receive()
    arrived on the channel from the peer, so its chain follows from the direction alone: a SYNC there
    belongs to the peer's chain, an ACK there to this endpoint's chain. The role member is never read.
    A fatal error or transport failure on either chain ends the whole session."""

    def __init__(self, originates: bool, receives: bool, sender: Sender | None = None,
                 receiver: Receiver | None = None):
        if not (originates or receives):
            raise NHEError("a session has at least one chain")
        self.sender = (sender or Sender()) if originates else None
        self.receiver = (receiver or Receiver()) if receives else None
        self.ended = False

    def end(self):
        if self.sender:
            self.sender.end()
        if self.receiver:
            self.receiver.end()
        self.ended = True

    def _guard(self, fn, *a):
        if self.ended:
            raise HCTPSessionEnded("this HCTP session has ended; start a new one from genesis")
        try:
            return fn(*a)
        except (HCTPFatal, HCTPTransportFailure, HCTPSessionEnded):
            self.end()
            raise

    def originate(self, role, summary, raw_text=None, content_hash=None) -> Block:
        if self.sender is None:
            raise NHEError("this endpoint does not originate a chain")
        return self._guard(self.sender.originate, role, summary, raw_text, content_hash)

    def next_sync(self):
        if self.sender is None:
            raise NHEError("this endpoint does not originate a chain")
        return self._guard(self.sender.next_sync)

    def on_timeout(self):
        if self.sender is None:
            raise NHEError("this endpoint does not originate a chain")
        return self._guard(self.sender.on_timeout)

    def receive(self, unit: bytes):
        """Route a unit received from the peer. Returns an Outcome (SYNC), an AckOutcome (ACK), or
        an Outcome 'discarded' at step 1 when the unit is neither, or belongs to no chain here."""
        if self.ended:
            raise HCTPSessionEnded("this HCTP session has ended; start a new one from genesis")
        unit = bytes(unit)
        ptype = unit[1] if len(unit) >= 2 else None
        if ptype == PTYPE_SYNC and self.receiver is not None:
            return self._guard(self.receiver.receive, unit)
        if ptype == PTYPE_ACK and self.sender is not None:
            return self._guard(self.sender.on_ack, unit)
        return Outcome("discarded", step=1, reason="no chain on this endpoint takes this packet")
