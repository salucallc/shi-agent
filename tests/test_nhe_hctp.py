# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent/nhe/hctp.py against draft-ruvalcaba-hctp-01.

Expected values come from two places only: Appendix A of the draft, extracted by code from
specs/draft-ruvalcaba-hctp-01.txt, or an independent recomputation with hashlib, json and zlib.
"""
import hashlib
import json
import re
import struct
import zlib
from pathlib import Path

import pytest

from shi_agent.nhe import hctp
from shi_agent.nhe.common import NHEError
from shi_agent.nhe.hctp import (
    GENESIS_ROOT, Block, Endpoint, HCTPFatal, HCTPSessionEnded, HCTPTransportFailure, Receiver,
    Sender, canonical_array, canonical_block, encode_sync, fold, make_block, parse_ack,
    parse_block_array, parse_sync_frame, root_over, sync_length_from_prefix, verify_content,
)

SPEC = Path(__file__).resolve().parents[1] / "specs" / "draft-ruvalcaba-hctp-01.txt"
TEXT = SPEC.read_text(encoding="utf-8")
LINES = TEXT.splitlines()


# --------------------------------------------------------------------------- extraction from the draft

def _section(start_pat, end_pat):
    """Lines of the body section starting at a line matching start_pat (not the TOC entry)."""
    starts = [i for i, l in enumerate(LINES) if re.match(start_pat, l) and "...." not in l and ". ." not in l]
    s = starts[-1]
    e = next(i for i in range(s + 1, len(LINES)) if re.match(end_pat, LINES[i]) and ". ." not in LINES[i])
    return LINES[s:e]


APPX = _section(r"^Appendix A\.  Test Vectors", r"^Appendix B\.")


def _hex_after(i, lines=APPX):
    out = []
    for l in lines[i + 1:]:
        s = l.strip()
        if s and re.fullmatch(r"[0-9a-f]+", s):
            out.append(s)
        elif out:
            break
        elif s:
            break
    assert out, f"no hex after line {lines[i]!r}"
    return bytes.fromhex("".join(out))


def _labelled(pat):
    """Every (declared length or None, octets) for labels matching pat, in document order."""
    res = []
    for i, l in enumerate(APPX):
        m = re.search(pat, l)
        if m:
            b = _hex_after(i)
            n = int(m.group(1)) if m.groups() and m.group(1) else None
            if n is not None:
                assert len(b) == n, f"extraction of {l.strip()!r} gave {len(b)} octets"
            res.append(b)
    return res


def _raw_texts():
    out = []
    for i, l in enumerate(APPX):
        if re.match(r"^\s+seq \d+, raw text:\s*$", l):
            out.append(APPX[i + 1].strip())
    return out


def _genesis_vector():
    i = next(i for i, l in enumerate(APPX) if l.startswith("A.1."))
    j = next(k for k in range(i, len(APPX)) if "trailing NUL" in APPX[k])
    return _hex_after(j)


CANON = _labelled(r"canonical\(B\) octets \((\d+)\):")          # A.2 x3, then A.3
ROOTS = _labelled(r"root after fold:()")                          # A.2 x3, then A.3
UNCOMPRESSED = _labelled(r"uncompressed content of dynamic_data \((\d+)\):")[0]
SYNC_VEC = _labelled(r"SYNC \((\d+)\):")[0]
ACK_VEC = _labelled(r"ACK \((\d+)\):")[0]
RAW = _raw_texts()


def _block_from_octets(o):
    d = json.loads(o.decode("utf-8"))
    return Block(d["seq"], d["role"], d["content_hash"], d["summary"])


def test_extraction_found_every_vector():
    assert len(CANON) == 4 and len(ROOTS) == 4 and len(RAW) == 3
    assert len(SYNC_VEC) == 320 and len(ACK_VEC) == 38 and len(UNCOMPRESSED) == 406


def test_constants_match_section_9():
    sec9 = "\n".join(_section(r"^9\.  Protocol Constants", r"^10\.  Transport"))
    def num(name):
        return int(re.search(re.escape(name) + r":\s+(0x[0-9A-Fa-f]+|\d+)", sec9).group(1), 0)
    assert hctp.PROTO_VERSION == num("PROTO_VERSION")
    assert hctp.PTYPE_SYNC == num("PTYPE_SYNC")
    assert hctp.PTYPE_ACK == num("PTYPE_ACK")
    assert hctp.MAX_SUMMARY_LEN == num("MAX_SUMMARY_LEN")
    assert hctp.MAX_ROLE_LEN == num("MAX_ROLE_LEN")
    assert hctp.MAX_BLOCKS_PER_SYNC_BASE == num("MAX_BLOCKS_PER_SYNC_BASE")
    assert hctp.MAX_DECOMPRESSED_LEN_BASE == num("MAX_DECOMPRESSED_LEN_BASE")
    assert hctp.SYNC_FIXED_OVERHEAD == num("SYNC fixed overhead")
    assert hctp.SYNC_HEADER_PREFIX == num("SYNC fixed header prefix")
    assert hctp.ACK_SIZE == num("ACK size")
    seed = re.search(r'GENESIS_SEED:\s+the ASCII octets "([^"]+)"', sec9).group(1).encode("ascii")
    assert hctp.GENESIS_SEED == seed and len(seed) == 15


# --------------------------------------------------------------------------- Appendix A

def test_a1_genesis_root():
    assert GENESIS_ROOT == _genesis_vector()
    assert GENESIS_ROOT == hashlib.sha256(b"hctp-genesis-v1").digest()


def test_a2_three_ascii_blocks():
    root = GENESIS_ROOT
    for n, (octets, raw, want_root) in enumerate(zip(CANON[:3], RAW, ROOTS[:3])):
        d = json.loads(octets.decode())
        b = make_block(n, d["role"], raw, d["summary"])
        assert b.content_hash == d["content_hash"]
        assert canonical_block(b) == octets
        root = fold(root, b)
        assert root == want_root
        # independent recomputation of the same fold
        indep = hashlib.sha256(
            (ROOTS[n - 1] if n else hashlib.sha256(b"hctp-genesis-v1").digest())
            + hashlib.sha256(octets).digest()).digest()
        assert indep == want_root


def test_a3_non_ascii_block():
    octets, want = CANON[3], ROOTS[3]
    [b] = parse_block_array(b"[" + octets + b"]")
    assert canonical_block(b) == octets
    assert fold(GENESIS_ROOT, b) == want
    escaped = json.dumps(b.as_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    assert escaped != octets
    assert hashlib.sha256(GENESIS_ROOT + hashlib.sha256(escaped).digest()).digest() != want
    with pytest.raises(NHEError):
        parse_block_array(b"[" + escaped + b"]")


def test_a4_sync_and_ack():
    blocks = [_block_from_octets(o) for o in CANON[:3]]
    assert canonical_array(blocks) == UNCOMPRESSED
    assert UNCOMPRESSED == b"[" + b",".join(CANON[:3]) + b"]"
    f = parse_sync_frame(SYNC_VEC, 1 << 20)
    assert f.seq == 2 and f.static_root == GENESIS_ROOT and len(f.dynamic_data) == 246
    assert zlib.decompress(f.dynamic_data) == UNCOMPRESSED
    assert f.combined_hash == hashlib.sha256(f.static_root + f.dynamic_data).digest()
    r = Receiver()
    out = r.receive(SYNC_VEC)
    assert out.kind == "accepted" and out.ack == ACK_VEC
    assert parse_ack(ACK_VEC) == (2, ROOTS[2])
    # our own SYNC for the same blocks is accepted by a fresh receiver and yields the same ACK
    mine = encode_sync(GENESIS_ROOT, blocks)
    assert Receiver().receive(mine).ack == ACK_VEC
    # and the vector ACK completes our sender's exchange
    s = Sender()
    for b in blocks:
        s.originate(b.role, b.summary, content_hash=b.content_hash)
    s.next_sync()
    assert s.on_ack(ACK_VEC).kind == "accepted" and s.static_root == ROOTS[2]


# --------------------------------------------------------------------------- Section 3.1 canonical form

def _expected_json_string(s):
    """RFC 8785 section 3.2.2.2 written out independently of the json module."""
    short = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}
    out = []
    for ch in s:
        c = ord(ch)
        if c in short:
            out.append(short[c])
        elif c < 0x20:
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def test_string_escaping_rule():
    specials = "".join(chr(c) for c in range(0x20)) + '"\\<>&\u2028\u2029\x7f\u00e9\U0001F600'
    for i in range(0, len(specials), 40):
        summ = specials[i:i + 40]
        b = Block(0, "r", "0" * 64, summ)
        want = ('{"content_hash":"' + "0" * 64 + '","role":"r","seq":0,"summary":'
                + _expected_json_string(summ) + "}").encode("utf-8")
        assert canonical_block(b) == want
        assert parse_block_array(b"[" + want + b"]") == [b]


@pytest.mark.parametrize("bad", [
    dict(seq=-1), dict(seq=2**32), dict(seq="0"), dict(seq=True), dict(seq=0.0),
    dict(role=""), dict(role="x" * 65), dict(role="\u00e9" * 33), dict(role="\ud800"),
    dict(content_hash="A" * 64), dict(content_hash="0" * 63), dict(content_hash="g" * 64),
    dict(summary="x" * 121), dict(summary="\udfff"),
])
def test_block_construction_refuses(bad):
    f = dict(seq=0, role="user", content_hash="0" * 64, summary="")
    f.update(bad)
    with pytest.raises(NHEError):
        Block(**f)


def test_block_limits_inclusive():
    Block(0, "x" * 64, "0" * 64, "\U0001F600" * 120)       # 64 octets, 120 non-BMP code points
    Block(2**32 - 1, "\u00e9" * 32, "a" * 64, "")


def test_no_unicode_normalization():
    nfc, nfd = "caf\u00e9", "cafe\u0301"
    a, b = make_block(0, "u", nfc, nfc), make_block(0, "u", nfd, nfd)
    assert a.content_hash != b.content_hash
    assert fold(GENESIS_ROOT, a) != fold(GENESIS_ROOT, b)


def test_verify_content_section_8():
    b = make_block(0, "user", "Hello, agent.", "greeting")
    assert verify_content(b, "Hello, agent.") and not verify_content(b, "Hello, agent")


# --------------------------------------------------------------------------- Section 6.3 receiver

def _sync_raw(content: bytes, seq: int, root=GENESIS_ROOT, dyn: bytes | None = None):
    dyn = zlib.compress(content) if dyn is None else dyn
    return (bytes([1, 0x53]) + struct.pack(">I", seq) + root + struct.pack(">I", len(dyn)) + dyn
            + hashlib.sha256(root + dyn).digest())


def _blk(seq, role="user", summary="s"):
    return make_block(seq, role, f"turn {seq}", summary)


def _snapshot(r):
    return (r.local_root, r.last_seen_seq, r.last_block_seq, r.has_seen, r.ack_cache)


GOOD = canonical_block(_blk(0)).decode()
NONCANON = [
    GOOD.replace('"seq":0', '"seq":0.0'), GOOD.replace('"seq":0', '"seq":1e0'),
    GOOD.replace('"seq":0', '"seq":-0'), GOOD.replace('"seq":0', '"seq":00'),
    GOOD.replace('"seq":0', '"seq":"0"'), GOOD.replace('"seq":0', '"seq":NaN'),
    GOOD.replace(":", ": ", 1), GOOD + " ",
    '{"role":"user","content_hash":"%s","seq":0,"summary":"s"}' % _blk(0).content_hash,
    GOOD[:-1] + ',"summary":"s"}', GOOD[:-1] + ',"extra":1}',
    GOOD.replace(',"summary":"s"', ""),
    GOOD.replace(_blk(0).content_hash, _blk(0).content_hash.upper()),
    GOOD.replace('"summary":"s"', '"summary":"\\u003c"'),
    GOOD.replace('"summary":"s"', '"summary":"\\u00e9"'),
    GOOD.replace('"summary":"s"', '"summary":"\\u2028"'),
    GOOD.replace('"summary":"s"', '"summary":"\\u007f"'),
    GOOD.replace('"summary":"s"', '"summary":"\\ud800"'),
    GOOD.replace('"summary":"s"', '"summary":"\\/"'),
    GOOD.replace('"summary":"s"', '"summary":"\\u000A"'),
    GOOD.replace('"role":"user"', '"role":""'),
    GOOD.replace('"role":"user"', '"role":"%s"' % ("x" * 65)),
    GOOD.replace('"summary":"s"', '"summary":"%s"' % ("x" * 121)),
]


@pytest.mark.parametrize("content", NONCANON + ["[]", "{}", "null"])
def test_ingest_rejects_noncanonical(content):
    raw = content.encode("utf-8") if content in ("[]", "{}", "null") else b"[" + content.encode("utf-8") + b"]"
    r = Receiver()
    before = _snapshot(r)
    out = r.receive(_sync_raw(raw, 0))
    assert out.kind == "discarded" and out.step == 6 and out.ack is None
    assert _snapshot(r) == before


def test_ingest_accepts_the_canonical_control():
    assert Receiver().receive(_sync_raw(b"[" + GOOD.encode() + b"]", 0)).kind == "accepted"


def test_ingest_rejects_invalid_utf8():
    raw = b"[" + GOOD.encode().replace(b'"s"', b'"\xc3\x28"') + b"]"
    assert Receiver().receive(_sync_raw(raw, 0)).step == 6


def test_ingest_seq_rules():
    b0, b1, b2 = _blk(0), _blk(1), _blk(2)
    r = Receiver()
    assert r.receive(_sync_raw(canonical_array([b1]), 1)).step == 6          # must start at 0
    assert r.receive(_sync_raw(canonical_array([b0, b2]), 2)).step == 6      # contiguous
    assert r.receive(_sync_raw(canonical_array([b1, b0]), 0)).step == 6      # ascending
    assert r.receive(_sync_raw(canonical_array([b0, b1]), 0)).step == 6      # P.seq = last
    assert r.receive(_sync_raw(canonical_array([b0, b1]), 1)).kind == "accepted"
    assert r.last_block_seq == 1
    assert r.receive(_sync_raw(canonical_array([b2]), 2, root=r.local_root)).kind == "accepted"


def test_zlib_stream_rules():
    raw = canonical_array([_blk(0)])
    good = zlib.compress(raw)
    co = zlib.compressobj(zdict=b"some dictionary")
    fdict = co.compress(raw) + co.flush()
    assert fdict[1] & 0x20
    cases = {
        "fdict": fdict,
        "truncated": good[:-3],
        "trailing": good + b"\x00",
        "two streams": good + good,
        "raw deflate": zlib.compress(raw)[2:-4],
        "empty": b"",
        "one octet": good[:1],
    }
    for name, dyn in cases.items():
        r = Receiver()
        out = r.receive(_sync_raw(b"", 0, dyn=dyn))
        assert out.kind == "discarded" and out.step == 6, name
        assert _snapshot(r) == _snapshot(Receiver()), name
        if name == "fdict":
            assert "FDICT" in out.reason     # refused by the explicit check, not by zlib by chance
    assert Receiver().receive(_sync_raw(b"", 0, dyn=good)).kind == "accepted"


def test_decompressed_and_block_bounds():
    # a stream that inflates past the baseline, still small on the wire
    pad = canonical_block(_blk(0))
    bomb = b"[" + pad + b"," + b" " * 70000 + b"]"
    out = Receiver().receive(_sync_raw(bomb, 0))
    assert out.step == 6 and "bound" in out.reason
    # 65 blocks exceed the baseline block bound; a receiver that accepts more takes them
    many = [_blk(i) for i in range(65)]
    assert Receiver().receive(_sync_raw(canonical_array(many), 64)).step == 6
    assert Receiver(max_blocks=65).receive(_sync_raw(canonical_array(many), 64)).kind == "accepted"
    # receiver bounds below the baselines do not conform
    with pytest.raises(NHEError):
        Receiver(max_blocks=63)
    with pytest.raises(NHEError):
        Receiver(max_decompressed=65535)


def test_framing_and_version():
    good = _sync_raw(canonical_array([_blk(0)]), 0)
    bad = {
        "short": good[:41],
        "trailing": good + b"\x00",
        "missing": good[:-1],
        "version": b"\x02" + good[1:],
        "ptype": good[:1] + b"\x41" + good[2:],
        "huge dynamic_len": good[:38] + struct.pack(">I", 2**32 - 1),
    }
    for name, unit in bad.items():
        r = Receiver()
        out = r.receive(unit)
        assert out.kind == "discarded" and out.step == 1, name
    with pytest.raises(NHEError):
        sync_length_from_prefix(good[:38] + struct.pack(">I", 65537), 65536)
    assert sync_length_from_prefix(good[:42], 65536) == len(good)


def test_integrity():
    unit = bytearray(_sync_raw(canonical_array([_blk(0)]), 0))
    unit[-1] ^= 1
    r = Receiver()
    assert r.receive(bytes(unit)).step == 2 and not r.has_seen


def test_replay_and_duplicate():
    r = Receiver()
    s0 = _sync_raw(canonical_array([_blk(0)]), 0)
    a0 = r.receive(s0)
    root1 = r.local_root
    s1 = _sync_raw(canonical_array([_blk(1), _blk(2)]), 2, root=root1)
    a1 = r.receive(s1)
    assert a1.kind == "accepted"
    snap = _snapshot(r)
    # exact retransmission: cached ACK, no second fold
    again = r.receive(s1)
    assert again.kind == "resent" and again.ack == a1.ack and _snapshot(r) == snap
    # same seq, different but well-formed octets (other compression level): silence
    alt_dyn = zlib.compress(canonical_array([_blk(1), _blk(2)]), 0)
    alt = _sync_raw(b"", 2, root=root1, dyn=alt_dyn)
    assert alt != s1
    out = r.receive(alt)
    assert out.kind == "discarded" and out.step == 4 and _snapshot(r) == snap
    # lower seq: replay
    out = r.receive(s0)
    assert out.kind == "discarded" and out.step == 3 and _snapshot(r) == snap
    assert a0.ack != a1.ack


def test_alignment_is_fatal_and_ends_session():
    r = Receiver()
    r.receive(_sync_raw(canonical_array([_blk(0)]), 0))
    with pytest.raises(HCTPFatal):
        r.receive(_sync_raw(canonical_array([_blk(1)]), 1, root=GENESIS_ROOT))
    assert r.ended and r.local_root == GENESIS_ROOT and not r.has_seen and r.ack_cache is None
    with pytest.raises(HCTPSessionEnded):
        r.receive(_sync_raw(canonical_array([_blk(0)]), 0))


def test_check_order_alignment_before_ingest():
    """Section 6.3 orders alignment (5) before ingest (6): a misaligned SYNC whose body is invalid
    is still fatal."""
    r = Receiver()
    with pytest.raises(HCTPFatal):
        r.receive(_sync_raw(b"not json", 0, root=b"\x00" * 32))


def test_ack_cache_holds_pre_fold_root_and_digest():
    r = Receiver()
    unit = _sync_raw(canonical_array([_blk(0)]), 0)
    out = r.receive(unit)
    ack, pre, dig = r.ack_cache
    assert ack == out.ack and pre == GENESIS_ROOT and dig == hashlib.sha256(unit).digest()


# --------------------------------------------------------------------------- Sections 6.2, 6.4, 6.5 sender

def _run(sender, receiver, sync):
    """Drive one SYNC and every following part to completion. Returns the number of SYNCs."""
    n = 0
    while sync is not None:
        n += 1
        out = receiver.receive(sync)
        assert out.kind == "accepted", out.reason
        sync = sender.on_ack(out.ack).next_sync
    return n


def test_round_trip_and_freezing():
    s, r = Sender(), Receiver()
    assert s.last_acked_seq is None and s.next_sync() is None
    for i in range(3):
        s.originate("user", f"t{i}", raw_text=f"turn {i}")
    sync = s.next_sync()
    assert s.pending_seq == 2 and s.static_root == GENESIS_ROOT          # no advance at send time
    with pytest.raises(NHEError):
        s.next_sync()
    q = s.originate("agent", "late", raw_text="late turn")               # frozen: queued
    assert q.seq == 3 and s.queue == [q] and len(s.dynamic) == 3
    out = r.receive(sync)
    assert s.on_ack(out.ack).kind == "accepted"
    assert s.static_root == r.local_root and s.last_acked_seq == 2 and s.pending_seq is None
    assert s.dynamic == [q] and s.queue == [] and not s.frozen
    assert _run(s, r, s.next_sync()) == 1
    assert s.static_root == r.local_root and r.last_block_seq == 3


def test_sequential_parts_by_block_count():
    s, r = Sender(), Receiver()
    for i in range(150):
        s.originate("user", "x", raw_text=str(i))
    sync = s.next_sync()
    seen = []
    late = None
    while sync is not None:
        f = parse_sync_frame(sync, 1 << 20)
        assert f.static_root == r.local_root
        blocks = parse_block_array(zlib.decompress(f.dynamic_data), 1000)
        seen.append(len(blocks))
        out = r.receive(sync)
        if late is None:
            late = s.originate("user", "late", raw_text="late")
            assert late.seq == 150 and late in s.queue
        res = s.on_ack(out.ack)
        sync = res.next_sync
        if sync is not None:
            assert late not in s.dynamic
    assert seen == [64, 64, 22]
    assert s.dynamic == [late] and s.static_root == r.local_root


def test_sequential_parts_by_size_and_channel_cap():
    s, r = Sender(max_decompressed=1000), Receiver()
    for i in range(20):
        s.originate("user", "y" * 100, raw_text=str(i))
    assert _run(s, r, s.next_sync()) > 1
    assert s.static_root == r.local_root and r.last_block_seq == 19
    s2, r2 = Sender(max_sync_octets=300), Receiver()
    for i in range(30):
        s2.originate("user", "z" * 50, raw_text=str(i))
    sync = s2.next_sync()
    while sync is not None:
        assert len(sync) <= 300
        sync = s2.on_ack(r2.receive(sync).ack).next_sync
    assert s2.static_root == r2.local_root
    with pytest.raises(NHEError):
        Sender(max_sync_octets=74)


def test_sender_limits_may_only_narrow():
    for kw in (dict(max_blocks=65), dict(max_decompressed=65537), dict(max_blocks=0)):
        with pytest.raises(NHEError):
            Sender(**kw)


def test_ack_handling():
    s, r = Sender(), Receiver()
    s.originate("user", "a", raw_text="a")
    sync = s.next_sync()
    out = r.receive(sync)
    seq, root = parse_ack(out.ack)
    assert s.on_ack(hctp.encode_ack(seq + 1, root)).kind == "discarded"       # not pending_seq
    assert s.on_ack(out.ack[:-1]).kind == "discarded"                         # malformed
    assert s.on_ack(out.ack).kind == "accepted"
    assert s.on_ack(out.ack).kind == "discarded"                              # duplicate
    s.originate("user", "b", raw_text="b")
    s.next_sync()
    with pytest.raises(HCTPFatal):
        s.on_ack(hctp.encode_ack(1, b"\x11" * 32))
    assert s.ended and s.dynamic == [] and s.last_acked_seq is None
    with pytest.raises(HCTPSessionEnded):
        s.originate("user", "c", raw_text="c")


def test_lost_ack_and_retransmission():
    s, r = Sender(max_retransmits=2), Receiver()
    s.originate("user", "a", raw_text="a")
    sync = s.next_sync()
    first = r.receive(sync)                # ACK lost
    again = s.on_timeout()
    assert again == sync
    out = r.receive(again)
    assert out.kind == "resent" and out.ack == first.ack
    assert s.on_ack(out.ack).kind == "accepted" and s.static_root == r.local_root


def test_retransmit_exhaustion():
    s = Sender(max_retransmits=2)
    s.originate("user", "a", raw_text="a")
    s.next_sync()
    s.on_timeout()
    s.on_timeout()
    with pytest.raises(HCTPTransportFailure):
        s.on_timeout()
    assert s.ended and s.last_sync is None and s.queue == [] and s.pending_seq is None


def test_seq_exhaustion_ends_session():
    s = Sender()
    s.next_seq = hctp.SEQ_MAX
    s.originate("user", "last", raw_text="x")
    with pytest.raises(HCTPSessionEnded):
        s.originate("user", "over", raw_text="y")
    assert s.ended


# --------------------------------------------------------------------------- Section 7 bidirectional

def test_bidirectional_chains_are_independent():
    a, b = Endpoint(True, True), Endpoint(True, True)
    a.originate("user", "from a", raw_text="a0")      # role labels deliberately crossed
    b.originate("user", "from b", raw_text="b0")
    b.originate("agent", "from b", raw_text="b1")
    sa, sb = a.next_sync(), b.next_sync()
    ra, rb = b.receive(sa), a.receive(sb)             # both SYNCs in flight at once
    assert ra.kind == rb.kind == "accepted"
    assert a.receive(ra.ack).kind == "accepted" and b.receive(rb.ack).kind == "accepted"
    assert a.sender.static_root == b.receiver.local_root
    assert b.sender.static_root == a.receiver.local_root
    assert a.sender.static_root != b.sender.static_root
    assert a.receiver.last_block_seq == 1 and b.receiver.last_block_seq == 0
    want_a = root_over([make_block(0, "user", "a0", "from a")])
    assert a.sender.static_root == want_a


def test_fatal_on_one_chain_ends_both():
    a = Endpoint(True, True)
    a.originate("user", "x", raw_text="x")
    with pytest.raises(HCTPFatal):
        a.receive(_sync_raw(canonical_array([_blk(0)]), 0, root=b"\x22" * 32))
    assert a.ended and a.sender.ended and a.receiver.ended and a.sender.dynamic == []
    with pytest.raises(HCTPSessionEnded):
        a.next_sync()


def test_one_way_endpoints():
    tx, rx = Endpoint(True, False), Endpoint(False, True)
    assert rx.sender is None and tx.receiver is None
    tx.originate("user", "x", raw_text="x")
    out = rx.receive(tx.next_sync())
    assert out.kind == "accepted" and tx.receive(out.ack).kind == "accepted"
    assert tx.receive(_sync_raw(canonical_array([_blk(0)]), 0)).kind == "discarded"
    with pytest.raises(NHEError):
        rx.originate("user", "x", raw_text="x")
