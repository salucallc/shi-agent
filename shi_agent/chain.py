# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""chain.py - the append-only, signed, SHA-512 hash chain (SQLite, one writer).

Every block: seq, ts, kind, payload, prev, hash, signer pubkey, signature.
  format 2 (genesis payload "chain_format": 2, every entity born from 0.1.1 on):
    hash = SHA-512(canon({v: 2, seq, ts, kind, payload_hash, prev, signer})),
    payload_hash = SHA-512(canon(payload)), so a stranger holding only the audit export can recompute
    the hash and check seq, time, kind and link without seeing the content.
  format 1 (older entities): hash = SHA-512(canon({seq, ts, kind, payload, prev, signer})).
  sig  = Ed25519(signer, hash bytes)

Who may sign what (SIGNER_POLICY, checked by verify() when it knows the DRI's key): genesis, amend,
decision, resume and nhe blocks only by the DRI; a memory that claims the DRI as its source only by
the DRI; anchors only by the DRI, apart from the two genesis writes at seq 1 and 2. Everything else
by the DRI or the operating key.

The head anchor (chain.head, beside chain.db) records the newest seq and hash, signed by the key that
wrote it. A chain shorter than its anchor is a truncation. What it does not cover: someone holding the
operating key (stored unencrypted, by design) can rewrite the anchor, and a rollback of both files to
an older copy matches itself. For those, keep the head hash the CLI prints (`shi-agent verify`) and
compare it later (`shi-agent verify --head HASH`).

Tamper-evident, not immutable: an edit, a reorder, a deletion inside the chain, or a truncation below
the anchor breaks verify(). It does not show that what was first written was true.

The same chain holds the audit record (turns, readings, decisions) and the soul (memories, anchors),
so one verify covers both.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from . import crypto

GENESIS_PREV = "0" * 128
CHAIN_FORMAT = 2
DRI_ONLY = {"genesis", "amend", "decision", "resume", "nhe"}


def signer_problem(seq: int, kind: str, payload: dict, signer: str, dri_pub: str) -> str | None:
    """None if `signer` may sign this block, else the reason it may not (SIGNER_POLICY above)."""
    if signer == dri_pub:
        return None
    if kind in DRI_ONLY:
        return f"block {seq} ({kind}) is not signed by the DRI"
    if kind == "memory" and ("dri" in (payload.get("source"), payload.get("trust"))):
        return f"block {seq} claims the DRI as its source but is not signed by the DRI"
    if kind == "anchor" and seq not in (1, 2):
        return f"block {seq} (anchor) is not signed by the DRI"
    return None


def digest(fmt: int, seq, ts, kind, payload, prev, signer) -> str:
    if fmt == 2:
        return digest_v2(seq, ts, kind, crypto.sha512(crypto.canon(payload)), prev, signer)
    if fmt == 1:
        return crypto.sha512(crypto.canon({"seq": seq, "ts": ts, "kind": kind, "payload": payload,
                                          "prev": prev, "signer": signer}))
    raise ValueError(f"unknown chain format {fmt!r}")


def digest_v2(seq, ts, kind, payload_hash, prev, signer) -> str:
    return crypto.sha512(crypto.canon({"v": 2, "seq": seq, "ts": ts, "kind": kind,
                                      "payload_hash": payload_hash, "prev": prev, "signer": signer}))


def _anchor_msg(seq: int, h: str) -> bytes:
    return bytes.fromhex(crypto.sha512(crypto.canon({"head_seq": seq, "head_hash": h})))


@dataclass
class Block:
    seq: int
    ts: float
    kind: str
    payload: dict
    prev: str
    hash: str
    signer: str
    sig: str


class Chain:
    def __init__(self, path: Path, readonly: bool = False):
        self.path = Path(path)
        self.readonly = readonly
        if readonly:
            # The console's door: SQLite itself refuses every write on this connection.
            if not self.path.exists():
                raise FileNotFoundError(self.path)
            self.db = sqlite3.connect(f"file:{self.path.resolve().as_posix()}?mode=ro", uri=True)
            return
        self.db = sqlite3.connect(self.path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS blocks (seq INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,"
            " payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, signer TEXT NOT NULL,"
            " sig TEXT NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS blocks_kind ON blocks(kind)")
        self.db.commit()

    def close(self):
        self.db.close()

    @property
    def anchor_path(self) -> Path:
        return self.path.with_name(self.path.stem + ".head")

    def format(self) -> int:
        g = self.genesis()
        return int(g.payload.get("chain_format", 1)) if g else CHAIN_FORMAT

    def read_anchor(self) -> dict | None:
        try:
            return json.loads(self.anchor_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    def _write_anchor(self, b: "Block", key) -> None:
        a = {"head_seq": b.seq, "head_hash": b.hash, "signer": crypto.pub_hex(key),
             "sig": crypto.sign(key, _anchor_msg(b.seq, b.hash))}
        tmp = self.anchor_path.with_name(self.anchor_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(a, fh)
        os.replace(tmp, self.anchor_path)

    def head(self) -> Block | None:
        row = self.db.execute("SELECT * FROM blocks ORDER BY seq DESC LIMIT 1").fetchone()
        return self._row(row) if row else None

    def append(self, kind: str, payload: dict, key) -> Block:
        if self.readonly:
            raise PermissionError("read-only chain")
        h = self.head()
        seq = 0 if h is None else h.seq + 1
        prev = GENESIS_PREV if h is None else h.hash
        if seq == 0 and kind != "genesis":
            raise ValueError("block 0 must be the genesis block")
        ts = round(time.time(), 6)
        signer = crypto.pub_hex(key)
        fmt = int(payload.get("chain_format", 1)) if seq == 0 else self.format()
        dg = digest(fmt, seq, ts, kind, payload, prev, signer)
        sig = crypto.sign(key, bytes.fromhex(dg))
        self.db.execute("INSERT INTO blocks VALUES (?,?,?,?,?,?,?,?)",
                        (seq, ts, kind, json.dumps(payload, sort_keys=True), prev, dg, signer, sig))
        self.db.commit()
        b = Block(seq, ts, kind, payload, prev, dg, signer, sig)
        self._write_anchor(b, key)
        return b

    @staticmethod
    def _row(r) -> Block:
        return Block(r[0], r[1], r[2], json.loads(r[3]), r[4], r[5], r[6], r[7])

    def blocks(self, kind: str | None = None, limit: int | None = None, newest_first: bool = False,
               offset: int = 0):
        q = "SELECT * FROM blocks" + (" WHERE kind=?" if kind else "") + \
            (" ORDER BY seq DESC" if newest_first else " ORDER BY seq")
        if limit:
            q += f" LIMIT {int(limit)} OFFSET {int(offset)}"
        return [self._row(r) for r in self.db.execute(q, (kind,) if kind else ())]

    def block(self, seq: int) -> Block | None:
        row = self.db.execute("SELECT * FROM blocks WHERE seq=?", (int(seq),)).fetchone()
        return self._row(row) if row else None

    def count(self, kind: str | None = None) -> int:
        q = "SELECT COUNT(*) FROM blocks" + (" WHERE kind=?" if kind else "")
        return self.db.execute(q, (kind,) if kind else ()).fetchone()[0]

    def genesis(self) -> Block | None:
        row = self.db.execute("SELECT * FROM blocks WHERE seq=0").fetchone()
        return self._row(row) if row else None

    def verify(self, allowed_signers: set[str] | None = None, dri_pub: str | None = None,
               head: str | None = None) -> tuple[bool, str]:
        """Recompute every hash and signature, check the links, who signed what (when `dri_pub` is
        given) and the head anchor. `head` is a hash the DRI kept from an earlier verify: it must still
        be in the chain. An empty chain is a failure."""
        prev = GENESIS_PREV
        n = 0
        fmt = self.format()
        seen = {}
        for b in self.blocks():
            if b.seq != n:
                return False, f"gap or reorder at seq {n} (found {b.seq})"
            if b.prev != prev:
                return False, f"broken link at seq {b.seq}"
            if digest(fmt, b.seq, b.ts, b.kind, b.payload, b.prev, b.signer) != b.hash:
                return False, f"block {b.seq} content was altered"
            if not crypto.verify(b.signer, bytes.fromhex(b.hash), b.sig):
                return False, f"block {b.seq} signature invalid"
            if allowed_signers is not None and b.signer not in allowed_signers:
                return False, f"block {b.seq} signed by an unknown key"
            if dri_pub is not None:
                why = signer_problem(b.seq, b.kind, b.payload, b.signer, dri_pub)
                if why:
                    return False, why
            seen[b.seq] = b.hash
            prev = b.hash
            n += 1
        if n == 0:
            return False, "empty chain (no genesis)"
        a = self.read_anchor()
        if a is None:
            if fmt >= 2:
                return False, "the head anchor (chain.head) is missing"
            note = "; no head anchor yet (an older entity: the next write creates it)"
        else:
            try:
                ok = crypto.verify(a["signer"], _anchor_msg(int(a["head_seq"]), a["head_hash"]), a["sig"])
            except Exception:
                ok = False
            if not ok or (allowed_signers is not None and a["signer"] not in allowed_signers):
                return False, "the head anchor is not validly signed"
            if seen.get(int(a["head_seq"])) != a["head_hash"]:
                return False, (f"the chain ends before its head anchor (block {a['head_seq']}): "
                               "blocks were removed")
            note = ""
        if head is not None and head not in seen.values():
            return False, "the head you kept is not in this chain: blocks were removed or replaced"
        return True, f"{n} blocks verified{note}"
