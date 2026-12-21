# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
"""chain.py - the append-only, signed, SHA-512 hash chain (SQLite, one writer).

Every block: seq, ts, kind, payload, prev, hash, signer pubkey, signature.
  hash = SHA-512(canon({seq, ts, kind, payload, prev, signer}))
  sig  = Ed25519(signer, hash bytes)

Tamper-evident, not immutable: an edit, a deletion or a reorder breaks verify(). It does not show
that what was first written was true.

The same chain holds the audit record (turns, readings, decisions) and the soul (memories, anchors),
so one verify covers both.
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from . import crypto

GENESIS_PREV = "0" * 128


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

    @staticmethod
    def _digest(seq, ts, kind, payload, prev, signer) -> str:
        return crypto.sha512(crypto.canon({"seq": seq, "ts": ts, "kind": kind, "payload": payload,
                                          "prev": prev, "signer": signer}))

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
        digest = self._digest(seq, ts, kind, payload, prev, signer)
        sig = crypto.sign(key, bytes.fromhex(digest))
        self.db.execute("INSERT INTO blocks VALUES (?,?,?,?,?,?,?,?)",
                        (seq, ts, kind, json.dumps(payload, sort_keys=True), prev, digest, signer, sig))
        self.db.commit()
        return Block(seq, ts, kind, payload, prev, digest, signer, sig)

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

    def verify(self, allowed_signers: set[str] | None = None) -> tuple[bool, str]:
        """Recompute every hash and signature and check the links. An empty chain is a failure."""
        prev = GENESIS_PREV
        n = 0
        for b in self.blocks():
            if b.seq != n:
                return False, f"gap or reorder at seq {n} (found {b.seq})"
            if b.prev != prev:
                return False, f"broken link at seq {b.seq}"
            if self._digest(b.seq, b.ts, b.kind, b.payload, b.prev, b.signer) != b.hash:
                return False, f"block {b.seq} content was altered"
            if not crypto.verify(b.signer, bytes.fromhex(b.hash), b.sig):
                return False, f"block {b.seq} signature invalid"
            if allowed_signers is not None and b.signer not in allowed_signers:
                return False, f"block {b.seq} signed by an unknown key"
            prev = b.hash
            n += 1
        if n == 0:
            return False, "empty chain (no genesis)"
        return True, f"{n} blocks verified"
