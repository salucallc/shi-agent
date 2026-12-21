# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""hostwatch.py - the entity assesses the host it runs on and chooses what its heartbeat watches.

Rebuilt 2026-12-21 from what the spring 2026 mesh did (soul-agent.py and nexus_scanner.py on each node,
alfred_ops.health for thresholds and baselines); the original source did not survive, so this is a new
implementation of the same idea, not a port.

Three steps:
  1. fingerprint(): what this host is. Stdlib only, Linux, Windows and macOS. A probe that cannot answer
     records None and names itself in "unknown"; it never takes a default.
  2. plan(): a model reads the fingerprint and picks, from a fixed catalogue of metrics this module can
     actually collect, what to watch and at which thresholds, with a reason for each. A FLOOR of metrics
     and thresholds (from alfred_ops.health and the node collector) cannot be dropped or loosened: the
     model may add metrics and tighten thresholds, nothing else. A model answer that names a metric not in
     the catalogue, or breaks a bound, is refused whole and the floor is used, with the refusal recorded.
     The plan is signed into the chain as a `hostplan` block.
  3. sample() / beat(): read the plan's metrics, compare each with its thresholds and with a rolling
     baseline, and write the heartbeat. A metric that could not be read is "cannot_tell", which is never
     ok. A critical breach held for `sustain` samples is signed into the chain as a `host_alert` block,
     at most once per metric per cooldown.

The heartbeat (host/heartbeat.json) is what a mesh layer sends; this module sends nothing anywhere.
Endpoint latency is a TCP connect to each model endpoint's host and port, so it sees "where the mesh
interacts" without sending a request or a key.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

SCHEMA = "shi-hostprint/1"
PLAN_SCHEMA = "shi-hostplan/1"
SUSTAIN = 3            # consecutive breaching samples before a breach counts (node collector)
COOLDOWN_S = 900       # one host_alert per metric per this many seconds (node collector)
WINDOW = 60            # samples in the rolling baseline (alfred_ops.health: one hour at 60 s)
BASELINE_MIN = 12      # samples before a baseline is trusted (doctor metrics)
INTERVAL_MIN, INTERVAL_MAX, INTERVAL_DEFAULT = 15, 3600, 60
WHY_MAX = 200


# --------------------------------------------------------------------------- probes

def _run(cmd: list[str], timeout: float = 8.0) -> tuple[int, str]:
    """(returncode, stdout). A missing binary or a timeout is (-1, "")."""
    try:
        kw = {}
        if os.name == "nt":
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW: never flash a console on the desktop
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
        return r.returncode, r.stdout
    except Exception:
        return -1, ""


def _nvidia_smi() -> str | None:
    exe = shutil.which("nvidia-smi")
    if exe is None and os.path.exists("/usr/lib/wsl/lib/nvidia-smi"):  # WSL keeps it off the PATH
        exe = "/usr/lib/wsl/lib/nvidia-smi"
    return exe


def _meminfo() -> dict | None:
    try:
        out = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, rest = line.partition(":")
            out[k.strip()] = int(rest.split()[0]) * 1024
        return out
    except Exception:
        return None


def _win_mem() -> tuple[int, int] | None:
    """(total bytes, memory load percent) from GlobalMemoryStatusEx."""
    try:
        import ctypes

        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        m = MS()
        m.dwLength = ctypes.sizeof(MS)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return None
        return int(m.ullTotalPhys), int(m.dwMemoryLoad)
    except Exception:
        return None


def _machine_id() -> str | None:
    raw = None
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            raw = Path(p).read_text().strip() or None
            if raw:
                break
        except Exception:
            pass
    if raw is None and os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
                raw = str(winreg.QueryValueEx(k, "MachineGuid")[0])
        except Exception:
            raw = None
    if raw is None and sys.platform == "darwin":
        rc, out = _run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        m = re.search(r'"IOPlatformUUID" = "([^"]+)"', out) if rc == 0 else None
        raw = m.group(1) if m else None
    # Hashed, so the heartbeat can say "same machine" without carrying the machine's own identifier.
    return hashlib.sha256(b"shi-hostprint\0" + raw.encode()).hexdigest()[:16] if raw else None


LINUX_REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "ntfs", "ntfs3", "vfat", "exfat",
                 "overlay", "9p", "drvfs", "fuseblk", "nfs", "nfs4", "cifs"}


def _mounts() -> list[str] | None:
    if sys.platform.startswith("linux"):
        try:
            seen, out = set(), []
            for line in Path("/proc/mounts").read_text().splitlines():
                parts = line.split()
                if len(parts) < 3 or parts[2] not in LINUX_REAL_FS:
                    continue
                mp = parts[1].replace("\\040", " ")
                if mp.startswith(("/proc", "/sys", "/dev", "/run", "/snap", "/boot/efi")) or mp in seen:
                    continue
                seen.add(mp)
                out.append(mp)
            return sorted(out) or ["/"]
        except Exception:
            return None
    if os.name == "nt":
        try:
            import ctypes
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            out = []
            for i in range(26):
                if mask & (1 << i):
                    root = f"{chr(65 + i)}:\\"
                    if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED: not network, not removable
                        out.append(root)
            return out
        except Exception:
            return None
    return ["/"]


def _gpus() -> list[dict] | None:
    """None means nvidia-smi is there but could not be read; [] means no NVIDIA GPU on this host."""
    exe = _nvidia_smi()
    if exe is None:
        return []
    rc, out = _run([exe, "--query-gpu=index,name,memory.total,power.limit", "--format=csv,noheader,nounits"])
    if rc != 0:
        return None
    gpus = []
    for line in out.strip().splitlines():
        p = [x.strip() for x in line.split(",")]
        if len(p) < 4:
            return None
        try:
            limit = float(p[3])
        except ValueError:
            limit = None  # "[N/A]" on cards that do not report a power limit
        try:
            gpus.append({"index": int(p[0]), "name": p[1], "mem_total_mib": int(float(p[2])),
                         "power_limit_w": None if limit is None else int(limit)})
        except ValueError:
            return None
    return gpus


def _battery_linux() -> int | None:
    for b in sorted(Path("/sys/class/power_supply").glob("BAT*")):
        try:
            return int((b / "capacity").read_text().strip())
        except Exception:
            continue
    return None


def _battery_windows() -> tuple[bool, int | None] | None:
    try:
        import ctypes

        class SPS(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                        ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                        ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
        s = SPS()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
            return None
        present = s.BatteryFlag != 128 and s.BatteryFlag != 255  # 128 = no system battery, 255 = unknown
        pct = None if s.BatteryLifePercent == 255 else int(s.BatteryLifePercent)
        return present, pct
    except Exception:
        return None


def _battery_present() -> bool | None:
    if sys.platform.startswith("linux"):
        try:
            return any(Path("/sys/class/power_supply").glob("BAT*"))
        except Exception:
            return None
    if os.name == "nt":
        w = _battery_windows()
        return None if w is None else w[0]
    if sys.platform == "darwin":
        rc, out = _run(["pmset", "-g", "batt"])
        return None if rc != 0 else ("InternalBattery" in out)
    return None


def _in_container() -> bool | None:
    if os.name == "nt":
        return False
    try:
        if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
            return True
        cg = Path("/proc/1/cgroup")
        if cg.exists():
            t = cg.read_text()
            return any(w in t for w in ("docker", "kubepods", "containerd", "libpod"))
        return False
    except Exception:
        return None


def endpoints(charter: dict | None) -> list[dict]:
    """The model endpoints the entity talks to: host and port only, never a path, key or header."""
    out = []
    for m in (charter or {}).get("models") or []:
        url = str(m.get("base_url") or "")
        if url.startswith("stub://") or not url:
            continue
        u = urlparse(url)
        if not u.hostname:
            continue
        port = u.port or (443 if u.scheme == "https" else 80)
        local = u.hostname in ("localhost", "127.0.0.1", "::1") or u.hostname.endswith(".localhost")
        out.append({"name": str(m.get("name")), "host": u.hostname, "port": port, "local": local})
    return out


def fingerprint(charter: dict | None = None) -> dict:
    """What this host is. Stable facts only (no free space, no load), so its hash changes when the host
    does, not when it gets busy."""
    unknown: list[str] = []
    system = platform.system().lower() or None
    release = platform.release()
    fp: dict = {"schema": SCHEMA, "os": system, "kernel": release or None, "arch": platform.machine() or None,
                "python": platform.python_version(), "cpu_count": os.cpu_count()}
    fp["wsl"] = bool(system == "linux" and "microsoft" in release.lower())
    fp["machine_id_hash"] = _machine_id()

    mem = None
    if system == "linux":
        mi = _meminfo()
        mem = mi.get("MemTotal") if mi else None
        fp["swap_total_mib"] = (mi.get("SwapTotal", 0) // 2**20) if mi else None
    elif system == "windows":
        w = _win_mem()
        mem = w[0] if w else None
    elif system == "darwin":
        rc, out = _run(["sysctl", "-n", "hw.memsize"])
        mem = int(out.strip()) if rc == 0 and out.strip().isdigit() else None
    fp["mem_total_mib"] = None if mem is None else mem // 2**20

    mounts = _mounts()
    disks = None
    if mounts is not None:
        disks = []
        for mp in mounts:
            try:
                disks.append({"mount": mp, "total_gib": shutil.disk_usage(mp).total // 2**30})
            except Exception:
                continue
    fp["disks"] = disks
    fp["gpus"] = _gpus()
    fp["container"] = _in_container()
    docker = shutil.which("docker")
    fp["docker"] = docker is not None
    fp["battery"] = _battery_present()
    fp["loadavg"] = hasattr(os, "getloadavg")
    fp["endpoints"] = endpoints(charter)

    for k in ("os", "cpu_count", "mem_total_mib", "disks", "gpus", "container", "battery", "machine_id_hash"):
        if fp.get(k) is None:
            unknown.append(k)
    fp["unknown"] = unknown
    return fp


def fingerprint_hash(fp: dict) -> str:
    body = {k: v for k, v in fp.items() if k != "unknown"}
    # A power cap is a setting, not the host: changing it must not make the entity re-plan.
    body["gpus"] = None if fp.get("gpus") is None else [{k: v for k, v in g.items() if k != "power_limit_w"}
                                                        for g in fp["gpus"]]
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# --------------------------------------------------------------------------- the catalogue

class Metric:
    """One metric this module can collect. `high` True means a high value is bad; False means low is bad.
    floor = (warn, crit) or None: a floor metric is always watched and its thresholds cannot be loosened."""

    def __init__(self, mid, unit, meaning, lo, hi, high=True, floor=None):
        self.id, self.unit, self.meaning, self.lo, self.hi = mid, unit, meaning, lo, hi
        self.high, self.floor = high, floor

    def doc(self) -> dict:
        d = {"id": self.id, "unit": self.unit, "meaning": self.meaning, "bounds": [self.lo, self.hi],
             "bad_when": "high" if self.high else "low"}
        if self.unit == "bool":
            d["thresholds"] = "fixed: alerts when it reads 0; any warn and crit you give are replaced"
        elif self.floor:
            d["floor"] = {"warn": self.floor[0], "crit": self.floor[1]}
        return d


def catalogue(fp: dict) -> dict[str, Metric]:
    """The metrics that apply to THIS host, by id. Per-device metrics are expanded (disk_pct:/, gpu_temp_c:0)."""
    os_ = fp.get("os")
    c: list[Metric] = []
    if os_ in ("linux", "windows"):
        c.append(Metric("cpu_pct", "%", "CPU busy across all cores", 0, 100, floor=(90, 96)))
        c.append(Metric("mem_pct", "%", "physical memory in use", 0, 100, floor=(85, 93)))
    if fp.get("loadavg") and fp.get("cpu_count"):
        c.append(Metric("load_per_cpu", "ratio", "1-minute load average divided by CPU count", 0, 64))
    if os_ == "linux" and (fp.get("swap_total_mib") or 0) > 0:
        c.append(Metric("swap_pct", "%", "swap in use", 0, 100))
    if os_ == "linux":
        c.append(Metric("proc_count", "count", "processes running", 1, 10**6))
    for d in fp.get("disks") or []:
        c.append(Metric(f"disk_pct:{d['mount']}", "%", f"disk in use at {d['mount']}", 0, 100, floor=(80, 90)))
    for g in fp.get("gpus") or []:
        i = g["index"]
        c.append(Metric(f"gpu_util_pct:{i}", "%", f"GPU {i} busy ({g['name']})", 0, 100))
        c.append(Metric(f"gpu_mem_pct:{i}", "%", f"GPU {i} memory in use", 0, 100, floor=(92, 98)))
        c.append(Metric(f"gpu_temp_c:{i}", "C", f"GPU {i} temperature", 20, 110, floor=(80, 84)))
        if g.get("power_limit_w"):
            c.append(Metric(f"gpu_power_pct:{i}", "%", f"GPU {i} power draw against its limit", 0, 150,
                            floor=(92, 100)))
    if fp.get("docker"):
        c.append(Metric("docker_up", "bool", "the Docker daemon answers (1) or not (0)", 0, 1, high=False))
    if fp.get("battery"):
        c.append(Metric("battery_pct", "%", "battery charge left", 0, 100, high=False, floor=(20, 10)))
    for e in fp.get("endpoints") or []:
        c.append(Metric(f"endpoint_ms:{e['name']}", "ms",
                        f"TCP connect time to model endpoint {e['name']} ({'local' if e['local'] else 'remote'})",
                        1, 600000, floor=(1000, 5000)))
    return {m.id: m for m in c}


# --------------------------------------------------------------------------- the plan

class PlanRefused(ValueError):
    pass


def floor_plan(fp: dict) -> list[dict]:
    return [{"id": m.id, "warn": m.floor[0], "crit": m.floor[1], "why": "floor: always watched",
             "source": "floor"} for m in catalogue(fp).values() if m.floor]


def _num(v, where) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        raise PlanRefused(f"{where}: {v!r} is not a number")
    return v


def validate(raw: dict, fp: dict) -> tuple[list[dict], int, str]:
    """A model's answer, checked against the catalogue and merged with the floor. Raises PlanRefused on
    anything unmapped or out of bounds: the whole answer is refused, never patched."""
    if not isinstance(raw, dict):
        raise PlanRefused("the answer is not a JSON object")
    cat = catalogue(fp)
    iv = raw.get("interval_s", INTERVAL_DEFAULT)
    iv = _num(iv, "interval_s")
    if not INTERVAL_MIN <= iv <= INTERVAL_MAX:
        raise PlanRefused(f"interval_s {iv} is outside {INTERVAL_MIN} to {INTERVAL_MAX}")
    items = raw.get("metrics")
    if not isinstance(items, list) or not items:
        raise PlanRefused("no metrics listed")
    summary = raw.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        raise PlanRefused("no summary of the host")
    chosen: dict[str, dict] = {}
    for n, it in enumerate(items):
        if not isinstance(it, dict):
            raise PlanRefused(f"metric {n} is not an object")
        mid = it.get("id")
        if mid not in cat:
            raise PlanRefused(f"metric {mid!r} is not in this host's catalogue")
        if mid in chosen:
            raise PlanRefused(f"metric {mid!r} is listed twice")
        m = cat[mid]
        warn, crit = _num(it.get("warn"), f"{mid} warn"), _num(it.get("crit"), f"{mid} crit")
        for v in (warn, crit):
            if not m.lo <= v <= m.hi:
                raise PlanRefused(f"{mid}: threshold {v} is outside {m.lo} to {m.hi}")
        if (m.high and warn > crit) or (not m.high and warn < crit):
            raise PlanRefused(f"{mid}: warn {warn} is past crit {crit}")
        why = it.get("why")
        if not isinstance(why, str) or not why.strip():
            raise PlanRefused(f"{mid}: no reason given")
        src = "model"
        if m.unit == "bool":
            # On or off: the only meaningful line is "it reads 0". Seen live: a model gave docker_up warn 1,
            # crit 1, which would have called a running daemon critical.
            warn, crit, src = 0, 0, "model, thresholds fixed for an on/off metric"
        elif m.floor:
            fw, fc = m.floor
            looser = (lambda a, b: a > b) if m.high else (lambda a, b: a < b)
            if looser(warn, fw) or looser(crit, fc):
                warn = min(warn, fw) if m.high else max(warn, fw)
                crit = min(crit, fc) if m.high else max(crit, fc)
                src = "model, tightened to the floor"
        chosen[mid] = {"id": mid, "warn": warn, "crit": crit, "why": " ".join(why.split())[:WHY_MAX],
                       "source": src}
    for f in floor_plan(fp):
        if f["id"] not in chosen:
            chosen[f["id"]] = dict(f, why="floor: always watched; the model did not list it",
                                   source="floor, added")
    order = list(cat)
    return sorted(chosen.values(), key=lambda x: order.index(x["id"])), int(iv), " ".join(summary.split())[:400]


PROMPT = """You are assessing the host an AI entity runs on, to decide what its health heartbeat watches.

The host's fingerprint:
{fp}

The metrics that can be collected on THIS host (choose only from these ids):
{cat}

Rules:
- Choose the metrics that matter for this host and say why for each, in one short sentence.
- Set warn and crit thresholds inside each metric's bounds. For bad_when "high", warn <= crit; for "low", warn >= crit.
- Metrics with a floor are always watched and their thresholds cannot be looser than the floor; you may tighten them.
- Pick interval_s, the seconds between samples, from {imin} to {imax}.
- Answer with one JSON object and nothing else:
{{"summary": "<one sentence on what this host is and what matters most>", "interval_s": <int>,
 "metrics": [{{"id": "<id>", "warn": <number>, "crit": <number>, "why": "<reason>"}}]}}"""


def _json_from(text: str) -> dict:
    t = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    if m:
        t = m.group(1)
    else:
        a, b = t.find("{"), t.rfind("}")
        if a < 0 or b < a:
            raise PlanRefused("no JSON object in the answer")
        t = t[a:b + 1]
    try:
        return json.loads(t)
    except json.JSONDecodeError as exc:
        raise PlanRefused(f"the answer is not valid JSON: {exc.msg}") from None


def assess(fp: dict, model_entries: list[dict], ask=None) -> dict:
    """The model's plan, or the floor with the reason the model's plan was not used."""
    from . import models as models_mod
    ask = ask or models_mod.ask
    cat = catalogue(fp)
    fp_view = {k: v for k, v in fp.items() if k != "machine_id_hash"}
    prompt = PROMPT.format(fp=json.dumps(fp_view, indent=1), cat=json.dumps([m.doc() for m in cat.values()], indent=1),
                           imin=INTERVAL_MIN, imax=INTERVAL_MAX)
    out = {"schema": PLAN_SCHEMA, "fingerprint_hash": fingerprint_hash(fp), "made_at": time.time()}
    if not model_entries:
        return dict(out, source="floor", refused="no model configured", metrics=floor_plan(fp),
                    interval_s=INTERVAL_DEFAULT, summary=None, model=None, tried=[], prompt_sha256=None, answer=None)
    try:
        ans = ask(model_entries, [{"role": "user", "content": prompt}])
    except Exception as exc:
        tried = exc.args[0] if exc.args and isinstance(exc.args[0], list) else [{"error": str(exc)[:200]}]
        return dict(out, source="floor", refused="no model answered", metrics=floor_plan(fp),
                    interval_s=INTERVAL_DEFAULT, summary=None, model=None, tried=tried,
                    prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest(), answer=None)
    base = dict(out, model=ans.model, tried=ans.tried, usage=ans.usage,
                prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest(), answer=ans.text[:8000])
    try:
        metrics, iv, summary = validate(_json_from(ans.text), fp)
    except PlanRefused as exc:
        return dict(base, source="floor", refused=f"the model's plan was refused: {exc}", metrics=floor_plan(fp),
                    interval_s=INTERVAL_DEFAULT, summary=None)
    return dict(base, source="model", refused=None, metrics=metrics, interval_s=iv, summary=summary)


def current_plan(chain) -> tuple[int, dict] | None:
    b = chain.blocks(kind="hostplan", limit=1, newest_first=True)
    return (b[0].seq, b[0].payload) if b else None


def make_plan(ent, ask=None, floor_only: bool = False) -> tuple[int, dict]:
    """Fingerprint the host, ask the entity's models, sign the plan into the chain."""
    from . import speak
    fp = fingerprint(ent.charter)
    from . import models as models_mod
    # Choosing what to watch is reasoning work: give each model the reviewer's answer budget, not the
    # writer's, or a reasoning model spends it all thinking (seen live: "finish_reason length").
    entries = [dict(m, max_tokens=models_mod.review_tokens(m)[0]) for m in ent.charter.get("models") or []]
    plan = assess(fp, [] if floor_only else entries, ask=ask)
    if floor_only:
        plan["refused"] = "floor only, as asked"
    prev = current_plan(ent.chain)
    payload = {"fingerprint": fp, **plan, "replaces": prev[0] if prev else None}
    b = ent.chain.append("hostplan", payload, ent.operating_key)
    if plan.get("model") and speak.enrolled(ent.home):
        m = {x["name"]: x for x in ent.charter.get("models") or []}.get(plan["model"], {})
        u = plan.get("usage") or {}
        speak.audit_append(ent.home, f"block-{b.seq}.0", "reasoning", (plan.get("answer") or "").encode("utf-8"),
                           provider=m.get("base_url"), model=m.get("model") or plan["model"],
                           token_count=u.get("total_tokens") if m.get("base_url") else None)
    return b.seq, payload


# --------------------------------------------------------------------------- sampling

_prev_cpu: dict = {}


def _cpu_pct() -> float | None:
    if sys.platform.startswith("linux"):
        def read():
            f = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
            return sum(f), f[3] + (f[4] if len(f) > 4 else 0)
    elif os.name == "nt":
        import ctypes

        def read():
            i, k, u = ctypes.c_ulonglong(), ctypes.c_ulonglong(), ctypes.c_ulonglong()
            if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(i), ctypes.byref(k), ctypes.byref(u)):
                raise OSError("GetSystemTimes failed")
            return k.value + u.value, i.value  # kernel time includes idle time
    else:
        return None
    try:
        t0, i0 = read()
        time.sleep(0.5)
        t1, i1 = read()
        dt = t1 - t0
        return None if dt <= 0 else round(100.0 * (1 - (i1 - i0) / dt), 1)
    except Exception:
        return None


def _gpu_readings() -> dict[int, dict] | None:
    exe = _nvidia_smi()
    if exe is None:
        return None
    rc, out = _run([exe, "--query-gpu=index,utilization.gpu,memory.used,memory.total,temperature.gpu,"
                         "power.draw,power.limit", "--format=csv,noheader,nounits"])
    if rc != 0:
        return None
    res = {}
    for line in out.strip().splitlines():
        p = [x.strip() for x in line.split(",")]

        def f(x):
            try:
                return float(x)
            except ValueError:
                return None
        if len(p) < 7:
            continue
        idx = int(p[0])
        used, total, draw, limit = f(p[2]), f(p[3]), f(p[5]), f(p[6])
        res[idx] = {"util": f(p[1]), "mem_pct": round(100 * used / total, 1) if used is not None and total else None,
                    "temp": f(p[4]), "power_pct": round(100 * draw / limit, 1) if draw is not None and limit else None}
    return res


def _tcp_ms(host: str, port: int, timeout: float = 5.0) -> tuple[float | None, str | None]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return round((time.perf_counter() - t0) * 1000, 1), None
    except OSError as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:120]}"


def read_metrics(ids: list[str], fp: dict) -> tuple[dict, dict]:
    """(values, errors). A metric that cannot be read has value None and an error saying why."""
    vals: dict = {}
    errs: dict = {}
    want = set(ids)
    os_ = fp.get("os")
    mi = _meminfo() if os_ == "linux" else None
    gpu = _gpu_readings() if any(i.startswith("gpu_") for i in want) else None
    eps = {e["name"]: e for e in fp.get("endpoints") or []}
    for mid in ids:
        v, err = None, None
        try:
            if mid == "cpu_pct":
                v = _cpu_pct()
            elif mid == "mem_pct":
                if mi:
                    v = round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1)
                elif os_ == "windows":
                    w = _win_mem()
                    v = None if w is None else float(w[1])
            elif mid == "swap_pct":
                if mi and mi.get("SwapTotal"):
                    v = round(100 * (1 - mi["SwapFree"] / mi["SwapTotal"]), 1)
            elif mid == "load_per_cpu":
                v = round(os.getloadavg()[0] / (os.cpu_count() or 1), 2)
            elif mid == "proc_count":
                v = sum(1 for p in Path("/proc").iterdir() if p.name.isdigit())
            elif mid.startswith("disk_pct:"):
                u = shutil.disk_usage(mid.split(":", 1)[1])
                v = round(100 * u.used / u.total, 1)
            elif mid.startswith("gpu_"):
                kind, idx = mid.split(":")
                g = (gpu or {}).get(int(idx))
                if g is None:
                    err = "nvidia-smi did not report this GPU"
                else:
                    v = g[{"gpu_util_pct": "util", "gpu_mem_pct": "mem_pct", "gpu_temp_c": "temp",
                           "gpu_power_pct": "power_pct"}[kind]]
            elif mid == "docker_up":
                rc, _ = _run(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=10)
                v = 1 if rc == 0 else 0
            elif mid == "battery_pct":
                if os_ == "linux":
                    v = _battery_linux()
                elif os_ == "windows":
                    w = _battery_windows()
                    v = None if w is None else w[1]
            elif mid.startswith("endpoint_ms:"):
                e = eps.get(mid.split(":", 1)[1])
                if e is None:
                    err = "this endpoint is no longer in the charter"
                else:
                    v, err = _tcp_ms(e["host"], e["port"])
            else:
                err = "not a metric this module collects"
        except Exception as exc:
            v, err = None, f"{type(exc).__name__}: {str(exc)[:120]}"
        if v is None and err is None:
            err = "the probe gave no reading on this host"
        vals[mid] = v
        if err:
            errs[mid] = err
    return vals, errs


# --------------------------------------------------------------------------- judging a sample

RANK = {"ok": 0, "warn": 1, "cannot_tell": 2, "crit": 3}


def level(value, m: dict, high: bool) -> str:
    if value is None:
        return "cannot_tell"
    if high:
        return "crit" if value >= m["crit"] else "warn" if value >= m["warn"] else "ok"
    return "crit" if value <= m["crit"] else "warn" if value <= m["warn"] else "ok"


def baseline(history: list[dict], mid: str) -> dict | None:
    xs = sorted(h["values"][mid] for h in history[-WINDOW:]
                if isinstance(h.get("values", {}).get(mid), (int, float)))
    if len(xs) < BASELINE_MIN:
        return None

    def pct(q):
        k = (len(xs) - 1) * q
        lo, hi = math.floor(k), math.ceil(k)
        return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)
    return {"n": len(xs), "p5": round(pct(0.05), 2), "p50": round(pct(0.5), 2), "p95": round(pct(0.95), 2)}


def anomalous(value, b: dict | None, high: bool) -> bool:
    """Far outside this host's own normal, whatever the thresholds say."""
    if value is None or b is None:
        return False
    spread = max(b["p95"] - b["p5"], 1e-9)
    if high:
        return value > b["p95"] + 2 * spread and value > b["p95"] * 1.25
    return value < b["p5"] - 2 * spread and value < b["p5"] * 0.75


def judge(plan: dict, fp: dict, vals: dict, history: list[dict]) -> dict:
    cat = catalogue(fp)
    out = {}
    for m in plan["metrics"]:
        mid = m["id"]
        spec = cat.get(mid)
        high = spec.high if spec else True
        lv = level(vals.get(mid), m, high)
        run = 1
        for h in reversed(history):
            if h.get("levels", {}).get(mid, {}).get("level") == lv and lv not in ("ok",):
                run += 1
            else:
                break
        b = baseline(history, mid)
        out[mid] = {"level": lv, "value": vals.get(mid), "run": run if lv != "ok" else 0,
                    "sustained": lv in ("warn", "crit", "cannot_tell") and run >= SUSTAIN,
                    "baseline": b, "anomaly": anomalous(vals.get(mid), b, high)}
    return out


# --------------------------------------------------------------------------- the heartbeat

def host_dir(home: Path) -> Path:
    return Path(home) / "host"


def history(home: Path, n: int = WINDOW) -> list[dict]:
    p = host_dir(home) / "samples.jsonl"
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines()[-n:]:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue  # a torn last line after a crash; the rest of the record still reads
    return out


def _atomic_write(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def beat(ent, read=None, now: float | None = None) -> dict:
    """One heartbeat: read the plan's metrics, judge them, write the record, sign sustained critical
    breaches. Re-plans first when the host's fingerprint no longer matches the plan's."""
    read = read or read_metrics
    now = time.time() if now is None else now
    cp = current_plan(ent.chain)
    fp = fingerprint(ent.charter)
    fph = fingerprint_hash(fp)
    replanned = False
    # A probe that fails for a moment (nvidia-smi under load, seen live) is not the host changing: re-plan
    # only when every fact the plan knew is still readable and something differs. The unreadable facts are
    # reported in the heartbeat, and the metrics behind them read as cannot_tell.
    newly_unknown = sorted(set(fp.get("unknown") or []) - set((cp[1].get("fingerprint") or {}).get("unknown") or [])) \
        if cp else []
    if cp is None or (cp[1].get("fingerprint_hash") != fph and not newly_unknown):
        make_plan(ent)
        cp = current_plan(ent.chain)
        replanned = True
    seq, plan = cp
    hist = history(ent.home)
    vals, errs = read([m["id"] for m in plan["metrics"]], fp)
    levels = judge(plan, fp, vals, hist)
    rec = {"ts": now, "plan": seq, "fingerprint_hash": fph, "values": vals, "errors": errs,
           "levels": {k: {"level": v["level"]} for k, v in levels.items()}}
    hd = host_dir(ent.home)
    hd.mkdir(parents=True, exist_ok=True)
    with open(hd / "samples.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

    alerted = []
    last = {}
    for b in ent.chain.blocks(kind="host_alert", limit=200, newest_first=True):
        last.setdefault(b.payload.get("metric"), b.payload.get("at", b.ts))
    for mid, st in levels.items():
        if st["level"] in ("crit", "cannot_tell") and st["sustained"] and now - last.get(mid, 0) >= COOLDOWN_S:
            m = next(x for x in plan["metrics"] if x["id"] == mid)
            ent.chain.append("host_alert", {"metric": mid, "at": now, "level": st["level"], "value": st["value"],
                                            "error": errs.get(mid), "crit": m["crit"],
                                            "run": st["run"], "plan": seq, "why_watched": m["why"]},
                             ent.operating_key)
            alerted.append(mid)
    worst = max((st["level"] for st in levels.values()), key=RANK.get, default="ok")
    hb = {"schema": "shi-heartbeat/1", "entity": ent.charter["name"], "ts": now, "status": worst,
          "plan": seq, "plan_source": plan.get("source"), "interval_s": plan.get("interval_s"),
          "replanned": replanned, "fingerprint_hash": fph, "fingerprint_unreadable": newly_unknown,
          "host": {k: fp.get(k) for k in ("os", "kernel", "arch", "cpu_count", "mem_total_mib", "wsl", "container",
                                          "machine_id_hash")},
          "gpus": [g["name"] for g in fp.get("gpus") or []],
          "metrics": levels, "errors": errs, "alerted": alerted}
    _atomic_write(hd / "heartbeat.json", hb)
    return hb


def read_heartbeat(home: Path) -> dict | None:
    p = host_dir(home) / "heartbeat.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
