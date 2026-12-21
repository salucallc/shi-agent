"""The entity assesses its host and chooses what its heartbeat watches. Each guarantee in hostwatch.py has a
test that fails when the guarantee is broken; host facts are synthetic so the tests mean the same on any
machine, plus one real-probe test that only checks shape and bounds."""
import json

import pytest
import yaml

from shi_agent import hostwatch as hw, models, speak
from shi_agent.console import View, page_host
from shi_agent.genesis import genesis
from shi_agent.home import gate_report, open_entity
from shi_agent.models import Answer, AllModelsFailed
from shi_agent.observe import alerts

PASS = "correct horse battery"

LINUX_GPU = {"schema": hw.SCHEMA, "os": "linux", "kernel": "6.8.0", "arch": "x86_64", "python": "3.12.3",
             "cpu_count": 8, "wsl": False, "machine_id_hash": "ab" * 8, "swap_total_mib": 2048,
             "mem_total_mib": 32000, "disks": [{"mount": "/", "total_gib": 500}],
             "gpus": [{"index": 0, "name": "RTX", "mem_total_mib": 24000, "power_limit_w": 350}],
             "container": False, "docker": True, "battery": True, "loadavg": True,
             "endpoints": [{"name": "ollama", "host": "127.0.0.1", "port": 11434, "local": True}], "unknown": []}


def fp(**kw):
    return json.loads(json.dumps(dict(LINUX_GPU, **kw)))


def good_answer(f=None):
    return {"summary": "A GPU box serving a local model.", "interval_s": 30, "metrics": [
        {"id": "gpu_temp_c:0", "warn": 78, "crit": 83, "why": "The model runs on this GPU."},
        {"id": "gpu_util_pct:0", "warn": 97, "crit": 100, "why": "Saturation slows replies."},
        {"id": "endpoint_ms:ollama", "warn": 200, "crit": 1000, "why": "The entity's only model is here."}]}


# --------------------------------------------------------------------------- fingerprint

def test_unreadable_probe_is_unknown_not_a_default(monkeypatch):
    monkeypatch.setattr(hw.platform, "system", lambda: "Linux")
    monkeypatch.setattr(hw, "_meminfo", lambda: None)
    monkeypatch.setattr(hw, "_mounts", lambda: None)
    monkeypatch.setattr(hw, "_gpus", lambda: None)
    f = hw.fingerprint()
    assert f["mem_total_mib"] is None and f["disks"] is None and f["gpus"] is None
    assert {"mem_total_mib", "disks", "gpus"} <= set(f["unknown"])


def test_hash_ignores_power_cap_but_not_hardware():
    a = fp()
    b = fp(gpus=[dict(LINUX_GPU["gpus"][0], power_limit_w=250)])
    c = fp(gpus=LINUX_GPU["gpus"] + [{"index": 1, "name": "RTX", "mem_total_mib": 24000, "power_limit_w": 350}])
    assert hw.fingerprint_hash(a) == hw.fingerprint_hash(b)
    assert hw.fingerprint_hash(a) != hw.fingerprint_hash(c)
    assert hw.fingerprint_hash(a) != hw.fingerprint_hash(fp(mem_total_mib=64000))


def test_endpoints_carry_host_and_port_only():
    ch = {"models": [{"name": "cloud", "base_url": "https://api.example.com/v1?key=SECRET", "api_key_env": "K"},
                     {"name": "local", "base_url": "http://localhost:8000/v1"},
                     {"name": "stub", "base_url": "stub://"}]}
    eps = hw.endpoints(ch)
    assert eps == [{"name": "cloud", "host": "api.example.com", "port": 443, "local": False},
                   {"name": "local", "host": "localhost", "port": 8000, "local": True}]
    assert "SECRET" not in json.dumps(eps)


def test_catalogue_follows_the_host():
    full = set(hw.catalogue(fp()))
    assert {"cpu_pct", "mem_pct", "load_per_cpu", "swap_pct", "proc_count", "disk_pct:/", "gpu_util_pct:0",
            "gpu_mem_pct:0", "gpu_temp_c:0", "gpu_power_pct:0", "docker_up", "battery_pct",
            "endpoint_ms:ollama"} == full
    bare = set(hw.catalogue(fp(gpus=[], docker=False, battery=False, endpoints=[], swap_total_mib=0)))
    assert not any(i.startswith(("gpu_", "endpoint_", "battery", "docker", "swap")) for i in bare)
    win = set(hw.catalogue(fp(os="windows", loadavg=False, disks=[{"mount": "C:\\", "total_gib": 1}])))
    assert "proc_count" not in win and "load_per_cpu" not in win and "disk_pct:C:\\" in win


# --------------------------------------------------------------------------- the plan

def test_good_plan_is_merged_with_the_floor():
    metrics, iv, summary = hw.validate(good_answer(), fp())
    by = {m["id"]: m for m in metrics}
    assert iv == 30 and summary.startswith("A GPU box")
    assert by["gpu_util_pct:0"]["source"] == "model"
    floor_ids = {m["id"] for m in hw.floor_plan(fp())}
    assert floor_ids <= set(by), "every floor metric is watched even when the model leaves it out"
    assert by["cpu_pct"]["source"] == "floor, added" and by["cpu_pct"]["crit"] == 96
    assert by["gpu_temp_c:0"] == {"id": "gpu_temp_c:0", "warn": 78, "crit": 83,
                                  "why": "The model runs on this GPU.", "source": "model"}  # tighter: kept


def test_looser_than_floor_is_tightened_both_directions():
    a = good_answer()
    a["metrics"] = [{"id": "gpu_temp_c:0", "warn": 95, "crit": 105, "why": "hot is fine"},
                    {"id": "battery_pct", "warn": 5, "crit": 2, "why": "low is fine"}]
    by = {m["id"]: m for m in hw.validate(a, fp())[0]}
    assert (by["gpu_temp_c:0"]["warn"], by["gpu_temp_c:0"]["crit"]) == (80, 84)
    assert (by["battery_pct"]["warn"], by["battery_pct"]["crit"]) == (20, 10)
    assert by["battery_pct"]["source"] == "model, tightened to the floor"


def test_on_off_metric_alerts_only_at_zero():
    a = good_answer()
    a["metrics"].append({"id": "docker_up", "warn": 1, "crit": 1, "why": "containers matter"})
    d = {m["id"]: m for m in hw.validate(a, fp())[0]}["docker_up"]
    assert (d["warn"], d["crit"]) == (0, 0)
    assert hw.level(1, d, False) == "ok" and hw.level(0, d, False) == "crit"


@pytest.mark.parametrize("mutate,why", [
    (lambda a: a["metrics"].append({"id": "fan_rpm", "warn": 1, "crit": 2, "why": "x"}), "not in this host"),
    (lambda a: a["metrics"].append(dict(a["metrics"][0])), "twice"),
    (lambda a: a["metrics"][0].update(crit=500), "outside"),
    (lambda a: a["metrics"][0].update(warn=90, crit=80), "past crit"),
    (lambda a: a["metrics"][0].update(why=" "), "no reason"),
    (lambda a: a["metrics"][0].update(warn=True), "not a number"),
    (lambda a: a["metrics"][0].update(warn=float("nan")), "not a number"),
    (lambda a: a.update(interval_s=5), "interval_s"),
    (lambda a: a.update(metrics=[]), "no metrics"),
    (lambda a: a.pop("summary"), "no summary"),
])
def test_bad_answers_are_refused_whole(mutate, why):
    a = good_answer()
    mutate(a)
    with pytest.raises(hw.PlanRefused, match=why):
        hw.validate(a, fp())


def test_metric_for_hardware_this_host_lacks_is_refused():
    with pytest.raises(hw.PlanRefused, match="gpu_temp_c:0"):
        hw.validate(good_answer(), fp(gpus=[]))


def _ask_with(text):
    def ask(entries, messages):
        assert "machine_id_hash" not in messages[0]["content"]
        return Answer(text, entries[0]["name"], [], 5, {"total_tokens": 42})
    return ask


def test_assess_uses_the_model_or_says_why_not():
    entries = [{"name": "m", "base_url": "stub://", "model": "x"}]
    ok = hw.assess(fp(), entries, ask=_ask_with("Sure:\n```json\n" + json.dumps(good_answer()) + "\n```"))
    assert ok["source"] == "model" and ok["refused"] is None and ok["model"] == "m"
    bad = hw.assess(fp(), entries, ask=_ask_with('{"summary": "x", "metrics": [{"id": "nope"}]}'))
    assert bad["source"] == "floor" and "refused" in bad["refused"] and bad["metrics"] == hw.floor_plan(fp())

    def down(entries, messages):
        raise AllModelsFailed([{"model": "m", "error": "ConnectError"}])
    gone = hw.assess(fp(), entries, ask=down)
    assert gone["source"] == "floor" and gone["refused"] == "no model answered" and gone["tried"][0]["model"] == "m"
    none = hw.assess(fp(), [])
    assert none["source"] == "floor" and none["refused"] == "no model configured"


# --------------------------------------------------------------------------- judging

def test_levels_and_cannot_tell():
    m = {"warn": 80, "crit": 90}
    assert [hw.level(v, m, True) for v in (10, 80, 95, None)] == ["ok", "warn", "crit", "cannot_tell"]
    lo = {"warn": 20, "crit": 10}
    assert [hw.level(v, lo, False) for v in (50, 20, 5)] == ["ok", "warn", "crit"]


def test_baseline_needs_enough_samples_and_flags_far_readings():
    hist = [{"values": {"x": 50 + (i % 3)}} for i in range(hw.BASELINE_MIN - 1)]
    assert hw.baseline(hist, "x") is None
    hist += [{"values": {"x": 51}}] * 5
    b = hw.baseline(hist, "x")
    assert b["n"] == hw.BASELINE_MIN + 4 and 50 <= b["p50"] <= 52
    assert hw.anomalous(95, b, True) and not hw.anomalous(52, b, True)
    assert hw.anomalous(5, b, False) and not hw.anomalous(None, b, True)


# --------------------------------------------------------------------------- the entity

def charter(tmp_path):
    c = {"name": "watcher", "dri": "Test DRI", "mode": "observe", "principles": ["Be brief."],
         "models": [{"name": "writer", "base_url": "stub://", "model": "w", "role": "reply"},
                    {"name": "reviewer", "base_url": "stub://", "model": "r", "role": "review"}]}
    p = tmp_path / "charter.yaml"
    p.write_text(yaml.safe_dump(c), encoding="utf-8")
    return p


@pytest.fixture
def ent(tmp_path, monkeypatch):
    h = tmp_path / "home"
    genesis(h, charter(tmp_path), PASS)
    host = {"fp": fp()}
    monkeypatch.setattr(hw, "fingerprint", lambda charter=None: host["fp"])
    monkeypatch.setattr(models, "STUB", lambda e, m: json.dumps(good_answer()))
    e = open_entity(h)
    e._host = host
    yield e
    e.chain.close()


def reader(seq):
    it = iter(seq)

    def read(ids, f):
        v = next(it)
        calm = {"docker_up": 1, "battery_pct": 80}  # low is bad for these two
        vals = {i: v.get(i, calm.get(i, 10)) for i in ids}
        return vals, {i: "probe failed" for i, x in vals.items() if x is None}
    return read


def test_plan_is_signed_and_its_model_call_audited(ent):
    before = speak.status(ent.home, ent.chain).audit_entries
    seq, plan = hw.make_plan(ent)
    b = ent.chain.block(seq)
    assert b.kind == "hostplan" and b.signer == ent.op_pub and plan["source"] == "model"
    assert b.payload["fingerprint_hash"] == hw.fingerprint_hash(ent._host["fp"])
    assert ent.chain.verify()[0]
    assert speak.status(ent.home, ent.chain).audit_entries == before + 1
    checks, _ = gate_report(ent.home, ent.chain)
    assert all(c.ok is True for c in checks), [c for c in checks if c.ok is not True]
    seq2, p2 = hw.make_plan(ent, floor_only=True)
    assert p2["source"] == "floor" and p2["replaces"] == seq and hw.current_plan(ent.chain)[0] == seq2


def test_plan_gives_models_the_reasoning_budget(ent, monkeypatch):
    seen = []
    monkeypatch.setattr(models, "STUB", lambda e, m: seen.append(e["max_tokens"]) or json.dumps(good_answer()))
    hw.make_plan(ent)
    assert seen == [models.REVIEW_MAX_TOKENS]


def test_sustained_crit_is_signed_once_per_cooldown(ent):
    hot = {"gpu_temp_c:0": 99}
    read = reader([hot] * 5 + [{}])
    hbs = [hw.beat(ent, read=read, now=1000.0 + i) for i in range(5)]
    assert [h["metrics"]["gpu_temp_c:0"]["level"] for h in hbs] == ["crit"] * 5
    assert [h["alerted"] for h in hbs] == [[], [], ["gpu_temp_c:0"], [], []]
    al = ent.chain.blocks(kind="host_alert")
    assert len(al) == 1 and al[0].payload["value"] == 99 and al[0].signer == ent.op_pub
    assert hbs[-1]["status"] == "crit"
    calm = hw.beat(ent, read=read, now=1006.0)
    assert calm["status"] == "ok" and calm["metrics"]["gpu_temp_c:0"]["run"] == 0
    assert json.loads((ent.home / "host" / "heartbeat.json").read_text())["status"] == "ok"
    assert len(hw.history(ent.home)) == 6


def test_cooldown_expires(ent):
    read = reader([{"gpu_temp_c:0": 99}] * 7)
    for i in range(3):
        hw.beat(ent, read=read, now=1000.0 + i)
    for i in range(4):
        hw.beat(ent, read=read, now=1000.0 + hw.COOLDOWN_S + 10 + i)
    assert len(ent.chain.blocks(kind="host_alert")) == 2


def test_unreadable_metric_is_never_ok(ent):
    read = reader([{"endpoint_ms:ollama": None}] * 3)
    hbs = [hw.beat(ent, read=read, now=2000.0 + i) for i in range(3)]
    assert hbs[0]["status"] == "cannot_tell" and hbs[0]["errors"]["endpoint_ms:ollama"] == "probe failed"
    al = ent.chain.blocks(kind="host_alert")
    assert len(al) == 1 and al[0].payload["level"] == "cannot_tell"


def test_host_change_makes_it_assess_again(ent):
    read = reader([{}] * 3)
    first = hw.beat(ent, read=read, now=3000.0)
    assert first["replanned"] is True
    assert hw.beat(ent, read=read, now=3001.0)["replanned"] is False
    ent._host["fp"] = fp(gpus=[])
    third = hw.beat(ent, read=read, now=3002.0)
    assert third["replanned"] is True and not any(k.startswith("gpu_") for k in third["metrics"])
    assert len(ent.chain.blocks(kind="hostplan")) == 2


def test_failed_probe_is_not_a_host_change(ent):
    read = reader([{}] * 2)
    hw.beat(ent, read=read, now=3500.0)
    ent._host["fp"] = fp(gpus=None, unknown=["gpus"])
    hb = hw.beat(ent, read=read, now=3501.0)
    assert hb["replanned"] is False and hb["fingerprint_unreadable"] == ["gpus"]
    assert len(ent.chain.blocks(kind="hostplan")) == 1


def test_torn_sample_line_is_skipped(ent):
    hw.beat(ent, read=reader([{}]), now=4000.0)
    with open(ent.home / "host" / "samples.jsonl", "a", encoding="utf-8") as fh:
        fh.write('{"ts": 40')
    assert len(hw.history(ent.home)) == 1


def test_console_and_alerts_show_the_host(ent):
    v = View(ent.home)
    try:
        title, body = page_host(v, {})
        assert "No host plan yet" in body
    finally:
        v.close()
    for i in range(3):
        hw.beat(ent, read=reader([{"disk_pct:/": 95}]), now=5000.0 + i)
    v = View(ent.home)
    try:
        title, body = page_host(v, {})
        assert title == "Host" and "disk_pct:/" in body and "critical" in body and "The model runs on this GPU." in body
        assert "Signed host alerts" in body
        al = [a for a in alerts(v) if a["link"] == "/host"]
        assert al and al[0]["level"] == "deny" and "disk_pct:/" in al[0]["meaning"]
    finally:
        v.close()


# --------------------------------------------------------------------------- real probes

def test_real_host_probes_read_in_bounds():
    f = hw.fingerprint()
    assert f["schema"] == hw.SCHEMA and f["cpu_count"]
    cat = hw.catalogue(f)
    ids = [i for i in cat if i.startswith("disk_pct:") or i in ("cpu_pct", "mem_pct")]
    vals, errs = hw.read_metrics(ids + ["nonsense"], f)
    assert vals["nonsense"] is None and errs["nonsense"] == "not a metric this module collects"
    for i in ids:
        if vals[i] is not None:
            assert cat[i].lo <= vals[i] <= cat[i].hi
        else:
            assert i in errs
