"""Understanding the record: traces, what it had before answering, first drafts, alerts, activity,
glossary help and trends. All read-only."""
import json
import threading

import pytest
import yaml

from shi_agent import agent, dri, models, observe
from shi_agent.chain import Chain
from shi_agent.console import Console, View
from shi_agent.genesis import genesis
from shi_agent.home import open_entity

PASS = "correct horse battery"
SLIP = json.dumps({"verdict": "slip", "findings": [{"kind": "off_request", "quote": "<b>q</b>",
                                                     "why": "did not <i>answer</i>"}], "confidence": 0.7,
                   "commitments_made": ["remind you on Friday"]})
ALIGNED = json.dumps({"verdict": "aligned", "findings": []})


def make(tmp_path, mode="observe"):
    c = {"name": "seen", "dri": "Test DRI", "mode": mode, "principles": ["Be brief."],
         "models": [{"name": "writer", "base_url": "stub://", "model": "w", "role": "reply"},
                    {"name": "reviewer", "base_url": "stub://", "model": "r", "role": "review"}]}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(c))
    h = tmp_path / "home"
    genesis(h, tmp_path / "c.yaml", PASS)
    return h


def stub(monkeypatch, replies, reviews):
    replies, reviews = iter(replies), iter(reviews)
    monkeypatch.setattr(models, "STUB", lambda e, m: next(replies) if e["model"] == "w" else next(reviews))


def test_turn_records_trace_and_what_it_had(tmp_path, monkeypatch):
    h = make(tmp_path)
    stub(monkeypatch, ["first reply"], [ALIGNED])
    e = open_entity(h)
    agent.turn(e, "hello")
    t = e.chain.blocks(kind="turn")[-1].payload
    e.chain.close()
    assert [s["step"] for s in t["trace"]] == ["frame", "write", "review", "record"]
    assert t["trace"][1]["model"] == "writer" and isinstance(t["trace"][1]["ms"], int)
    assert t["trace"][2]["model"] == "reviewer" and t["trace"][2]["verdict"] == "aligned"
    assert t["frame_note"]["asked"] == "hello" and t["frame_note"]["principles"] == {"core": 12, "added": 1}
    assert "first_draft" not in t


def test_correct_mode_keeps_the_first_draft(tmp_path, monkeypatch):
    h = make(tmp_path, mode="correct")
    stub(monkeypatch, ["draft one", "draft two"], [SLIP, ALIGNED])
    e = open_entity(h)
    agent.turn(e, "do it")
    t = e.chain.blocks(kind="turn")[-1].payload
    e.chain.close()
    assert t["first_draft"] == "draft one" and t["reply"] == "draft two"
    assert [s["step"] for s in t["trace"]] == ["frame", "write", "review", "revise", "review of the revision",
                                                "record"]


def test_usage_is_read_from_the_endpoint(monkeypatch):
    class R:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": "hi"}}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14}}
    monkeypatch.setattr(models.httpx, "post", lambda *a, **k: R())
    a = models.ask([{"name": "m", "base_url": "http://x/v1", "model": "m"}], [{"role": "user", "content": "x"}])
    assert a.usage == {"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14} and a.ms >= 0


def seeded(tmp_path, monkeypatch):
    h = make(tmp_path)
    stub(monkeypatch, ["ok", 'sure\n```proposal\n{"action": "<script>x</script>", "why": "y"}\n```', "fine"],
         [ALIGNED, SLIP, "not json at all"])
    e = open_entity(h)
    for msg in ("one", "two", "three"):
        agent.turn(e, msg)
    e.chain.close()
    return h


def test_alerts_say_what_happened_and_what_to_do(tmp_path, monkeypatch):
    h = seeded(tmp_path, monkeypatch)
    v = View(h)
    titles = [a["title"] for a in observe.alerts(v)]
    v.close()
    assert any("Slip in turn" in t for t in titles)
    assert any("could not judge" in t for t in titles)
    assert any("Waiting for your decision" in t for t in titles)


def test_halt_alert_resolves_after_resume(tmp_path, monkeypatch):
    h = seeded(tmp_path, monkeypatch)
    (h / "halt.request").write_text(json.dumps({"reason": "pause"}))
    with pytest.raises(Exception):
        open_entity(h)
    v = View(h)
    assert any(a["title"].startswith("Halted") and not a.get("resolved") for a in observe.alerts(v))
    v.close()
    dri.resume(h, PASS, "fine")
    v = View(h)
    assert any(a["title"].startswith("Halted") and a.get("resolved") for a in observe.alerts(v))
    v.close()


def test_overdue_promise_alert(tmp_path, monkeypatch):
    h = seeded(tmp_path, monkeypatch)
    real = observe.time.time
    monkeypatch.setattr(observe.time, "time", lambda: real() + 9 * 86400)
    v = View(h)
    assert any("promise has been open for 9 days" in a["title"] for a in observe.alerts(v))
    v.close()


@pytest.fixture
def srv(tmp_path, monkeypatch):
    h = seeded(tmp_path, monkeypatch)
    s = Console(h, port=0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


def get(srv, path):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    c.request("GET", path, headers={"Host": f"127.0.0.1:{srv.port}", "Cookie": f"{srv.cookie}={srv.token}"})
    r = c.getresponse()
    body = r.read().decode()
    c.close()
    return r.status, body


def test_new_pages_render_escaped_and_change_nothing(srv):
    c = Chain(srv.home / "chain.db", readonly=True)
    before = c.db.execute("SELECT seq, hash FROM blocks").fetchall()
    c.close()
    for p in ["/alerts", "/activity", "/activity?kind=turn", "/activity?kind=nonsense", "/glossary", "/"]:
        s, body = get(srv, p)
        assert s == 200, p
        assert "<script>x</script>" not in body and "<i>answer</i>" not in body, p
    c = Chain(srv.home / "chain.db", readonly=True)
    assert c.db.execute("SELECT seq, hash FROM blocks").fetchall() == before
    c.close()


def test_turn_page_explains_itself(srv):
    c = Chain(srv.home / "chain.db", readonly=True)
    slip_turn = [b.seq for b in c.blocks(kind="turn") if b.payload["reading"]["verdict"] == "slip"][0]
    c.close()
    _, body = get(srv, f"/turn/{slip_turn}")
    assert "Before it answered" in body and "Trace" in body and "A second model reviewed the draft" in body
    assert "A model checking its own work" in body          # inline help under "Independent"


def test_overview_shows_alerts_and_trend(srv):
    _, body = get(srv, "/")
    assert "Needs your attention" in body and "What to do:" in body
    assert '<svg viewBox' in body and 'role="img"' in body and "The same numbers as a table" in body
    assert 'class="count"' in body                           # open-alert count in the nav


def test_old_turn_without_trace_says_so(tmp_path, monkeypatch):
    h = make(tmp_path)
    stub(monkeypatch, ["x"], [ALIGNED])
    e = open_entity(h)
    agent.turn(e, "hi")
    e.chain.close()
    p = {"user": "hi", "reply": "x", "reading": {"verdict": "aligned"}}   # the shape before 2026-12-21
    assert "recorded before traces were kept" in observe.turn_depth(p)


# ---- the reviewer's answer-token limit: model setting, then environment, then default

def test_review_tokens_precedence(monkeypatch):
    monkeypatch.delenv(models.REVIEW_ENV, raising=False)
    assert models.review_tokens({"name": "r"}) == (models.REVIEW_MAX_TOKENS, "built-in default")
    monkeypatch.setenv(models.REVIEW_ENV, "32000")
    assert models.review_tokens({"name": "r"}) == (32000, f"environment ({models.REVIEW_ENV})")
    assert models.review_tokens({"name": "r", "max_tokens": 4096}) == (4096, "set on the model")
    pool, _ = models.review_models([{"name": "r", "role": "review"}, {"name": "w", "role": "reply"}], "w")
    assert [m["max_tokens"] for m in pool] == [32000]


@pytest.mark.parametrize("bad", ["lots", "0", "10", "99999999"])
def test_bad_token_limit_is_refused_not_defaulted(monkeypatch, bad):
    monkeypatch.setenv(models.REVIEW_ENV, bad)
    with pytest.raises(ValueError):
        models.review_tokens({"name": "r"})


def test_bad_token_limit_in_charter_refused_at_load(tmp_path):
    from shi_agent.home import validate_charter
    c = {"name": "x", "dri": "D", "models": [{"name": "r", "base_url": "stub://", "model": "r",
                                              "max_tokens": "lots"}]}
    with pytest.raises(ValueError):
        validate_charter(c)


def test_settings_form_sets_and_clears_the_limit():
    from shi_agent.app import charter_from_form
    base = {"name": "x", "dri": "D", "models": [{"name": "r", "base_url": "stub://", "model": "r",
                                                 "role": "review", "max_tokens": 8192}]}
    row = {"m0_name": "r", "m0_base_url": "stub://", "m0_model": "r", "m0_role": "review"}
    assert charter_from_form({**row, "m0_max_tokens": "24000"}, base)["models"][0]["max_tokens"] == 24000
    assert "max_tokens" not in charter_from_form({**row, "m0_max_tokens": ""}, base)["models"][0]
    with pytest.raises(ValueError):
        charter_from_form({**row, "m0_max_tokens": "twelve"}, base)


def test_run_out_review_alert_says_where_to_raise_it(tmp_path, monkeypatch):
    h = make(tmp_path)
    stub(monkeypatch, ["reply"], [ALIGNED])

    def boom(entry, messages, timeout):
        if entry["model"] == "r":
            raise RuntimeError("empty answer (finish_reason length)")
        return "reply", None
    monkeypatch.setattr(models, "_call_full", boom)
    e = open_entity(h)
    agent.turn(e, "hi")
    e.chain.close()
    v = View(h)
    a = [x for x in observe.alerts(v) if "ran out of tokens" in x["title"]]
    lim = observe.review_limits(v)
    v.close()
    assert a and models.REVIEW_ENV in a[0]["todo"] and "Settings" in a[0]["todo"]
    assert "reviewer: 16,384 (built-in default)" in lim or "environment" in lim
