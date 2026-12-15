import argparse
import io
import json

from harness.watch import _fields, parse_line, render, run_watch, stream


def _r(line, **kw):
    item = parse_line(line)
    assert item is not None, line
    return render(item, 0, color=False)


def test_fields_split_on_known_keys_even_with_spaces_in_values():
    f = _fields('tool=get_event args={"id": "e 1"} decision=allow reason=allowed by rule')
    assert f["tool"] == "get_event" and f["args"] == '{"id": "e 1"}'
    assert f["decision"] == "allow" and f["reason"] == "allowed by rule"


def test_tool_call_shows_name_arguments_and_decision():
    out = _r('[run soc-triage] tool_call          tool=get_event args={"event_id": "e9"} decision=allow')
    assert 'get_event(event_id="e9")' in out and "allow" in out
    assert out.index("get_event") > 10 and "  ⚙" in out        # sub-agent is indented


def test_denied_tool_is_flagged():
    out = _r('[run] tool_denied        tool=run_remediation args={} reason=outward action')
    assert "✖" in out and "DENIED" in out and "outward action" in out


def test_llm_response_shows_tokens_and_cache():
    out = _r('[run] llm_response       step=4 tokens={"prompt": 4870, "completion": 376, "cached": 2005, "run_total": 1} tool_calls=load_skill')
    assert "5,246 tokens" in out and "2,005 cached" in out and "load_skill" in out


def test_noise_lines_are_dropped():
    assert parse_line('HTTP Request: POST https://x "HTTP/1.1 200 OK"') is None
    assert parse_line("[run] node               node=agent step=2") is None
    assert parse_line("[run] route              from=agent to=tools") is None
    assert parse_line("") is None


def test_monitor_alert_and_verdict():
    a = _r(json.dumps({"event": "alert_queued", "rule": "STS Misuse", "level": "low",
                       "principal": "arn:aws:sts::1:assumed-role/R/s", "matches": 3}))
    assert "ALERT" in a and "STS Misuse" in a and "assumed-role/R/s" in a
    v = _r(json.dumps({"event": "investigated", "verdict": "escalate", "confidence": 0.9, "tokens": 1234,
                       "summary": "bad", "findings": [{"detail": "did x", "confidence": 1}]}))
    assert "VERDICT  escalate" in v and "1,234 tokens" in v and "• did x" in v
    assert "dismiss" in _r(json.dumps({"event": "investigated", "verdict": "dismiss",
                                       "confidence": 0.95, "tokens": 1}))


def test_color_off_has_no_escape_codes_and_on_has():
    item = parse_line('{"event": "ingest", "fetched": 5, "new": 2}')
    assert "\x1b" not in render(item, 0, color=False) and "\x1b" in render(item, 0, color=True)


class FakeLogs:
    def __init__(self, pages):
        self.pages, self.calls = pages, 0

    def filter_log_events(self, **kw):
        page = self.pages[self.calls]
        self.calls += 1
        return page


def test_stream_pages_and_dedupes():
    e = lambda i, m: {"eventId": str(i), "timestamp": 1000 + i, "message": m}   # noqa: E731
    fake = FakeLogs([{"events": [e(1, "a"), e(2, "b")], "nextToken": "t"}, {"events": [e(2, "b"), e(3, "c")]}])
    assert [x["message"] for x in stream(fake, "g", 0, follow=False)] == ["a", "b", "c"]


def test_run_watch_prints_formatted_feed_and_raw():
    ev = [{"eventId": "1", "timestamp": 5000, "message": '{"event": "ingest", "fetched": 5, "new": 2}'},
          {"eventId": "2", "timestamp": 6000, "message": "HTTP Request: POST x"}]
    ns = lambda **k: argparse.Namespace(group="g", region=None, since="1h", no_follow=True,   # noqa: E731
                                        raw=False, no_color=True, grep=None, **k)
    out = io.StringIO()
    assert run_watch(ns(), client=FakeLogs([{"events": ev}]), out=out) == 0
    assert "5 events fetched" in out.getvalue() and "HTTP" not in out.getvalue()
    raw = io.StringIO()
    a = ns()
    a.raw = True
    run_watch(a, client=FakeLogs([{"events": ev}]), out=raw)
    assert "HTTP Request" in raw.getvalue()


def test_verdict_is_a_panel_and_summary_counts_the_session():
    ev = [{"eventId": "1", "timestamp": 1000, "message": json.dumps({"event": "alert_queued", "rule": "R", "level": "low", "principal": "p", "matches": 1})},
          {"eventId": "2", "timestamp": 2000, "message": json.dumps({"event": "investigating", "rule": "R", "level": "low", "attempt": 1})},
          {"eventId": "3", "timestamp": 3000, "message": '[run] tool_call          tool=get_event args={"a": 1} decision=allow'},
          {"eventId": "4", "timestamp": 4000, "message": '[run] tool_denied        tool=run_remediation args={} reason=outward'},
          {"eventId": "5", "timestamp": 5000, "message": json.dumps({"event": "investigated", "verdict": "escalate", "confidence": 0.9, "tokens": 500, "summary": "bad things", "findings": []})}]
    ns = argparse.Namespace(group="g", region=None, since="1h", no_follow=True, raw=False, no_color=True, grep=None)
    out = io.StringIO()
    run_watch(ns, client=FakeLogs([{"events": ev}]), out=out)
    text = out.getvalue()
    assert "soc watch" in text and "╭" in text and "bad things" in text
    assert "alerts queued" in text and "denied by policy" in text and "escalate×1" in text and "500" in text
