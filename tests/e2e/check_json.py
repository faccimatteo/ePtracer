#!/usr/bin/env python3
"""Checks an ePtracer --json stream (stdlib only).

    check_json.py STREAM [--expect TYPE[:FIELD=VALUE]] ...

Every line must be a JSON object with the envelope (v, seq, ts, type), seq
strictly increasing, session.start first and session.stop last. Each --expect
needs at least one event of TYPE, optionally with FIELD equal to VALUE
(FIELD may be dotted: args.filename). Prints one line of counts; exit 1 on the
first problem.
"""
import json
import sys


def get(ev, dotted):
    for k in dotted.split("."):
        if not isinstance(ev, dict) or k not in ev:
            return None
        ev = ev[k]
    return ev


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    path, expects = argv[1], []
    i = 2
    while i < len(argv):
        if argv[i] == "--expect" and i + 1 < len(argv):
            expects.append(argv[i + 1])
            i += 2
        else:
            fail("unknown argument " + argv[i])

    events, last_seq = [], 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                ev = json.loads(line)
            except ValueError as e:
                fail("line %d is not JSON (%s): %.120s" % (n, e, line))
            if not isinstance(ev, dict):
                fail("line %d is not an object" % n)
            for k, t in (("v", int), ("seq", int), ("ts", int), ("type", str)):
                if not isinstance(ev.get(k), t):
                    fail("line %d: envelope field %s missing or not %s" % (n, k, t.__name__))
            if ev["seq"] <= last_seq:
                fail("line %d: seq %d after %d" % (n, ev["seq"], last_seq))
            last_seq = ev["seq"]
            events.append(ev)

    if not events:
        fail("empty stream")
    if events[0]["type"] != "session.start":
        fail("first event is %s, not session.start" % events[0]["type"])
    if events[-1]["type"] != "session.stop":
        fail("last event is %s, not session.stop" % events[-1]["type"])

    for x in expects:
        typ, _, cond = x.partition(":")
        field, _, value = cond.partition("=")
        found = any(
            ev["type"] == typ and (not field or str(get(ev, field)) == value)
            for ev in events
        )
        if not found:
            fail("no %s event%s" % (typ, " with %s=%s" % (field, value) if field else ""))

    counts = {}
    for ev in events:
        counts[ev["type"]] = counts.get(ev["type"], 0) + 1
    print(" ".join("%s=%d" % kv for kv in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
