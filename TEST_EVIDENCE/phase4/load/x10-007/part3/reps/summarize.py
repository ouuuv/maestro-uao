"""Summarize the alternating before/after repetitions in this directory (run from reps/)."""
import json
import re
import statistics


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def header(path):
    with open(path, encoding="utf-8") as f:
        m = re.match(r"elapsed ([\d.]+) statements (\d+) transactions (\d+)(?: connects (\d+))?", f.readline())
    return [float(x) if x else 0.0 for x in m.groups()]


for v in ["before", "after"]:
    rows = []
    for rep in "123":
        p = "prof-%s-%s" % (v, rep)
        a, b = header(p + "/s1.txt"), header(p + "/s2.txt")
        dt = b[0] - a[0]
        st = load(p + "/r10.json")["steps"][0]
        s40 = load("r40-%s-%s.json" % (v, rep))["steps"][0]
        rows.append(dict(stmt=(b[1] - a[1]) / dt, tx=(b[2] - a[2]) / dt, conn=(b[3] - a[3]) / dt,
                         cpu10=st["resources"]["cp-1"]["cpu_util_pct"], thr10=st["throughput_wf_s"],
                         thr40=s40["throughput_wf_s"], cpu40=s40["resources"]["cp-1"]["cpu_util_pct"],
                         ok40=s40["statuses"]))
    for r in rows:
        print(v, {k: (round(x, 1) if isinstance(x, float) else x) for k, x in r.items()})
    for k in ["stmt", "tx", "conn", "cpu10", "thr40", "cpu40"]:
        xs = [r[k] for r in rows]
        print("  ", v, k, "median", round(statistics.median(xs), 1), "range", round(min(xs), 1), round(max(xs), 1))
