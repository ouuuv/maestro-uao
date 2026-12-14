import json
runs = [("baseline 3c425c1", "r49249728277"), ("PR18 head", "r49248710033"), ("main 8d191e8", "r49249616464")]
for b in ("postgresql", "sqlite"):
    for name, d in runs:
        j = json.load(open(f"{d}/load-benchmark-{b}/load-{b}.json"))
        cpu = [l for l in open(f"{d}/load-benchmark-{b}/lscpu.txt") if l.startswith("Model name")][0].split(":")[1].strip()
        row = []
        for s in j["steps"]:
            cp = [v["cpu_util_pct"] for k, v in s["resources"].items() if k.startswith("cp")]
            row.append(f'{s["offered_rate_wf_s"]:g}:{s["throughput_wf_s"]}/{cp[0] if cp else "-"}%/p50e2e={s["e2e"]["p50_ms"]:.0f}')
        print(b, name, j["environment"]["commit"][:7], cpu, "|", " ".join(row))
