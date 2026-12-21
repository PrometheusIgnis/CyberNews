"""Back-fills the brief for a past period: splits one cve_pipeline.py run into hourly checks and rebuilds the pages.

The CVEs found in the period are marked as already announced, so no issues (e-mails) are created for them.
"""
import argparse
import glob
import json
import os
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import render_brief as rb  # noqa: E402

DELTA = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
UTC = timezone.utc


def iso(dt):
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_json(url):
    for _ in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                return json.load(r)
        except Exception:
            pass
    raise SystemExit("SOURCE FAILED: CVE deltaLog")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", required=True)
    ap.add_argument("--docs", required=True)
    ap.add_argument("--seen", required=True)
    a = ap.parse_args()

    rows = json.load(open(a.rows, encoding="utf-8"))
    meta = json.loads(open(a.meta, encoding="utf-8").read().strip().splitlines()[-1])
    since, until = rb.to_local(a.since), rb.to_local(a.until)

    # When each CVE first appeared in the CVE List (the same signal the hourly check uses).
    first_seen = {}
    for e in get_json(DELTA):
        t = rb.to_local(e["fetchTime"])
        if t >= since:
            for n in e.get("new", []):
                if n["cveId"] not in first_seen or t < first_seen[n["cveId"]]:
                    first_seen[n["cveId"]] = t

    # Hourly buckets from `since` to `until`, like the scheduled checks.
    starts = []
    t = since.replace(minute=0, second=0, microsecond=0)
    while t < until:
        starts.append(t)
        t += timedelta(hours=1)
    starts[0] = since

    def bucket(t):
        t = min(max(t, since), until - timedelta(seconds=1))
        return max(i for i, s in enumerate(starts) if s <= t)

    checked = Counter(bucket(t) for t in first_seen.values())
    by_bucket = {}
    for r in rows:
        if r["CVE"] in first_seen:
            t = first_seen[r["CVE"]]
        else:  # added to CISA KEV in the period, published earlier: only a date is known
            d = r.get("CISA KEV įtraukta") or r.get("Paskelbta") or since.strftime("%Y-%m-%d")
            t = datetime.strptime(d, "%Y-%m-%d").replace(hour=12, tzinfo=rb.VLN)
        by_bucket.setdefault(bucket(t), []).append(r)

    data_dir = os.path.join(a.docs, "data")
    arch_dir = os.path.join(a.docs, "archive")
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(arch_dir, exist_ok=True)
    days = sorted({s.strftime("%Y-%m-%d") for s in starts})

    # The back-fill replaces whatever the period already had, so nothing is counted twice.
    for d in days:
        for p in glob.glob(os.path.join(data_dir, d + "*.json")) + glob.glob(os.path.join(arch_dir, d + "*.html")):
            os.remove(p)

    docs = {d: {"runs": []} for d in days}
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else until
        run_meta = {"checked": checked.get(i, 0), "failed": meta.get("failed", 0) if i == len(starts) - 1 else 0,
                    "kev_catalog": meta.get("kev_catalog"), "cve_list_latest": meta.get("cve_list_latest"), "backfill": True}
        bucket_rows = sorted(by_bucket.get(i, []), key=lambda x: (x["_prio_n"], -(x["CVSS"] or 0), x["CVE"]))
        docs[s.strftime("%Y-%m-%d")]["runs"].append({"meta": run_meta, "since": iso(s), "until": iso(end), "rows": bucket_rows})
    for d, doc in docs.items():
        json.dump(doc, open(os.path.join(data_dir, d + ".json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    # Mark everything in the period as announced: the pages show it, but no e-mail flood.
    try:
        seen = json.load(open(a.seen, encoding="utf-8"))
    except (OSError, ValueError):
        seen = {}
    for r in rows:
        if r["_prio_n"] <= 2 and r["_prio_n"] < seen.get(r["CVE"], [9])[0]:
            seen[r["CVE"]] = [r["_prio_n"], until.strftime("%Y-%m-%d")]
    os.makedirs(os.path.dirname(a.seen) or ".", exist_ok=True)
    json.dump(seen, open(a.seen, "w", encoding="utf-8"), indent=0, sort_keys=True)

    rb.render_pages(a.docs, meta, until, days)

    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"urgent=0\ntitle=\ndate=backfill {days[0]}..{days[-1]}\n")
    print(json.dumps({"days": len(days), "hours": len(starts), "rows": len(rows),
                      "checked": sum(checked.values())}))


if __name__ == "__main__":
    main()
