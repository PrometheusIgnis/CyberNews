"""Turns rows.json from cve_pipeline.py (one hourly check) into a rolling 24-hour English HTML brief, a daily archive page and an issue body for new P1/P2."""
import argparse
import glob
import html
import json
import os
import re
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

VLN = ZoneInfo("Europe/Vilnius")
VENDORS = ["Microsoft", "Fortinet", "Cisco", "Trellix", "VMware", "Check Point"]
VENDOR_NOTE = {"VMware": "vCenter · ESXi · Workstation · Fusion · VCF"}
PRIO = {1: ("P1 Urgent", "crit"), 2: ("P2 High", "high"), 3: ("P3 Medium", "med"), 4: ("P4 Low", "low")}

# cve_pipeline.py writes Lithuanian values; map them to English for display.
EXPLOIT = {"Aktyviai išnaudojamas": "Actively exploited", "Yra veikiantis išnaudojimo kodas": "Functional exploit available",
           "Yra koncepcijos įrodymas (PoC)": "Proof of concept (PoC) available", "Išnaudojimo nepastebėta": "No exploitation observed",
           "Nežinoma": "Unknown"}
ATTACK = {"Tinklu": "Network", "Gretimu tinklu": "Adjacent network", "Vietinė prieiga": "Local", "Fizinė prieiga": "Physical"}
PRIV = {"Nereikia": "None", "Žemos teisės": "Low", "Aukštos teisės": "High"}
UI = {"Nereikia": "None", "Reikia": "Required"}
TAGS = {"Debesų paslauga": "Cloud service"}
NEW_TAG = ' <span class="tag newtag">New</span>'

CSS = """
:root{--bg:#f6f6f4;--card:#fff;--text:#1a1a1a;--muted:#5f5f5f;--border:rgba(0,0,0,.11);--neutral:#ecece9;--link:#1d5fbf;
--crit:#b3261e;--crit-bg:#fde8e6;--high:#b24a00;--high-bg:#fff0e3;--med:#7a5600;--med-bg:#fcf3d6;--low:#4d4d4d;--low-bg:#ececec;--ok:#17702f;--ok-bg:#e5f4e9}
@media (prefers-color-scheme:dark){:root{--bg:#141414;--card:#1e1e1e;--text:#ececec;--muted:#a3a3a3;--border:rgba(255,255,255,.13);--neutral:#262626;--link:#86b4ff;
--crit:#ff8f86;--crit-bg:#3b1714;--high:#ffae73;--high-bg:#3a2313;--med:#f0c95a;--med-bg:#332a10;--low:#c4c4c4;--low-bg:#2b2b2b;--ok:#74d48f;--ok-bg:#153020}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}
a{color:var(--link)}
h1{font-size:24px;font-weight:600;margin:0}
h2{font-size:14px;font-weight:600;color:var(--muted);margin:28px 0 10px}
.sub{color:var(--muted);font-size:13px;margin:4px 0 16px}
.banner{display:flex;gap:12px;align-items:center;border-radius:12px;padding:14px 16px}
.banner .ico{font-size:22px;line-height:1}
.banner b{display:block;font-size:16px}
.banner span{font-size:13px}
.ok{background:var(--ok-bg);color:var(--ok)}.crit{background:var(--crit-bg);color:var(--crit)}
.high{background:var(--high-bg);color:var(--high)}.med{background:var(--med-bg);color:var(--med)}.low{background:var(--low-bg);color:var(--low)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(100px,1fr));gap:12px;margin-top:12px}
.kpi{background:var(--neutral);border-radius:8px;padding:14px}
.kpi span{font-size:13px;color:var(--muted)}
.kpi strong{display:block;font-size:26px;font-weight:600;font-variant-numeric:tabular-nums}
.grid{display:grid;gap:8px}
.prio{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.pill{display:flex;align-items:center;gap:8px;border-radius:8px;padding:10px 12px;font-size:14px}
.pill strong{margin-left:auto;font-variant-numeric:tabular-nums}
.pill.zero{background:var(--card);color:var(--muted);border:1px solid var(--border)}
.vendors{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.vendor{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:12px 14px}
.vendor .top{display:flex;font-weight:600}.vendor .top span{margin-left:auto;font-variant-numeric:tabular-nums}
.vendor p{margin:3px 0 0;font-size:13px;color:var(--muted)}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px 16px;margin-bottom:10px}
.card .head{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px}
.card .cve{font-weight:600;font-size:16px}
.card .cvss{margin-left:auto;font-weight:600;font-variant-numeric:tabular-nums}
.card p{margin:6px 0 0}
.card .prod{color:var(--muted);font-size:14px;margin-top:4px}
.card .meta{font-size:13px;color:var(--muted)}
.badge{font-size:12px;font-weight:600;padding:2px 8px;border-radius:6px;white-space:nowrap}
.tag{font-size:12px;padding:2px 8px;border-radius:6px;background:var(--neutral);color:var(--text)}
.newtag{background:transparent;color:var(--link);border:1px solid var(--link);font-weight:600}
.tablewrap{overflow-x:auto;background:var(--card);border:1px solid var(--border);border-radius:12px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}
td.num{font-variant-numeric:tabular-nums;white-space:nowrap}
input[type=search]{width:100%;max-width:360px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--card);color:var(--text);font:inherit;margin-bottom:10px}
.empty{color:var(--muted);font-size:14px;margin:0}
footer{margin-top:32px;font-size:12px;color:var(--muted)}
footer ul{padding-left:18px;margin:6px 0 0;columns:2}
@media (max-width:560px){footer ul{columns:1}.card .cvss{margin-left:0}}
"""

SCRIPT = """
const q=document.getElementById('q');
if(q){q.addEventListener('input',()=>{const t=q.value.toLowerCase();
document.querySelectorAll('#rest tbody tr').forEach(r=>{r.style.display=r.textContent.toLowerCase().includes(t)?'':'none'})})}
"""


def e(x):
    return html.escape("" if x is None else str(x))


def to_local(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(VLN)


def cvss_txt(v):
    return "—" if v in (None, "") else f"{float(v):.1f}"


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def tags_en(r):
    return [TAGS.get(t, t) for t in filter(None, (r.get("Žymos") or "").split("; "))]


def description(r):
    d = (r.get("Aprašymas (EN)") or "").strip()
    if not d:
        return "No description in the CVE record yet – see the link."
    return d + ("…" if len(d) >= 700 else "")


def short_description(r, limit=220):
    d = (r.get("Aprašymas (EN)") or "").strip()
    first = re.split(r"(?<=[.!?])\s", d, maxsplit=1)[0]
    if len(first) > limit:
        first = first[:limit].rsplit(" ", 1)[0] + "…"
    return first or "No description yet."


def what_to_do(r):
    if r["Tiekėjas"] != "Microsoft":
        return "Update according to the vendor's security advisory."
    if "Debesų paslauga" in (r.get("Žymos") or ""):
        return "Cloud service – Microsoft usually deploys the fix; check MSRC whether any action is needed on your side."
    try:
        d = datetime.strptime(r.get("Paskelbta") or "", "%Y-%m-%d")
        if d.weekday() == 1 and 8 <= d.day <= 14:
            return f"Install the {d:%B %Y} Microsoft security updates (Patch Tuesday)."
    except ValueError:
        pass
    return "Install the Microsoft security update (see MSRC)."


def banner(counts, total):
    if counts[1]:
        return "crit", "!", f"Urgent: {plural(counts[1], 'actively exploited vulnerability').replace('vulnerabilitys', 'vulnerabilities')}", "Patch these first"
    if counts[2]:
        return "high", "!", f"High priority: {plural(counts[2], 'vulnerability').replace('vulnerabilitys', 'vulnerabilities')}", "Plan updates within the next few days"
    if total:
        return "ok", "✓", "No urgent action needed", f"{plural(total, 'new medium or low priority entry').replace('entrys', 'entries')} – see the list below"
    return "ok", "✓", "No urgent action needed", "No new CVEs for the watched vendors in this period"


def card(r, is_new):
    label, cls = PRIO[r["_prio_n"]]
    tags = ('<span class="tag newtag">New</span>' if is_new else "") + "".join(f'<span class="tag">{e(t)}</span>' for t in tags_en(r))
    kev = ""
    if r.get("CISA KEV įtraukta"):
        kev = f" · In CISA KEV since {e(r['CISA KEV įtraukta'])}, due {e(r.get('KEV terminas'))}"
        if r.get("Ransomware (KEV)") == "Taip":
            kev += " · Used in ransomware campaigns"
    attack = " · ".join(x for x in (
        f"Attack vector: {ATTACK.get(r['Ataka'], r['Ataka'])}" if r.get("Ataka") else "",
        f"Privileges: {PRIV.get(r['Prisijungimas'], r['Prisijungimas'])}" if r.get("Prisijungimas") else "",
        f"User interaction: {UI.get(r['Vartotojo veiksmas'], r['Vartotojo veiksmas'])}" if r.get("Vartotojo veiksmas") else "") if x)
    exploit = EXPLOIT.get(r.get("Išnaudojimas"), r.get("Išnaudojimas") or "Unknown")
    return f"""<article class="card">
<div class="head"><span class="badge {cls}">{e(label)}</span><a class="cve" href="{e(r['Nuoroda'])}">{e(r['CVE'])}</a>{tags}<span class="cvss">CVSS {cvss_txt(r.get('CVSS'))}</span></div>
<p class="prod">{e(r['Tiekėjas'])} · {e(r['Produktas / komponentas'])}</p>
<p>{e(description(r))}</p>
<p><b>What to do:</b> {e(what_to_do(r))}</p>
<p class="meta">Exploitation: {e(exploit)}{kev}{(' · ' + e(attack)) if attack else ''}</p>
</article>"""


def archive_label(n):
    return n if len(n) == 10 else f"{n[:10]} {n[11:13]}:{n[13:15]}"


def page(rows, meta, since, until, heading, checked, failed, archive_prefix, archive_names, home_link, new_ids):
    counts = {p: sum(1 for r in rows if r["_prio_n"] == p) for p in PRIO}
    kev_new = [r for r in rows if r.get("CISA KEV įtraukta") and r["CISA KEV įtraukta"] >= since.strftime("%Y-%m-%d")]
    cls, ico, title, sub = banner(counts, len(rows))

    pills = "".join(
        f'<div class="pill {PRIO[p][1] if counts[p] else "zero"}">{e(PRIO[p][0])}<strong>{counts[p]}</strong></div>' for p in PRIO)

    vcards = []
    for v in VENDORS:
        vr = [r for r in rows if r["Tiekėjas"] == v]
        if vr:
            line = " · ".join(f"{PRIO[p][0].split()[0]}: {n}" for p in PRIO if (n := sum(1 for r in vr if r['_prio_n'] == p)))
        else:
            line = "No new entries"
        if v == "Microsoft":
            hv = sum(1 for r in vr if "Hyper-V" in (r.get("Žymos") or ""))
            ex = sum(1 for r in vr if "Exchange" in (r.get("Žymos") or ""))
            line += f"<br>Hyper-V: {hv} · Exchange: {ex}"
        elif v in VENDOR_NOTE and not vr:
            line += f"<br>{e(VENDOR_NOTE[v])}"
        vcards.append(f'<div class="vendor"><div class="top">{e(v)}<span>{len(vr)}</span></div><p>{line}</p></div>')

    urgent = [r for r in rows if r["_prio_n"] <= 2]
    rest = [r for r in rows if r["_prio_n"] > 2]
    urgent_html = "".join(card(r, r["CVE"] in new_ids) for r in urgent) or '<p class="empty">No P1 or P2 entries.</p>'
    if rest:
        trs = "".join(
            f"<tr><td><span class=\"badge {PRIO[r['_prio_n']][1]}\">{e(PRIO[r['_prio_n']][0])}</span></td>"
            f"<td class=\"num\"><a href=\"{e(r['Nuoroda'])}\">{e(r['CVE'])}</a>"
            f"{NEW_TAG if r['CVE'] in new_ids else ''}</td><td>{e(r['Tiekėjas'])}</td>"
            f"<td>{e(r['Produktas / komponentas'])}</td><td class=\"num\">{cvss_txt(r.get('CVSS'))}</td>"
            f"<td>{e(short_description(r))}</td></tr>" for r in rest)
        rest_html = ('<input id="q" type="search" placeholder="Filter: CVE, vendor, product…" aria-label="Filter the list">'
                     '<div class="tablewrap"><table id="rest"><thead><tr><th>Priority</th><th>CVE</th><th>Vendor</th>'
                     f'<th>Product</th><th>CVSS</th><th>Description</th></tr></thead><tbody>{trs}</tbody></table></div>')
    else:
        rest_html = '<p class="empty">No P3 or P4 entries.</p>'

    warn = f" · {failed} records could not be downloaded" if failed else ""
    latest = to_local(meta["cve_list_latest"]).strftime("%m-%d %H:%M") if meta.get("cve_list_latest") else "—"
    arch = "".join(f'<li><a href="{archive_prefix}{e(n)}.html">{e(archive_label(n))}</a></li>' for n in archive_names[:30])
    home = f'<p class="sub"><a href="{home_link}">← Latest brief</a></p>' if home_link else ""
    new_note = f" · {len(new_ids)} new in the last check (marked “New”)" if new_ids else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(heading)}</title><style>{CSS}</style></head>
<body><main>
{home}<h1>{e(heading)}</h1>
<p class="sub">Period: {since:%Y-%m-%d %H:%M} – {until:%Y-%m-%d %H:%M} (Vilnius time) · Checked hourly{new_note}</p>
<div class="banner {cls}" role="status"><span class="ico" aria-hidden="true">{ico}</span><div><b>{e(title)}</b><span>{e(sub)}</span></div></div>
<div class="kpis">
<div class="kpi"><span>New CVEs checked</span><strong>{checked}</strong></div>
<div class="kpi"><span>Watched vendors</span><strong>{len(rows)}</strong></div>
<div class="kpi"><span>New in CISA KEV</span><strong>{len(kev_new)}</strong></div>
</div>
<h2>By priority</h2><div class="grid prio">{pills}</div>
<h2>Watched vendors</h2><div class="grid vendors">{''.join(vcards)}</div>
<h2>Urgent and high priority (P1, P2)</h2>{urgent_html}
<h2>Medium and low priority (P3, P4)</h2>{rest_html}
<footer>
<p>Sources: CVE List V5 (updated {latest}) · CISA KEV catalog v{e(meta.get('kev_catalog', '—'))}{warn}</p>
<p>Priorities: P1 – in CISA KEV or actively exploited; P2 – CVSS ≥ 9, or PoC and CVSS ≥ 7; P3 – CVSS ≥ 7 or PoC; P4 – everything else.</p>
{('<p>Previous briefs:</p><ul>' + arch + '</ul>') if arch else ''}
</footer>
</main><script>{SCRIPT}</script></body></html>"""


def issue_md(alerts, when, pages_url):
    n1 = sum(1 for r in alerts if r["_prio_n"] == 1)
    n2 = sum(1 for r in alerts if r["_prio_n"] == 2)
    lines = [f"New urgent or high priority vulnerabilities for the watched vendors (check at {when} Vilnius time):", ""]
    for r in alerts:
        tags = f" `{'; '.join(tags_en(r))}`" if tags_en(r) else ""
        lines.append(f"- **{PRIO[r['_prio_n']][0]}** [{r['CVE']}]({r['Nuoroda']}) – {r['Tiekėjas']}, "
                     f"{r['Produktas / komponentas']}, CVSS {cvss_txt(r.get('CVSS'))}{tags}  \n"
                     f"  {short_description(r, 400)} **What to do:** {what_to_do(r)}")
    if pages_url:
        lines += ["", f"Full brief: {pages_url}"]
    return f"CVE alert {when}: P1 {n1}, P2 {n2}", "\n".join(lines)


def load_runs(data_dir, days):
    runs = []
    for d in days:
        for p in sorted(glob.glob(os.path.join(data_dir, d + "*.json"))):
            try:
                doc = json.load(open(p, encoding="utf-8"))
            except (OSError, ValueError):
                continue
            runs.extend(doc["runs"] if "runs" in doc else [doc])
    return runs


def merge(runs):
    by_cve = {}
    for run in sorted(runs, key=lambda x: x["until"]):
        for r in run["rows"]:
            by_cve[r["CVE"]] = r
    return sorted(by_cve.values(), key=lambda x: (x["_prio_n"], -(x["CVSS"] or 0), x["CVE"]))


def summary(runs):
    return (sum(r["meta"].get("checked", 0) for r in runs), sum(r["meta"].get("failed", 0) for r in runs),
            min(to_local(r["since"]) for r in runs), max(to_local(r["until"]) for r in runs))


def render_pages(docs, meta, until, days, rows=None, current_until=None):
    """Writes archive/<day>.html for each of `days` and the rolling 24-hour index.html."""
    data_dir = os.path.join(docs, "data")
    arch_dir = os.path.join(docs, "archive")
    os.makedirs(arch_dir, exist_ok=True)
    existing = sorted({os.path.basename(p)[:-5] for p in glob.glob(os.path.join(arch_dir, "*.html"))} | set(days), reverse=True)

    for day in days:
        day_runs = load_runs(data_dir, [day])
        if not day_runs:
            continue
        checked, failed, start, end = summary(day_runs)
        with open(os.path.join(arch_dir, day + ".html"), "w", encoding="utf-8") as f:
            f.write(page(merge(day_runs), meta, start, end, f"CVE brief – {day}", checked, failed, "", existing, "../", set()))

    cutoff = until - timedelta(hours=24)
    window_days = [(until - timedelta(days=1)).strftime("%Y-%m-%d"), until.strftime("%Y-%m-%d")]
    recent = [r for r in load_runs(data_dir, window_days) if to_local(r["until"]) > cutoff]
    checked, failed, start, end = summary(recent)
    # "New" = first seen in this check, or its priority went up since an earlier check in the window.
    new_ids = set()
    if rows is not None:
        earlier = {}
        for run in recent:
            if run["until"] != current_until:
                for r in run["rows"]:
                    earlier[r["CVE"]] = min(earlier.get(r["CVE"], 9), r["_prio_n"])
        new_ids = {r["CVE"] for r in rows if r["_prio_n"] < earlier.get(r["CVE"], 9)}
    with open(os.path.join(docs, "index.html"), "w", encoding="utf-8") as f:
        f.write(page(merge(recent), meta, start, end, "CVE brief – last 24 hours", checked, failed,
                     "archive/", existing, "", new_ids))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", required=True)
    ap.add_argument("--docs", required=True)
    ap.add_argument("--issue", required=True)
    ap.add_argument("--seen", default="", help="JSON file of CVEs already announced in an issue")
    ap.add_argument("--pages-url", default="")
    a = ap.parse_args()

    rows = json.load(open(a.rows, encoding="utf-8"))
    meta = json.loads(open(a.meta, encoding="utf-8").read().strip().splitlines()[-1])
    until = to_local(a.until)
    day = until.strftime("%Y-%m-%d")
    data_dir = os.path.join(a.docs, "data")
    arch_dir = os.path.join(a.docs, "archive")
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(arch_dir, exist_ok=True)

    # Append this run to the day's data file.
    day_path = os.path.join(data_dir, day + ".json")
    try:
        doc = json.load(open(day_path, encoding="utf-8"))
    except (OSError, ValueError):
        doc = {"runs": []}
    doc["runs"].append({"meta": meta, "since": a.since, "until": a.until, "rows": rows})
    json.dump(doc, open(day_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    render_pages(a.docs, meta, until, [day], rows, a.until)

    # Issue only for P1/P2 not announced before (or raised to a higher priority since).
    seen = {}
    if a.seen:
        try:
            seen = json.load(open(a.seen, encoding="utf-8"))
        except (OSError, ValueError):
            seen = {}
    alerts = [r for r in rows if r["_prio_n"] <= 2 and r["_prio_n"] < seen.get(r["CVE"], [9])[0]]
    for r in alerts:
        seen[r["CVE"]] = [r["_prio_n"], day]
    if a.seen:
        keep_from = (until - timedelta(days=90)).strftime("%Y-%m-%d")
        seen = {k: v for k, v in seen.items() if v[1] >= keep_from}
        os.makedirs(os.path.dirname(a.seen) or ".", exist_ok=True)
        json.dump(seen, open(a.seen, "w", encoding="utf-8"), indent=0, sort_keys=True)

    title, body = issue_md(alerts, until.strftime("%Y-%m-%d %H:%M"), a.pages_url)
    with open(a.issue, "w", encoding="utf-8") as f:
        f.write(body)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"urgent={len(alerts)}\ntitle={title}\ndate={until:%Y-%m-%d %H:%M}\n")
    print(json.dumps({"date": day, "rows": len(rows), "alerts": len(alerts)}))


if __name__ == "__main__":
    main()
