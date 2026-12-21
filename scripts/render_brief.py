"""Turns rows.json from cve_pipeline.py into a static English HTML brief (GitHub Pages) and an issue body for P1/P2."""
import argparse
import glob
import html
import json
import os
import re
from datetime import datetime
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


def card(r):
    label, cls = PRIO[r["_prio_n"]]
    tags = "".join(f'<span class="tag">{e(t)}</span>' for t in tags_en(r))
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


def page(rows, meta, since, until, archive_prefix, archive_names, home_link):
    date = until.strftime("%Y-%m-%d")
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
    urgent_html = "".join(card(r) for r in urgent) or '<p class="empty">No P1 or P2 entries.</p>'
    if rest:
        trs = "".join(
            f"<tr><td><span class=\"badge {PRIO[r['_prio_n']][1]}\">{e(PRIO[r['_prio_n']][0])}</span></td>"
            f"<td class=\"num\"><a href=\"{e(r['Nuoroda'])}\">{e(r['CVE'])}</a></td><td>{e(r['Tiekėjas'])}</td>"
            f"<td>{e(r['Produktas / komponentas'])}</td><td class=\"num\">{cvss_txt(r.get('CVSS'))}</td>"
            f"<td>{e(short_description(r))}</td></tr>" for r in rest)
        rest_html = ('<input id="q" type="search" placeholder="Filter: CVE, vendor, product…" aria-label="Filter the list">'
                     '<div class="tablewrap"><table id="rest"><thead><tr><th>Priority</th><th>CVE</th><th>Vendor</th>'
                     f'<th>Product</th><th>CVSS</th><th>Description</th></tr></thead><tbody>{trs}</tbody></table></div>')
    else:
        rest_html = '<p class="empty">No P3 or P4 entries.</p>'

    warn = f" · {meta['failed']} records could not be downloaded" if meta.get("failed") else ""
    latest = to_local(meta["cve_list_latest"]).strftime("%m-%d %H:%M") if meta.get("cve_list_latest") else "—"
    arch = "".join(f'<li><a href="{archive_prefix}{e(n)}.html">{e(n[:10] + " " + n[11:13] + ":" + n[13:15])}</a></li>' for n in archive_names[:30])
    home = f'<p class="sub"><a href="{home_link}">← Latest brief</a></p>' if home_link else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CVE brief – {date}</title><style>{CSS}</style></head>
<body><main>
{home}<h1>CVE brief – {date}</h1>
<p class="sub">Period: {since:%m-%d %H:%M} – {until:%m-%d %H:%M} (Vilnius time)</p>
<div class="banner {cls}" role="status"><span class="ico" aria-hidden="true">{ico}</span><div><b>{e(title)}</b><span>{e(sub)}</span></div></div>
<div class="kpis">
<div class="kpi"><span>New CVEs checked</span><strong>{meta.get('checked', 0)}</strong></div>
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


def issue_md(rows, meta, date, since, pages_url):
    urgent = [r for r in rows if r["_prio_n"] <= 2]
    counts = {p: sum(1 for r in rows if r["_prio_n"] == p) for p in PRIO}
    kev_new = sum(1 for r in rows if r.get("CISA KEV įtraukta") and r["CISA KEV įtraukta"] >= since.strftime("%Y-%m-%d"))
    lines = [f"Checked {meta.get('checked', 0)} new CVEs; {len(rows)} concern the watched vendors "
             f"(P1: {counts[1]}, P2: {counts[2]}, P3: {counts[3]}, P4: {counts[4]}). "
             f"New CISA KEV entries for these vendors: {kev_new}.", ""]
    for r in urgent:
        tags = f" `{'; '.join(tags_en(r))}`" if tags_en(r) else ""
        lines.append(f"- **{PRIO[r['_prio_n']][0]}** [{r['CVE']}]({r['Nuoroda']}) – {r['Tiekėjas']}, "
                     f"{r['Produktas / komponentas']}, CVSS {cvss_txt(r.get('CVSS'))}{tags}  \n"
                     f"  {short_description(r, 400)} **What to do:** {what_to_do(r)}")
    if pages_url:
        lines += ["", f"Full brief: {pages_url}"]
    return f"CVE brief {date}: P1 {counts[1]}, P2 {counts[2]}", "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", required=True)
    ap.add_argument("--docs", required=True)
    ap.add_argument("--issue", required=True)
    ap.add_argument("--pages-url", default="")
    a = ap.parse_args()

    rows = json.load(open(a.rows, encoding="utf-8"))
    meta = json.loads(open(a.meta, encoding="utf-8").read().strip().splitlines()[-1])
    since, until = to_local(a.since), to_local(a.until)
    date = until.strftime("%Y-%m-%d")
    name = until.strftime("%Y-%m-%d_%H%M")

    os.makedirs(os.path.join(a.docs, "archive"), exist_ok=True)
    os.makedirs(os.path.join(a.docs, "data"), exist_ok=True)
    json.dump({"meta": meta, "since": a.since, "until": a.until, "rows": rows},
              open(os.path.join(a.docs, "data", name + ".json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    existing = sorted({os.path.basename(p)[:-5] for p in glob.glob(os.path.join(a.docs, "archive", "*.html"))} | {name}, reverse=True)
    with open(os.path.join(a.docs, "archive", name + ".html"), "w", encoding="utf-8") as f:
        f.write(page(rows, meta, since, until, "", existing, "../"))
    with open(os.path.join(a.docs, "index.html"), "w", encoding="utf-8") as f:
        f.write(page(rows, meta, since, until, "archive/", existing, ""))

    title, body = issue_md(rows, meta, date, since, a.pages_url)
    with open(a.issue, "w", encoding="utf-8") as f:
        f.write(body)
    urgent = sum(1 for r in rows if r["_prio_n"] <= 2)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"urgent={urgent}\ntitle={title}\ndate={date}\n")
    print(json.dumps({"date": date, "rows": len(rows), "urgent": urgent}))


if __name__ == "__main__":
    main()
