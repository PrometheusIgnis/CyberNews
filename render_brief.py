"""Turns rows.json from cve_pipeline.py into a static HTML brief (GitHub Pages) and an issue body for P1/P2."""
import argparse
import glob
import html
import json
import os
from datetime import datetime
from zoneinfo import ZoneInfo

VLN = ZoneInfo("Europe/Vilnius")
VENDORS = ["Microsoft", "Fortinet", "Cisco", "Trellix", "VMware", "Check Point"]
VENDOR_NOTE = {"VMware": "vCenter · ESXi · Workstation · Fusion · VCF"}
PRIO = {1: ("P1 Skubu", "crit"), 2: ("P2 Aukštas", "high"), 3: ("P3 Vidutinis", "med"), 4: ("P4 Žemas", "low")}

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
h2{font-size:14px;font-weight:600;color:var(--muted);margin:28px 0 10px;text-transform:none}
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
details{margin-top:8px;font-size:13px;color:var(--muted)}
summary{cursor:pointer}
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


def banner(counts, total):
    if counts[1]:
        return "crit", "!", f"Skubu: {counts[1]} aktyviai išnaudojam{'as' if counts[1] == 1 else 'i'} pažeidžiamum{'as' if counts[1] == 1 else 'ai'}", "Įdiekite pataisas pirmiausia šiems įrašams"
    if counts[2]:
        return "high", "!", f"Aukštas prioritetas: {counts[2]} pažeidžiamum{'as' if counts[2] == 1 else 'ai'}", "Suplanuokite atnaujinimus artimiausiomis dienomis"
    if total:
        return "ok", "✓", "Skubių veiksmų nereikia", f"{total} nauji vidutinio ar žemo prioriteto įrašai – žr. sąrašą žemiau"
    return "ok", "✓", "Skubių veiksmų nereikia", "Per laikotarpį stebimiems gamintojams naujų CVE nėra"


def card(r):
    label, cls = PRIO[r["_prio_n"]]
    tags = "".join(f'<span class="tag">{e(t)}</span>' for t in filter(None, (r.get("Žymos") or "").split("; ")))
    kev = ""
    if r.get("CISA KEV įtraukta"):
        kev = f" · CISA KEV nuo {e(r['CISA KEV įtraukta'])}, terminas {e(r.get('KEV terminas'))}"
        if r.get("Ransomware (KEV)") == "Taip":
            kev += " · naudojamas išpirkos reikalaujančiose atakose"
    attack = " · ".join(x for x in (
        f"Ataka: {r['Ataka']}" if r.get("Ataka") else "",
        f"Prisijungimas: {r['Prisijungimas']}" if r.get("Prisijungimas") else "",
        f"Vartotojo veiksmas: {r['Vartotojo veiksmas']}" if r.get("Vartotojo veiksmas") else "") if x)
    return f"""<article class="card">
<div class="head"><span class="badge {cls}">{e(label)}</span><a class="cve" href="{e(r['Nuoroda'])}">{e(r['CVE'])}</a>{tags}<span class="cvss">CVSS {cvss_txt(r.get('CVSS'))}</span></div>
<p class="prod">{e(r['Tiekėjas'])} · {e(r['Produktas / komponentas'])}</p>
<p>{e(r['Santrauka (LT)'])}</p>
<p><b>Ką daryti:</b> {e(r['Ką daryti'])}</p>
<p class="meta">Išnaudojimas: {e(r['Išnaudojimas'])}{kev}{(' · ' + e(attack)) if attack else ''}</p>
<details><summary>Originalus aprašymas (EN)</summary><p>{e(r['Aprašymas (EN)'])}</p></details>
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
            parts = [f"{PRIO[p][0].split()[0]}: {n}" for p in PRIO if (n := sum(1 for r in vr if r['_prio_n'] == p))]
            line = " · ".join(parts)
        else:
            line = "Naujų nėra"
        if v == "Microsoft":
            hv = sum(1 for r in vr if "Hyper-V" in (r.get("Žymos") or ""))
            ex = sum(1 for r in vr if "Exchange" in (r.get("Žymos") or ""))
            line += f"<br>Hyper-V: {hv} · Exchange: {ex}"
        elif v in VENDOR_NOTE and not vr:
            line += f"<br>{e(VENDOR_NOTE[v])}"
        vcards.append(f'<div class="vendor"><div class="top">{e(v)}<span>{len(vr)}</span></div><p>{line}</p></div>')

    urgent = [r for r in rows if r["_prio_n"] <= 2]
    rest = [r for r in rows if r["_prio_n"] > 2]
    urgent_html = "".join(card(r) for r in urgent) or '<p class="empty">P1 ir P2 įrašų nėra.</p>'
    if rest:
        trs = "".join(
            f"<tr><td><span class=\"badge {PRIO[r['_prio_n']][1]}\">{e(PRIO[r['_prio_n']][0])}</span></td>"
            f"<td class=\"num\"><a href=\"{e(r['Nuoroda'])}\">{e(r['CVE'])}</a></td><td>{e(r['Tiekėjas'])}</td>"
            f"<td>{e(r['Produktas / komponentas'])}</td><td class=\"num\">{cvss_txt(r.get('CVSS'))}</td>"
            f"<td>{e(r['Santrauka (LT)'])}</td></tr>" for r in rest)
        rest_html = ('<input id="q" type="search" placeholder="Filtruoti: CVE, gamintojas, produktas…" aria-label="Filtruoti sąrašą">'
                     '<div class="tablewrap"><table id="rest"><thead><tr><th>Prioritetas</th><th>CVE</th><th>Gamintojas</th>'
                     f'<th>Produktas</th><th>CVSS</th><th>Santrauka</th></tr></thead><tbody>{trs}</tbody></table></div>')
    else:
        rest_html = '<p class="empty">P3 ir P4 įrašų nėra.</p>'

    warn = f" · {meta['failed']} įrašų nepavyko atsisiųsti" if meta.get("failed") else ""
    latest = to_local(meta["cve_list_latest"]).strftime("%m-%d %H:%M") if meta.get("cve_list_latest") else "—"
    arch = "".join(f'<li><a href="{archive_prefix}{e(n)}.html">{e(n.replace("_", " ")[:13] + ":" + n[-2:])}</a></li>' for n in archive_names[:30])
    home = f'<p class="sub"><a href="{home_link}">← Naujausia suvestinė</a></p>' if home_link else ""

    return f"""<!doctype html>
<html lang="lt"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CVE suvestinė – {date}</title><style>{CSS}</style></head>
<body><main>
{home}<h1>CVE suvestinė – {date}</h1>
<p class="sub">Laikotarpis: {since:%m-%d %H:%M} – {until:%m-%d %H:%M} (Vilniaus laiku)</p>
<div class="banner {cls}" role="status"><span class="ico" aria-hidden="true">{ico}</span><div><b>{e(title)}</b><span>{e(sub)}</span></div></div>
<div class="kpis">
<div class="kpi"><span>Patikrinta naujų CVE</span><strong>{meta.get('checked', 0)}</strong></div>
<div class="kpi"><span>Stebimų gamintojų</span><strong>{len(rows)}</strong></div>
<div class="kpi"><span>Nauji CISA KEV</span><strong>{len(kev_new)}</strong></div>
</div>
<h2>Pagal prioritetą</h2><div class="grid prio">{pills}</div>
<h2>Stebimi gamintojai</h2><div class="grid vendors">{''.join(vcards)}</div>
<h2>Skubu ir aukštas prioritetas (P1, P2)</h2>{urgent_html}
<h2>Vidutinis ir žemas prioritetas (P3, P4)</h2>{rest_html}
<footer>
<p>Šaltiniai: CVE List V5 (atnaujinta {latest}) · CISA KEV katalogas v{e(meta.get('kev_catalog', '—'))}{warn}</p>
<p>Prioritetai: P1 – CISA KEV arba aktyviai išnaudojamas; P2 – CVSS ≥ 9 arba PoC ir CVSS ≥ 7; P3 – CVSS ≥ 7 arba PoC; P4 – kiti.</p>
{('<p>Ankstesnės suvestinės:</p><ul>' + arch + '</ul>') if arch else ''}
</footer>
</main><script>{SCRIPT}</script></body></html>"""


def issue_md(rows, meta, date, since, pages_url):
    urgent = [r for r in rows if r["_prio_n"] <= 2]
    counts = {p: sum(1 for r in rows if r["_prio_n"] == p) for p in PRIO}
    kev_new = sum(1 for r in rows if r.get("CISA KEV įtraukta") and r["CISA KEV įtraukta"] >= since.strftime("%Y-%m-%d"))
    lines = [f"Patikrinta {meta.get('checked', 0)} naujų CVE, stebimiems gamintojams – {len(rows)} "
             f"(P1: {counts[1]}, P2: {counts[2]}, P3: {counts[3]}, P4: {counts[4]}). "
             f"CISA KEV naujų stebimiems gamintojams: {kev_new}.", ""]
    for r in urgent:
        tags = f" `{r['Žymos']}`" if r.get("Žymos") else ""
        lines.append(f"- **{PRIO[r['_prio_n']][0]}** [{r['CVE']}]({r['Nuoroda']}) – {r['Tiekėjas']}, "
                     f"{r['Produktas / komponentas']}, CVSS {cvss_txt(r.get('CVSS'))}{tags}  \n"
                     f"  {r['Santrauka (LT)']} **Ką daryti:** {r['Ką daryti']}")
    if pages_url:
        lines += ["", f"Visa suvestinė: {pages_url}"]
    return f"CVE suvestinė {date}: P1 {counts[1]}, P2 {counts[2]}", "\n".join(lines)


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
