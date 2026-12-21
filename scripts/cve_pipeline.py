"""CVE watch pipeline: CVE List V5 (deltaLog) + CISA KEV -> filtered, prioritised rows with Lithuanian fields."""
import argparse
import json
import os
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

DELTA = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{g}xxx/{cid}.json"


def get(url, tries=3):
    for _ in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                return json.load(r)
        except Exception:
            pass
    return None


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def is_vmware(r):
    p = r["product"].lower()
    owner = any(k in r["vendor"].lower() for k in ("vmware", "broadcom")) or r["assigner"].lower() == "vmware"
    return owner and any(k in p for k in ("vmware", "vcenter", "esx", "vsphere"))


WATCH = [
    ("Microsoft", lambda r: "microsoft" in r["vendor"].lower() or r["assigner"].lower() == "microsoft"),
    ("Fortinet", lambda r: "fortinet" in r["vendor"].lower() or r["assigner"].lower() == "fortinet"),
    ("Cisco", lambda r: re.search(r"\bcisco\b", r["vendor"].lower()) or r["assigner"].lower() == "cisco"),
    ("Trellix", lambda r: "trellix" in r["vendor"].lower() or r["assigner"].lower() == "trellix"),
    ("VMware", is_vmware),
    ("Check Point", lambda r: re.search(r"check ?point", r["vendor"].lower()) or r["assigner"].lower() == "checkpoint"),
]

MS_IMPACT = [
    ("Remote Code Execution", "nuotolinis kodo vykdymas (RCE)"),
    ("Elevation of Privilege", "teisių išplėtimas (EoP)"),
    ("Information Disclosure", "informacijos atskleidimas"),
    ("Denial of Service", "paslaugos trikdymas (DoS)"),
    ("Security Feature Bypass", "saugumo funkcijos apėjimas"),
    ("Spoofing", "klastojimas (spoofing)"),
    ("Tampering", "duomenų klastojimas (tampering)"),
]
KEYWORDS = [
    (r"remote code execution|execute arbitrary code|arbitrary code execution|execute code", "savavališko kodo vykdymas"),
    (r"command injection|os command|execute (arbitrary |unauthorized )?commands", "komandų vykdymas / injekcija"),
    (r"sql injection", "SQL injekcija"),
    (r"cross-site scripting|\bxss\b", "kryžminis scenarijus (XSS)"),
    (r"path traversal|directory traversal|relative path", "kelio apėjimas (path traversal)"),
    (r"server-side request forgery|\bssrf\b", "serverio užklausų klastojimas (SSRF)"),
    (r"authentication bypass|bypass (the )?authentication|improper authentication|missing authentication", "autentifikacijos apėjimas"),
    (r"authorization bypass|improper authorization|incorrect authorization|missing authorization", "autorizacijos apėjimas"),
    (r"privilege escalation|escalate privileges|elevation of privilege|elevate privileges", "teisių išplėtimas"),
    (r"out-of-bounds write|heap overflow|heap-overflow|buffer overflow|stack-based buffer", "rašymas už atminties ribų / perpildymas"),
    (r"out-of-bounds read", "skaitymas už atminties ribų"),
    (r"use-after-free", "atminties naudojimas po atlaisvinimo (UAF)"),
    (r"denial[- ]of[- ]service|\bdos\b|resource exhaustion|uncontrolled resource", "paslaugos trikdymas (DoS)"),
    (r"information disclosure|disclose information|sensitive information|exposure of", "informacijos atskleidimas"),
    (r"open redirect", "atviras peradresavimas"),
    (r"deserialization", "nepatikimų duomenų deserializacija"),
    (r"arbitrary file (upload|write)|upload arbitrary files|file upload", "savavališkų failų įkėlimas / rašymas"),
    (r"arbitrary file (read|deletion|delete)", "savavališkų failų skaitymas / trynimas"),
    (r"symlink|symbolic link|link following", "simbolinių nuorodų piktnaudžiavimas"),
    (r"hard-?coded|hardcoded", "užkoduoti prisijungimo duomenys"),
    (r"signature verification|improper verification of cryptographic signature", "netinkamas parašo tikrinimas"),
    (r"password recovery|weak password", "silpnas slaptažodžio mechanizmas"),
    (r"race condition", "lenktynių sąlyga (race condition)"),
    (r"spoof", "klastojimas (spoofing)"),
    (r"bypass", "apsaugos apėjimas"),
]
SEV = {"CRITICAL": "Kritinis", "HIGH": "Aukštas", "MEDIUM": "Vidutinis", "LOW": "Žemas", "NONE": "Nėra", "": "Nenurodytas"}
AV = {"N": "Tinklu", "A": "Gretimu tinklu", "L": "Vietinė prieiga", "P": "Fizinė prieiga"}
PR = {"N": "Nereikia", "L": "Žemos teisės", "H": "Aukštos teisės"}
UI = {"N": "Nereikia", "R": "Reikia", "P": "Reikia", "A": "Reikia"}


def cloud_service(r):
    p = r["product"]
    if any(k in p for k in ("CLI", "client library", "Arc ", "CycleCloud", "SQL Server", "for Desktop")):
        return False
    return (p.startswith("Azure") or " Online" in p or "Copilot" in p
            or p in ("Microsoft Purview", "Microsoft Dataverse", "Microsoft Clarity", "Microsoft Entra"))


def ms_component(title):
    for en, _ in MS_IMPACT:
        if f" {en} Vulnerability" in title:
            return title.split(f" {en} Vulnerability")[0].strip(), en
    return title.replace(" Vulnerability", "").strip(), None


def vec(r, key):
    m = re.search(rf"(?:^|/){key}:([A-Z])", r["cvss_vector"] or "")
    return m.group(1) if m else ""


def lt_summary(r):
    av, pr, ui = vec(r, "AV"), vec(r, "PR"), vec(r, "UI")
    if av == "N" and pr == "N":
        ctx = "Išnaudojama tinklu be prisijungimo"
    elif av == "N":
        ctx = "Išnaudojama tinklu, reikia prisijungimo"
    elif av in ("L", "P"):
        ctx = "Reikia vietinės prieigos" if av == "L" else "Reikia fizinės prieigos"
    elif av == "A":
        ctx = "Išnaudojama iš gretimo tinklo"
    else:
        ctx = ""
    if ui in ("R", "P", "A"):
        ctx += (", " if ctx else "") + "reikia vartotojo veiksmo"
    if r["watch_vendor"] == "Microsoft":
        comp, imp = ms_component(r["title"])
        imp_lt = dict(MS_IMPACT).get(imp, "pažeidžiamumas")
        s = f"{comp}: {imp_lt}."
    else:
        text = (r["title"] + " " + r["description"]).lower()
        kinds = []
        for rx, lt in KEYWORDS:
            if re.search(rx, text) and lt not in kinds:
                if lt == "apsaugos apėjimas" and any("apėjimas" in k for k in kinds):
                    continue
                kinds.append(lt)
        prod = r["product"].split("; ")[0] if r["product"] else r["watch_vendor"]
        s = f"{prod}: {', '.join(kinds[:3]) if kinds else 'pažeidžiamumas (žr. originalų aprašymą)'}."
    return s + (f" {ctx}." if ctx else "")


def lt_action(r):
    if r["watch_vendor"] == "Microsoft":
        if r["cloud"]:
            return "Debesų paslauga – pataisą paprastai įdiegia Microsoft; patikrinkite MSRC, ar reikia veiksmų iš jūsų pusės."
        d = datetime.strptime(r["published"], "%Y-%m-%d") if r["published"] else None
        if d and d.weekday() == 1 and 8 <= d.day <= 14:
            return f"Įdiegti {d:%Y-%m} mėn. Microsoft saugumo atnaujinimus (Patch Tuesday)."
        return "Įdiegti Microsoft saugumo atnaujinimą (žr. MSRC)."
    return "Atnaujinti pagal gamintojo saugumo biuletenį."


def exploit_signal(r):
    e = vec(r, "E")
    return r["ssvc_exploitation"] == "poc" or e in ("P", "F", "H")


def priority(r, kev):
    s = r["cvss_score"] or 0
    if r["cve_id"] in kev or r["ssvc_exploitation"] == "active":
        return 1, "P1 Skubu"
    if s >= 9.0 or (exploit_signal(r) and s >= 7.0):
        return 2, "P2 Aukštas"
    if s >= 7.0 or exploit_signal(r):
        return 3, "P3 Vidutinis"
    return 4, "P4 Žemas"


def exploit_lt(r, kev):
    if r["cve_id"] in kev or r["ssvc_exploitation"] == "active":
        return "Aktyviai išnaudojamas"
    e = vec(r, "E")
    if e in ("F", "H"):
        return "Yra veikiantis išnaudojimo kodas"
    if r["ssvc_exploitation"] == "poc" or e == "P":
        return "Yra koncepcijos įrodymas (PoC)"
    if r["ssvc_exploitation"] == "none":
        return "Išnaudojimo nepastebėta"
    return "Nežinoma"


def best_cvss(containers):
    found = []
    for c in containers:
        for m in c.get("metrics", []) or []:
            for key, ver in (("cvssV4_0", 4.0), ("cvssV3_1", 3.1), ("cvssV3_0", 3.0), ("cvssV2_0", 2.0)):
                if key in m:
                    x = m[key]
                    found.append((ver, x.get("baseScore"), x.get("baseSeverity", ""), x.get("vectorString", "")))
    if not found:
        return ("", None, "", "")
    found.sort(key=lambda t: t[0], reverse=True)
    return found[0]


def flatten(rec):
    meta = rec.get("cveMetadata", {})
    cna = rec.get("containers", {}).get("cna", {})
    adp = rec.get("containers", {}).get("adp", []) or []
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    aff = cna.get("affected", []) or []
    vendors = sorted({a.get("vendor", "") for a in aff if a.get("vendor") and a.get("vendor") != "n/a"})
    products = sorted({a.get("product", "") for a in aff if a.get("product") and a.get("product") != "n/a"})
    cwes = sorted({d.get("cweId", "") for p in cna.get("problemTypes", []) for d in p.get("descriptions", []) if d.get("cweId")})
    ver, score, sev, vector = best_cvss([cna] + adp)
    exploitation = ""
    for a in adp:
        for m in a.get("metrics", []) or []:
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o.get("content", {}).get("options", []):
                    if "Exploitation" in opt:
                        exploitation = opt["Exploitation"]
    return {
        "cve_id": meta.get("cveId", ""), "state": meta.get("state", ""),
        "published": (meta.get("datePublished") or "")[:10], "assigner": meta.get("assignerShortName", ""),
        "vendor": "; ".join(vendors), "product": "; ".join(products),
        "cvss_score": score, "severity": (sev or "").upper(), "cvss_vector": vector,
        "cwe": "; ".join(cwes), "ssvc_exploitation": exploitation,
        "title": cna.get("title", ""), "description": desc.replace("\n", " "),
    }


def raw_link(cid):
    _, y, num = cid.split("-")
    return RAW.format(y=y, g=num[:-3], cid=cid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--also", default="")
    a = ap.parse_args()
    os.makedirs(a.workdir, exist_ok=True)
    since = ts(a.since)

    delta = get(DELTA)
    kev_doc = get(KEV)
    if delta is None or kev_doc is None:
        raise SystemExit("SOURCE FAILED: " + ("CVE deltaLog " if delta is None else "") + ("CISA KEV" if kev_doc is None else ""))
    json.dump(kev_doc, open(os.path.join(a.workdir, "kev.json"), "w"))
    kev = {v["cveID"]: v for v in kev_doc["vulnerabilities"]}

    ids = {}
    for e in delta:
        if ts(e["fetchTime"]) >= since:
            for n in e.get("new", []):
                ids[n["cveId"]] = n["githubLink"]
    for v in kev.values():
        if v["dateAdded"] >= a.since[:10]:
            ids.setdefault(v["cveID"], raw_link(v["cveID"]))
    for cid in filter(None, a.also.split(",")):
        ids.setdefault(cid.strip(), raw_link(cid.strip()))

    with ThreadPoolExecutor(max_workers=48) as ex:
        recs = list(ex.map(get, ids.values()))
    failed = sum(1 for r in recs if r is None)

    rows = []
    for rec in recs:
        if not rec or rec.get("cveMetadata", {}).get("state") != "PUBLISHED":
            continue
        r = flatten(rec)
        vendor = next((name for name, f in WATCH if f(r)), None)
        if not vendor:
            continue
        r["watch_vendor"] = vendor
        r["cloud"] = vendor == "Microsoft" and cloud_service(r)
        text = (r["product"] + " " + r["title"]).lower()
        tags = [t for t, k in (("Hyper-V", "hyper-v"), ("Exchange", "exchange server")) if k in text]
        if r["cloud"]:
            tags.append("Debesų paslauga")
        r["prio_n"], r["priority"] = priority(r, kev)
        k = kev.get(r["cve_id"], {})
        comp = ms_component(r["title"])[0] if vendor == "Microsoft" and r["title"] else r["product"]
        rows.append({
            "Prioritetas": r["priority"],
            "CVE": r["cve_id"],
            "Tiekėjas": vendor,
            "Produktas / komponentas": comp[:150],
            "Santrauka (LT)": lt_summary(r),
            "Ką daryti": lt_action(r),
            "CVSS": r["cvss_score"],
            "Sunkumas": SEV.get(r["severity"], r["severity"]),
            "Ataka": AV.get(vec(r, "AV"), ""),
            "Prisijungimas": PR.get(vec(r, "PR"), ""),
            "Vartotojo veiksmas": UI.get(vec(r, "UI"), ""),
            "Išnaudojimas": exploit_lt(r, kev),
            "CISA KEV įtraukta": k.get("dateAdded", ""),
            "KEV terminas": k.get("dueDate", ""),
            "Ransomware (KEV)": {"Known": "Taip", "Unknown": "Nežinoma"}.get(k.get("knownRansomwareCampaignUse", ""), ""),
            "Žymos": "; ".join(tags),
            "Paskelbta": r["published"],
            "CWE": r["cwe"],
            "Paveikti produktai": r["product"][:300],
            "Nuoroda": f"https://www.cve.org/CVERecord?id={r['cve_id']}",
            "Aprašymas (EN)": r["description"][:700],
            "_prio_n": r["prio_n"],
        })
    rows.sort(key=lambda x: (x["_prio_n"], -(x["CVSS"] or 0), x["CVE"]))
    json.dump(rows, open(a.out, "w"), ensure_ascii=False, indent=0)
    latest = delta[0]["fetchTime"] if delta else ""
    print(json.dumps({"checked": len(ids), "failed": failed, "watched_rows": len(rows),
                      "kev_catalog": kev_doc.get("catalogVersion"), "cve_list_latest": latest}))


if __name__ == "__main__":
    main()
