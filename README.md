# CVE suvestinė

Kasdien automatiškai tikrina naujus pažeidžiamumus (CVE) šiems gamintojams: Microsoft (ypač Hyper-V ir Exchange), Fortinet, Cisco, Trellix, VMware (vCenter / ESXi / Workstation / Fusion / VCF) ir Check Point.

- **Šaltiniai:** oficialus CVE List V5 (CVEProject/cvelistV5) ir CISA KEV katalogas.
- **Rezultatas:** vaizdinis puslapis GitHub Pages svetainėje. Ankstesnės suvestinės saugomos archyve.
- **Pranešimas:** jei randama P1 arba P2, sukuriamas GitHub Issue, o GitHub atsiunčia el. laišką.

## Prioritetai

| Prioritetas | Kada |
|---|---|
| P1 Skubu | Įtrauktas į CISA KEV arba aktyviai išnaudojamas |
| P2 Aukštas | CVSS ≥ 9, arba yra PoC / išnaudojimo kodas ir CVSS ≥ 7 |
| P3 Vidutinis | CVSS ≥ 7 arba yra išnaudojimo požymis |
| P4 Žemas | Kiti |

## Įdiegimas (apie 10 min.)

1. **Sukurkite repozitoriją** GitHub'e (pvz., `cve-suvestine`).
   Nemokamoje paskyroje GitHub Pages veikia tik su **viešomis (Public)** repozitorijomis. Su privačia jums reikės GitHub Pro / Team. Kitas variantas: nenaudoti Pages ir pasikliauti tik Issue pranešimais.
2. **Įkelkite failus**, išlaikydami aplankų struktūrą:
   ```
   .github/workflows/cve-suvestine.yml
   scripts/cve_pipeline.py
   scripts/render_brief.py
   docs/.nojekyll
   README.md
   ```
   - Per naršyklę: **Add file → Upload files** ir nutempkite failus.
     Aplankas `.github` daugelyje sistemų paslėptas. Patogiausia workflow failą sukurti taip: **Add file → Create new file**, kaip pavadinimą įrašykite `.github/workflows/cve-suvestine.yml` ir įklijuokite turinį.
   - Arba per terminalą:
     ```bash
     git init && git add . && git commit -m "CVE suvestinė"
     git branch -M main
     git remote add origin https://github.com/<jūsų-vardas>/cve-suvestine.git
     git push -u origin main
     ```
3. **Įjunkite GitHub Pages:** Settings → Pages → *Build and deployment* → Source: **Deploy from a branch** → Branch: `main`, aplankas `/docs` → Save.
4. **Leiskite workflow rašyti** (jei pirmas paleidimas nepavyks su klaida 403): Settings → Actions → General → *Workflow permissions* → **Read and write permissions** → Save.
5. **Pirmas paleidimas:** Actions → **CVE suvestinė** → **Run workflow**. Po 1–3 min. puslapis bus adresu
   `https://<jūsų-vardas>.github.io/cve-suvestine/`.

Toliau suvestinė generuojama kasdien 07:17 Vilniaus laiku (vasarą 08:17).

## Pranešimai el. paštu

Repozitorijos, kurias sukūrėte, stebite automatiškai, todėl apie naują Issue gausite laišką. Jei laiškai neateina:
- repozitorijos viršuje paspauskite **Watch → All Activity** (arba **Custom → Issues**);
- patikrinkite, ar įjungti el. laiškai: github.com/settings/notifications.

## Keitimai

- **Laikas:** pakeiskite `cron` eilutę faile `.github/workflows/cve-suvestine.yml`. Laikas nurodomas UTC.
- **Gamintojai:** sąrašas `WATCH` faile `scripts/cve_pipeline.py`. Kortelių sąrašas `VENDORS` faile `scripts/render_brief.py`.
- **Laikotarpis:** kiekvienas paleidimas tikrina laikotarpį nuo ankstesnio paleidimo, kuris įrašytas `state/last_run.txt`. Taip niekas nepraleidžiama, net jei GitHub paleidimą vėlina. Ištrynus šį failą, tikrinamos paskutinės 24 val.

## Kaip tai veikia

1. `scripts/cve_pipeline.py` atsisiunčia CVE List V5 `deltaLog` ir CISA KEV katalogą. Jis atrenka stebimų gamintojų įrašus, priskiria prioritetus ir užpildo lietuviškus laukus.
2. `scripts/render_brief.py` sugeneruoja `docs/index.html` (naujausią suvestinę), archyvo kopiją `docs/archive/` ir duomenis `docs/data/`.
3. Jei yra P1 ar P2, workflow sukuria Issue.
4. Pakeitimai įrašomi (commit) atgal į repozitoriją, o GitHub Pages juos parodo.
