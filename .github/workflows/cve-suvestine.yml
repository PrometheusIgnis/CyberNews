name: CVE suvestinė

on:
  schedule:
    # Kas valandą, 17-ą minutę. GitHub kartais paleidžia keliomis minutėmis vėliau.
    - cron: "17 * * * *"
  workflow_dispatch:
    inputs:
      backfill_from:
        description: "Užpildyti duomenis nuo datos (YYYY-MM-DD, iki 30 d. atgal). Įprastam paleidimui palikite tuščią."
        required: false
        default: ""

permissions:
  contents: write
  issues: write

concurrency:
  group: cve-suvestine
  cancel-in-progress: false

jobs:
  suvestine:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Laikotarpis (nuo paskutinio paleidimo)
        id: window
        env:
          BACKFILL: ${{ github.event.inputs.backfill_from }}
        run: |
          if [ -n "$BACKFILL" ]; then
            if ! [[ "$BACKFILL" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then echo "Data turi būti YYYY-MM-DD"; exit 1; fi
            SINCE=$(date -u -d "TZ=\"Europe/Vilnius\" $BACKFILL 00:00" +%Y-%m-%dT%H:%M:%SZ)
          elif [ -s state/last_run.txt ]; then
            SINCE=$(cat state/last_run.txt)
          else
            SINCE=$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ)
          fi
          echo "since=$SINCE" >> "$GITHUB_OUTPUT"
          echo "until=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"

      - name: Surinkti CVE (CVE List V5 + CISA KEV)
        env:
          SINCE: ${{ steps.window.outputs.since }}
        run: |
          mkdir -p run
          python3 -I scripts/cve_pipeline.py --since "$SINCE" --workdir run --out run/rows.json > run/meta.json \
            || { sleep 60; python3 -I scripts/cve_pipeline.py --since "$SINCE" --workdir run --out run/rows.json > run/meta.json; }
          cat run/meta.json

      - name: Sugeneruoti puslapį
        id: render
        env:
          SINCE: ${{ steps.window.outputs.since }}
          UNTIL: ${{ steps.window.outputs.until }}
          BACKFILL: ${{ github.event.inputs.backfill_from }}
        run: |
          PAGES_URL="https://${GITHUB_REPOSITORY_OWNER,,}.github.io/${GITHUB_REPOSITORY#*/}/"
          if [ -n "$BACKFILL" ]; then
            python3 scripts/backfill.py --rows run/rows.json --meta run/meta.json \
              --since "$SINCE" --until "$UNTIL" --docs docs --seen state/alerted.json
          else
          python3 -I scripts/render_brief.py --rows run/rows.json --meta run/meta.json \
            --since "$SINCE" --until "$UNTIL" --docs docs --issue run/issue.md \
            --seen state/alerted.json --pages-url "$PAGES_URL"
          fi
          mkdir -p state
          echo "$UNTIL" > state/last_run.txt

      - name: Pranešti per Issue, jei yra P1 ar P2
        if: steps.render.outputs.urgent != '0'
        env:
          GH_TOKEN: ${{ github.token }}
          TITLE: ${{ steps.render.outputs.title }}
        run: gh issue create --title "$TITLE" --body-file run/issue.md

      - name: Išsaugoti puslapį ir būseną
        env:
          DATE: ${{ steps.render.outputs.date }}
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add docs state
          git commit -m "CVE suvestinė $DATE" || exit 0
          git push
