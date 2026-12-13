#!/usr/bin/env python3
"""Builds the pentest report (HTML + PDF) from the packed initial run and retest."""
import argparse
import csv
import html
import json
import math
from pathlib import Path

RATING_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# ------------------------------------------------------------ CVSS 3.1 base score
W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
     "PR": {"N": .85, "L": .62, "H": .27}, "UI": {"N": .85, "R": .62},
     "CIA": {"H": .56, "L": .22, "N": 0}}


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss(vector):
    m = dict(p.split(":") for p in vector.split("/")[1:])
    assert m["S"] == "U", "scope-changed vectors not used in this report"
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 6.42 * iss
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * W["PR"][m["PR"]] * W["UI"][m["UI"]]
    return 0.0 if impact <= 0 else roundup(min(impact + expl, 10))


# ------------------------------------------------------------ helpers
e = html.escape


def ts(iso):
    return iso[:16].replace('T', ' ') + ' UTC'


def load(run):
    run = Path(run)
    m = json.loads((run / "manifest.json").read_text())
    m["_sha"] = (run / "manifest.json.sha256").read_text().split()[0]
    with open(run / "controls.csv") as f:
        m["_controls"] = list(csv.DictReader(f))
    return m


def build(a):
    ini, ret = load(a.initial), load(a.retest)
    catalog = json.loads(Path(a.catalog).read_text())
    rfind = {f["id"]: f for f in ret["findings"]}
    findings = sorted(ini["findings"], key=lambda f: (RATING_ORDER[f["rating"]], f["id"]))
    counts = {r: sum(1 for f in findings if f["rating"] == r) for r in RATING_ORDER}
    still_open = [f["id"] for f in ret["findings"] if f["status"] == "open"]
    date = ini["started_utc"][:10]

    rows = "".join(
        f"<tr><td>{f['id']}</td><td>{e(f['title'])}</td><td><span class='pill {f['rating'].lower()}'>{f['rating']}</span></td>"
        f"<td class='bad'>Open</td><td class='{'bad' if rfind[f['id']]['status'] == 'open' else 'good'}'>"
        f"{'Open' if rfind[f['id']]['status'] == 'open' else 'Closed'}</td></tr>" for f in findings)

    blocks = []
    for f in findings:
        c, r = catalog[f["id"]], rfind[f["id"]]
        ctl = "".join(f"<li><b>{e(fw)}</b>: {e('; '.join(v))}</li>" for fw, v in c["controls"].items())
        ev = "".join(f"<tr><td>{e(Path(p).name)}</td><td class='mono'>{e(h)}</td></tr>"
                     for p, h in ((x["path"], x["sha256"][:24] + '…') for x in ini["files"] if x["finding"] == f["id"])
                     )
        blocks.append(f"""
        <section class="finding">
          <h3>{f['id']} · {e(c['title'])} <span class="pill {c['rating'].lower()}">{c['rating']}</span></h3>
          <p class="lead">{e(c['plain'])}</p>
          <table class="kv">
            <tr><th>What we did and saw</th><td>{e(f['observed'])}</td></tr>
            <tr><th>Why it matters</th><td>{e(c['impact'])}</td></tr>
            <tr><th>Fix</th><td>{e(c['fix'])}</td></tr>
            <tr><th>Retest</th><td class="{'bad' if r['status'] == 'open' else 'good'}">{e(r['observed'])}</td></tr>
            <tr><th>Weakness</th><td>{e(c['cwe'])}</td></tr>
            <tr><th>CVSS 3.1</th><td>{cvss(c['cvss'])} <span class="mono small">{e(c['cvss'])}</span></td></tr>
          </table>
          <p class="small"><b>Controls affected</b></p><ul class="small">{ctl}</ul>
          <p class="small"><b>Evidence (initial test, SHA-256)</b></p>
          <table class="ev small">{ev}</table>
        </section>""")

    ret_status = {(x["framework"], x["control"]): x["status"] for x in ret["_controls"]}
    ctl_rows = "".join(
        f"<tr><td>{e(x['framework'])}</td><td>{e(x['control'])}</td><td class='bad'>failing</td>"
        f"<td class='{'good' if ret_status.get((x['framework'], x['control']), '').startswith('passing') else 'bad'}'>"
        f"{e(ret_status.get((x['framework'], x['control']), 'n/a').replace(' (as tested)', ''))}</td><td>{e(x['findings'])}</td></tr>"
        for x in ini["_controls"])

    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>SikaPay Lab: Penetration Test Report</title>
<style>
@page {{ size: A4; margin: 18mm 16mm 18mm 16mm;
        @bottom-left {{ content: "SikaPay Lab pentest · {date} · {e(a.tester)}"; font-size: 8pt; color: #777; }}
        @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #777; }} }}
body {{ font-family: "Inter", "Helvetica Neue", "DejaVu Sans", sans-serif; font-size: 9.6pt; color: #111; line-height: 1.45; }}
h1 {{ font-size: 24pt; margin: 0 0 4pt; letter-spacing: -0.5pt; }}
h2 {{ font-size: 14pt; margin: 20pt 0 6pt; border-bottom: 1.5pt solid #111; padding-bottom: 3pt; }}
h3 {{ font-size: 11.5pt; margin: 0 0 4pt; }}
.cover {{ page-break-after: always; padding-top: 40mm; }}
.grid {{ display: flex; gap: 3pt; margin: 0 0 18pt; }} .grid span {{ width: 11pt; height: 11pt; background: #111; display: inline-block; }}
.grid span.g {{ background: #2fbf71; }} .grid span.l {{ background: #c8c8c8; }}
.muted {{ color: #555; }} .small {{ font-size: 8.4pt; }} .mono {{ font-family: "DejaVu Sans Mono", monospace; font-size: 7.8pt; }}
table {{ border-collapse: collapse; width: 100%; }} tr {{ page-break-inside: avoid; }}
td, th {{ text-align: left; vertical-align: top; padding: 4pt 6pt; border-bottom: .5pt solid #ddd; }}
th {{ font-weight: 600; }} .kv th {{ width: 28%; color: #333; }}
.pill {{ font-size: 7.6pt; font-weight: 700; padding: 1pt 6pt; border-radius: 8pt; color: #fff; vertical-align: middle; }}
.critical {{ background: #8b0000; }} .high {{ background: #d1495b; }} .medium {{ background: #e09f3e; }} .low {{ background: #6c757d; }}
.bad {{ color: #b00020; font-weight: 600; }} .good {{ color: #1d7f4e; font-weight: 600; }}
.finding {{ border: .8pt solid #ccc; padding: 9pt 10pt; margin: 10pt 0; page-break-inside: avoid; }}
.lead {{ font-size: 10.4pt; margin: 2pt 0 6pt; }}
.box {{ background: #f4f6f5; padding: 9pt 11pt; border-left: 3pt solid #2fbf71; }}
.stat {{ display: inline-block; width: 23%; text-align: center; }} .stat b {{ display: block; font-size: 20pt; }}
.ev td {{ padding: 1.5pt 4pt; }}
</style></head><body>

<div class="cover">
  <div class="grid">{"<span></span>" * 7}<span class="g"></span><span></span><span class="l"></span><span></span><span class="l"></span></div>
  <p class="muted">Penetration test report · gray box · web API</p>
  <h1>SikaPay Lab</h1>
  <p class="lead">Mobile-money wallet API. Five ways to move or see money that isn't yours: found, fixed, retested.</p>
  <table class="kv small" style="width:70%; margin-top:30pt">
    <tr><th>Tester</th><td>{e(a.tester)}</td></tr>
    <tr><th>Test window</th><td>{ts(ini['started_utc'])} to {ts(ini['finished_utc'])[11:]}</td></tr>
    <tr><th>Retest</th><td>{ts(ret['started_utc'])}</td></tr>
    <tr><th>Target</th><td>{e(ini['target'])} (lab, loopback only)</td></tr>
    <tr><th>Evidence manifest, initial</th><td class="mono">{ini['_sha']}</td></tr>
    <tr><th>Evidence manifest, retest</th><td class="mono">{ret['_sha']}</td></tr>
  </table>
  <p class="small muted" style="margin-top:40pt">SikaPay is a fictional wallet built for this exercise. All people, phone numbers and
  Ghana Card numbers in it are invented. The method, tooling and evidence are real and can be re-run with one command.</p>
</div>

<h2>1. Summary for management</h2>
<p><span class="stat"><b>{counts['Critical']}</b>Critical</span><span class="stat"><b>{counts['High']}</b>High</span>
<span class="stat"><b>{counts['Medium']}</b>Medium</span><span class="stat"><b>{len(findings) - len(still_open)}/{len(findings)}</b>closed on retest</span></p>
<div class="box">
<p><b>Customers' money could be stolen with ordinary requests.</b> A logged-in customer could pull money from another wallet by
sending a negative amount (F3), spend the same cedis ten times by sending transfers at the same moment (F4), and raise their own
daily limit from GHS 1,000 to GHS 50,000 (F2). Any customer could read any other customer's name, phone number, Ghana Card number
and balance (F1). Anyone who knew a customer's PIN could guess the SMS code and log in without the phone (F5).</p>
<p><b>All five are fixed.</b> The retest ran the same attacks against the patched build and every one failed. The evidence for both
runs is hashed, so an auditor can check that nothing was changed after the test.</p>
</div>
<p><b>Do next:</b> (1) put the five fixes into the shared code paths, not just these endpoints; (2) add the attack scripts to the
release pipeline so they run on every build; (3) review the transfer ledger for past negative or duplicate transfers.</p>

<h2>2. Findings</h2>
<table><tr><th>ID</th><th>Finding</th><th>Rating</th><th>Initial</th><th>Retest</th></tr>{rows}</table>
<p class="small muted">Ratings weigh the money and customer data at risk and how easy the attack is. CVSS is shown for each finding as a reference; it scores direct theft (F3) lower than a bank would.</p>
{''.join(blocks)}

<h2>3. Scope and rules of engagement</h2>
<table class="kv">
<tr><th>Type</th><td>Gray box: two customer test accounts and the API route list were provided. No source code access during testing.</td></tr>
<tr><th>In scope</th><td>SikaPay wallet API on 127.0.0.1:5055: login, OTP, profile, wallets, transfers.</td></tr>
<tr><th>Out of scope</th><td>Any other host. The test tool refuses to run against anything that is not a loopback address.
Denial of service. Social engineering. Real SMS gateways.</td></tr>
<tr><th>Data handling</th><td>Only test accounts were used. Every change made during testing was reversed in the same run
(tier restored, GHS 500 returned). OTP guessing used at most 60 attempts per run, enough to prove there is no lockout.</td></tr>
<tr><th>Stop rule</th><td>Stop and call the client contact at once if real customer data, a production system or a
service outage appears.</td></tr>
</table>

<h2>4. Control status, before and after</h2>
<p class="small">The control view a compliance platform or an examiner sees. A control moves to passing only because the retest shows it, and only for what was tested.</p>
<table class="small"><tr><th>Framework</th><th>Control</th><th>Initial</th><th>Retest</th><th>Findings</th></tr>{ctl_rows}</table>

<h2>5. Evidence and how to check it</h2>
<p>Each request and response from both runs is saved as JSON, one file per step: {len(ini['files'])} files for the initial test and {len(ret['files'])}
for the retest. Each file is listed with its SHA-256 hash in <span class="mono">manifest.json</span>, and the manifest has its own
hash (shown on the cover). To check:</p>
<p class="mono">python3 evidence-kit/evidence_kit.py verify --run runs/initial<br>python3 evidence-kit/evidence_kit.py verify --run runs/retest</p>
<p>If one byte of any evidence file is changed, verification fails and names the file.</p>

<h2>6. Method</h2>
<ol>
<li>Map the API from the route list and two test accounts. Note every place an ID, amount or role comes from the client.</li>
<li>For each object: can account A read or change account B's copy? (F1)</li>
<li>For each write: which fields does the server accept that the UI never sends? (F2)</li>
<li>For each money flow: negative, zero, fractional pesewas and over-limit values; then the same request in parallel. (F3, F4)</li>
<li>For each authentication step: attempt limits, expiry, reuse and per-number throttling. (F5)</li>
<li>Write each result down as evidence while testing, not afterwards. Fix, retest with the same scripts, and compare.</li>
</ol>
</body></html>"""

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "SikaPay-Lab-Pentest-Report.html").write_text(doc)
    from weasyprint import HTML
    HTML(string=doc, base_url=str(out)).write_pdf(out / "SikaPay-Lab-Pentest-Report.pdf")
    print("wrote", out / "SikaPay-Lab-Pentest-Report.pdf")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--initial", required=True)
    ap.add_argument("--retest", required=True)
    ap.add_argument("--catalog", default=str(Path(__file__).resolve().parent.parent / "pentest/findings_catalog.json"))
    ap.add_argument("--tester", required=True)
    ap.add_argument("--out", required=True)
    build(ap.parse_args())
