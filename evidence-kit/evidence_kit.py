#!/usr/bin/env python3
"""
evidence_kit: turn a pentest run into audit evidence.

  pack    hash every evidence file (SHA-256), link it to its finding and to the
          controls that finding maps to, and write:
            manifest.json          full record: run, findings, files, hashes, controls
            evidence_index.csv     one row per file, for the auditor
            controls.csv           one row per control: failing / passing-as-tested
            manifest.json.sha256   hash of the manifest itself
  verify  re-hash everything and fail loudly if a single byte changed

The idea: a pentest should not end as a PDF in someone's inbox. Each finding
should land as dated, hashed evidence against the controls an auditor or
the Bank of Ghana will ask about, and the retest should flip those controls back.

Usage:
  python3 evidence_kit.py pack   --run runs/vuln --catalog pentest/findings_catalog.json \
                                 --engagement "SikaPay Lab gray-box API test" --tester "Your Name"
  python3 evidence_kit.py verify --run runs/vuln
"""
import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def pack(a):
    run = Path(a.run)
    results = json.loads((run / "evidence" / "results.json").read_text())
    catalog = json.loads(Path(a.catalog).read_text())

    files = []
    for p in sorted((run / "evidence").rglob("*")):
        if p.is_file():
            rel = p.relative_to(run).as_posix()
            finding_dir = p.parent.name if p.parent != run / "evidence" else ""
            fid = finding_dir.split("-")[0] if finding_dir[:1] == "F" else ""
            files.append({"path": rel, "sha256": sha256(p), "bytes": p.stat().st_size, "finding": fid})

    findings, controls = [], {}
    for r in results["results"]:
        c = catalog[r["id"]]
        status = "open" if r["vulnerable"] else "closed"
        findings.append({"id": r["id"], "title": c["title"], "rating": c["rating"], "cvss": c["cvss"],
                         "status": status, "observed": r["observed"], "controls": c["controls"],
                         "evidence": [f["path"] for f in files if f["finding"] == r["id"]]})
        for framework, ctrls in c["controls"].items():
            for ctl in ctrls:
                key = (framework, ctl)
                entry = controls.setdefault(key, {"findings": [], "open": False})
                entry["findings"].append(r["id"])
                entry["open"] |= r["vulnerable"]

    manifest = {
        "engagement": a.engagement, "tester": a.tester, "run_label": results["label"],
        "target": results["target"], "started_utc": results["started_utc"],
        "finished_utc": results["finished_utc"],
        "packed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hash_algorithm": "SHA-256", "findings": findings, "files": files,
    }
    mpath = run / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2))
    (run / "manifest.json.sha256").write_text(f"{sha256(mpath)}  manifest.json\n")

    with open(run / "evidence_index.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["finding", "file", "bytes", "sha256"])
        for x in files:
            w.writerow([x["finding"], x["path"], x["bytes"], x["sha256"]])

    with open(run / "controls.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["framework", "control", "status", "findings", "run", "tested_utc"])
        for (framework, ctl), e in sorted(controls.items()):
            w.writerow([framework, ctl, "failing" if e["open"] else "passing (as tested)",
                        " ".join(sorted(set(e["findings"]))), results["label"], results["finished_utc"]])

    open_n = sum(1 for x in findings if x["status"] == "open")
    failing = sum(1 for e in controls.values() if e["open"])
    print(f"packed {len(files)} files | {open_n}/{len(findings)} findings open | "
          f"{failing}/{len(controls)} mapped controls failing")
    print(f"manifest sha256: {(run / 'manifest.json.sha256').read_text().split()[0]}")


def verify(a):
    run = Path(a.run)
    mpath = run / "manifest.json"
    expected_m = (run / "manifest.json.sha256").read_text().split()[0]
    bad = []
    if sha256(mpath) != expected_m:
        bad.append("manifest.json (manifest itself was edited)")
    manifest = json.loads(mpath.read_text())
    for x in manifest["files"]:
        p = run / x["path"]
        if not p.exists():
            bad.append(f"{x['path']} (missing)")
        elif sha256(p) != x["sha256"]:
            bad.append(f"{x['path']} (hash mismatch)")
    listed = {x["path"] for x in manifest["files"]}
    extra = [p.relative_to(run).as_posix() for p in (run / "evidence").rglob("*")
             if p.is_file() and p.relative_to(run).as_posix() not in listed]
    bad += [f"{e} (not in manifest)" for e in extra]
    if bad:
        print("VERIFY FAILED")
        for b in bad:
            print("  -", b)
        sys.exit(1)
    print(f"VERIFIED: {len(manifest['files'])} files match manifest {expected_m[:16]}…")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pack")
    p.add_argument("--run", required=True)
    p.add_argument("--catalog", required=True)
    p.add_argument("--engagement", required=True)
    p.add_argument("--tester", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--run", required=True)
    a = ap.parse_args()
    pack(a) if a.cmd == "pack" else verify(a)


if __name__ == "__main__":
    main()
