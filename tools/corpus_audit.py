"""Corpus audit harness for phishing_pot and other .eml collections.

This tool does not ship phishing samples. It scans a local corpus folder that you
clone/download yourself, then writes summary files that can be used to tune rules.

Usage:
  python tools/corpus_audit.py --corpus G:/path/phishing_pot/email --limit 0 --no-network
  python tools/corpus_audit.py --corpus G:/path/phishing_pot/email --output corpus_audit_out
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from phishintent.core.engine import scan
from phishintent.core.schemas import ScanRequest
from phishintent.utils.domain import registered_domain


def iter_eml_files(root: Path):
    for p in sorted(root.rglob("*.eml")):
        if p.is_file():
            yield p


def safe_read(path: Path) -> str:
    data = path.read_bytes()
    for enc in ("utf-8", "latin-1", "cp1252"):
        try:
            return data.decode(enc, errors="ignore")
        except Exception:
            pass
    return data.decode("utf-8", errors="ignore")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True, help="Folder containing .eml files, e.g. phishing_pot/email")
    ap.add_argument("--output", default="corpus_audit_out", help="Output folder for CSV/JSON summaries")
    ap.add_argument("--limit", type=int, default=0, help="Limit number of files; 0 means all")
    ap.add_argument("--network", action="store_true", help="Enable network enrichment. Default is off for safety/speed.")
    ap.add_argument("--sandbox", action="store_true", help="Enable sandbox. Use only in isolated VM/Docker.")
    args = ap.parse_args()

    corpus = Path(args.corpus)
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)

    files = list(iter_eml_files(corpus))
    if args.limit and args.limit > 0:
        files = files[: args.limit]
    if not files:
        print(f"No .eml files found under {corpus}")
        return 2

    rows = []
    verdict_counts = Counter()
    intent_counts = Counter()
    brand_counts = Counter()
    finding_counts = Counter()
    domain_counts = Counter()
    suspicious_low_cases = []
    high_noise_cases = []
    errors = []

    for i, path in enumerate(files, 1):
        try:
            raw = safe_read(path)
            result = scan(ScanRequest(input_type="email", content=raw, enable_network_enrichment=args.network, enable_sandbox=args.sandbox))
            verdict_counts[result.verdict] += 1
            for intent in result.detected_intentions:
                intent_counts[intent] += 1
            for brand in result.claimed_brands:
                brand_counts[brand] += 1
            for f in result.findings:
                finding_counts[f.id] += 1
            domains = sorted({registered_domain(u.normalized) for u in result.urls if u.normalized and registered_domain(u.normalized)})
            for d in domains:
                domain_counts[d] += 1

            auth = ""
            if result.email:
                auth = f"{result.email.spf}/{result.email.dkim}/{result.email.dmarc}"
            row = {
                "file": str(path.relative_to(corpus)),
                "scan_id": result.scan_id,
                "verdict": result.verdict,
                "risk_score": result.risk_score,
                "intentions": ";".join(result.detected_intentions),
                "brands": ";".join(result.claimed_brands),
                "subject": (result.email.subject if result.email else "") or "",
                "from_domain": (result.email.from_domain if result.email else "") or "",
                "reply_to_domain": (result.email.reply_to_domain if result.email else "") or "",
                "auth": auth,
                "url_count": len(result.urls),
                "domains": ";".join(domains[:25]),
                "finding_ids": ";".join([f.id for f in result.findings]),
            }
            rows.append(row)

            # Heuristic review buckets for tuning.
            ids = set(row["finding_ids"].split(";")) if row["finding_ids"] else set()
            if result.verdict == "low" and ({"email.dmarc_fail", "email.spf_fail"} & ids) and row["url_count"]:
                suspicious_low_cases.append(row)
            if result.verdict in {"likely_phishing", "high_confidence_phishing"} and auth == "pass/pass/pass" and not ({"email.brand_nonbrand_action_url", "page.brand_collection_mismatch", "ti.malicious_hit"} & ids):
                high_noise_cases.append(row)

        except Exception as exc:
            errors.append({"file": str(path), "error": f"{type(exc).__name__}: {exc}"})

        if i % 100 == 0:
            print(f"Scanned {i}/{len(files)} files")

    csv_path = outdir / "corpus_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        fieldnames = ["file", "scan_id", "verdict", "risk_score", "intentions", "brands", "subject", "from_domain", "reply_to_domain", "auth", "url_count", "domains", "finding_ids"]
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    summary = {
        "total_files_scanned": len(files),
        "verdict_counts": verdict_counts.most_common(),
        "top_intentions": intent_counts.most_common(50),
        "top_brands": brand_counts.most_common(50),
        "top_findings": finding_counts.most_common(75),
        "top_domains": domain_counts.most_common(100),
        "suspicious_low_review_count": len(suspicious_low_cases),
        "high_noise_review_count": len(high_noise_cases),
        "error_count": len(errors),
        "notes": [
            "No phishing samples are copied into the project.",
            "Use suspicious_low_cases.json and high_noise_cases.json to tune rules without storing raw emails.",
        ],
    }
    (outdir / "corpus_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    (outdir / "suspicious_low_cases.json").write_text(json.dumps(suspicious_low_cases[:500], indent=2, ensure_ascii=False), encoding="utf-8")
    (outdir / "high_noise_cases.json").write_text(json.dumps(high_noise_cases[:500], indent=2, ensure_ascii=False), encoding="utf-8")
    (outdir / "errors.json").write_text(json.dumps(errors, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Done. Scanned {len(files)} files.")
    print(f"Wrote {csv_path}")
    print(f"Wrote {outdir / 'corpus_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
