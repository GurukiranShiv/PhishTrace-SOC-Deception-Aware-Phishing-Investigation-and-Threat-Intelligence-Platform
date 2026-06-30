import sys; from pathlib import Path as _Path; sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))
from pathlib import Path
from phishintent.core.schemas import ScanRequest
from phishintent.core.engine import scan

raw = Path("samples/suspicious_sample.eml").read_text(encoding="utf-8")
result = scan(ScanRequest(input_type="email", content=raw, enable_sandbox=False, enable_network_enrichment=False))
assert result.risk_score >= 30
assert result.urls
print(result.scan_id, result.verdict, result.risk_score)
