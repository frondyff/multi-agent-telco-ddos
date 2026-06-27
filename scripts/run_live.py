import json
from pathlib import Path

from mas_telco_ddos_response.artifacts import refresh_manifest
from mas_telco_ddos_response.live_adapter import run_live_or_defer

_, status = run_live_or_defer("udp_flood")
path = Path("artifacts/online/online_status.json")
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
refresh_manifest(Path("."))
print(f"online evidence: {status['attempt_status']}")
