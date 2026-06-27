from pathlib import Path

from mas_telco_ddos_response.artifacts import verify_artifacts

errors = verify_artifacts(Path("."))
if errors:
    for error in errors:
        print(f"ERROR: {error}")
    raise SystemExit(1)
print("artifact verification passed")
