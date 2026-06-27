from pathlib import Path

from mas_telco_ddos_response.artifacts import write_artifacts

paths = write_artifacts(Path("."))
print(f"wrote {len(paths)} artifacts for 14 scenarios x 3 systems")
