from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

EXCLUDED = {
    ".agents",
    ".claude",
    ".codex",
    ".git",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "__pycache__",
    "dist",
}
root = Path(".").resolve()
output = root / "dist" / "mas_telco_ddos_response_submission.zip"
output.parent.mkdir(exist_ok=True)
with ZipFile(output, "w", ZIP_DEFLATED) as archive:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in EXCLUDED for part in path.relative_to(root).parts):
            continue
        excluded_files = {".env", "SESSION_HANDOFF.md", "explain-like-im-new.md"}
        if path.name in excluded_files or path.name.endswith(":Zone.Identifier"):
            continue
        archive.write(path, path.relative_to(root))
print(output)
