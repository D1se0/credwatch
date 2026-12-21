"""Write site/src/data/release.json (version, repo, file hashes and sizes) from release/SHA256SUMS.txt."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys_path = str(ROOT)
import sys
sys.path.insert(0, sys_path)
from core import VERSION  # noqa: E402

files = []
for line in (ROOT / "release" / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
    h, name = line.split(None, 1)
    name = name.strip().lstrip("*")
    size = (ROOT / "release" / name).stat().st_size
    files.append({"name": name, "sha256": h, "size": f"{size / 1e6:.1f} MB"})
(ROOT / "site" / "src" / "data" / "release.json").write_text(json.dumps({"version": VERSION, "repo": "D1se0/credwatch", "files": files}, indent=1), encoding="utf-8")
print("release.json written:", [f["name"] for f in files])
