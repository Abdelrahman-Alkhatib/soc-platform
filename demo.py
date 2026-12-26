"""Records real answers from the application so its interface can be shown without a server."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from urllib.parse import quote


def write_demo(root: Path, routes: dict, calls: list[tuple[str, dict]]) -> Path:
    out = root / "demo"
    shutil.copytree(root / "web", out, dirs_exist_ok=True)
    data = {}
    for path, args in calls:
        query = "&".join(f"{k}={quote(str(v), safe="!*'()")}" for k, v in args.items())
        data[path + ("?" + query if query else "")] = routes[path](args)
    text = json.dumps(data, default=str, separators=(",", ":"), ensure_ascii=True)
    (out / "data.js").write_text(f"window.DEMO_DATA = {text};\n", encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    (out / "index.html").write_text(page.replace('<script src="kit.js">', '<script src="data.js"></script>\n<script src="kit.js">'), encoding="utf-8")
    print(f"Wrote {out} ({len(text) // 1024} KB of recorded results).")
    return out
