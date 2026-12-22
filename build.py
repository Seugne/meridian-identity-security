"""Generate the standalone dashboard using the reviewed public data only."""
import json
from pathlib import Path

ROOT = Path(__file__).parent

def render():
    data = json.loads((ROOT / "cases.json").read_text(encoding="utf-8"))
    payload = json.dumps(data, ensure_ascii=False).replace("<", r"\u003c")
    return (ROOT / "dashboard.template").read_text(encoding="utf-8").replace("__DATA__", payload)

if __name__ == "__main__":
    (ROOT / "index.html").write_text(render(), encoding="utf-8")
