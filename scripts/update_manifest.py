"""Pin the canonical tools/list SHA-256 of each MCP server (catalog-drift defense).
Review any tool-definition change in git BEFORE running this."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scenesafe.act_server import build_act_app  # noqa: E402
from scenesafe.mcp_http import catalog_sha256  # noqa: E402
from scenesafe.ro_server import build_ro_app  # noqa: E402


def main():
    d = ROOT / "manifests"
    d.mkdir(exist_ok=True)
    ro = build_ro_app(":memory:", None, ".", {}, 0, d / "catalog_ro.sha256")
    act = build_act_app(None, {}, 0, d / "catalog_act.sha256")
    for app, name in ((ro, "catalog_ro.sha256"), (act, "catalog_act.sha256")):
        h = catalog_sha256(app.tools)
        (d / name).write_text(h + "\n")
        print(f"{name}: {h}")


if __name__ == "__main__":
    main()
