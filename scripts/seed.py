"""make seed: generate synthetic incidents under opaque ids and ingest them into the signed vault.
Usage: python scripts/seed.py [SCENARIO ...]   (default: S1 S2 S3 S4 S5 S6 S6B S7, seed 1)"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scenesafe import config, pipeline  # noqa: E402
from target_shop import generator  # noqa: E402


def main(argv):
    config.load_env()
    scenarios = argv or ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S6B", "S7"]
    index = {}
    for sc in scenarios:
        iid = generator.write_incident(config.incidents_dir(), sc, 1)
        m = pipeline.run_ingest(iid)
        index[sc] = iid
        lines = sum(1 for _ in open(config.incidents_dir() / iid / "events.jsonl", "rb"))
        print(f"{sc:<4} {iid}  lines={lines:<6} accepted={m['records_accepted']} rejected={m['records_rejected']} "
              f"flagged={m['records_flagged']} raw_sha256={m['raw_sha256'][:16]}")
    p = config.path("SCENARIO_INDEX_PATH", "data/scenario_index.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(index, indent=2))
    print(f"wrote {p} (maps scenario -> opaque incident id; gitignored)")


if __name__ == "__main__":
    main(sys.argv[1:])
