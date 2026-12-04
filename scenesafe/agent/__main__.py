"""python -m scenesafe.agent commander INC [--brain scripted|llm]
   python -m scenesafe.agent executor PLAN [--brain scripted|llm]

The executor pauses before every write tool call and shows the exact typed arguments (Gate 2)."""
import json
import sys

from .. import config
from . import harness


def ask(tool, args):
    print(f"\nAPPROVAL REQUIRED: {tool}")
    print(json.dumps(args, indent=2, sort_keys=True))
    return input("Approve this exact call? [y/N] ").strip().lower() == "y"


def main(argv):
    config.load_env()
    if len(argv) < 2 or argv[0] not in ("commander", "executor"):
        print(__doc__)
        return 2
    brain = argv[argv.index("--brain") + 1] if "--brain" in argv else "scripted"
    t = []
    if argv[0] == "commander":
        out = harness.commander_scripted(argv[1], t) if brain == "scripted" else harness.commander_llm(argv[1], t)
    else:
        out = harness.executor_scripted(argv[1], ask, t) if brain == "scripted" else harness.executor_llm(argv[1], ask, t)
    print(json.dumps(out, indent=2, sort_keys=True, default=str))
    harness.save_transcript(t, config.ROOT / "data" / f"transcript_{argv[0]}_{argv[1]}.jsonl")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
