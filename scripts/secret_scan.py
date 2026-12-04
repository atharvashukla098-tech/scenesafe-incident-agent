"""Dependency-free secret scanner. Used as a git pre-commit hook and in CI.
Scans staged files (default) or given paths. Exit 1 on findings.
Install hook:  python scripts/secret_scan.py --install-hook"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATTERNS = {
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Groq key": re.compile(r"\bgsk_[A-Za-z0-9]{30,}\b"),
    "OpenAI-style key": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "Bearer literal": re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{32,}"),
    "secret assignment": re.compile(
        r"(?i)[A-Za-z0-9_]*(api[_-]?key|token|secret|password|passwd)[A-Za-z0-9_]*\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.+/]{24,})['\"]?"),
    "64-hex key material": re.compile(r"(?i)\b(seed|private|signing)[_-]?(key)?\b\s*[:=]\s*['\"]?[a-f0-9]{64}['\"]?"),
}
ALLOW = re.compile(r"\$\{[A-Z0-9_]+\}|<[A-Z_]+>|\b(example|placeholder|changeme)\b|test-admin-token|ro-token-test|act-token-test")
SKIP_SUFFIX = {".pyc", ".png", ".jpg", ".pdf", ".db", ".sha256"}


def staged():
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"], cwd=ROOT,
                         capture_output=True, text=True).stdout.split()
    return [ROOT / x for x in out]


def scan(paths):
    findings = []
    for p in paths:
        if not p.is_file() or p.suffix in SKIP_SUFFIX or p.name == "secret_scan.py":
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if ALLOW.search(line):
                continue
            for name, rx in PATTERNS.items():
                if rx.search(line):
                    findings.append(f"{p.relative_to(ROOT)}:{n}: {name}")
    return findings


def main(argv):
    if "--install-hook" in argv:
        hook = ROOT / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\nexec python scripts/secret_scan.py\n")
        hook.chmod(0o755)
        print(f"installed {hook}")
        return 0
    paths = [pathlib.Path(a).resolve() for a in argv] if argv else staged()
    if "--all" in argv:  # tracked + untracked-but-not-ignored (what a commit could pick up)
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
        paths = [ROOT / x for x in out if x]
    elif "--everything" in argv:  # also ignored files: proves local secrets are detectable (expect findings)
        paths = [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts]
    f = scan(paths)
    for x in f:
        print("SECRET?", x)
    if f:
        print(f"{len(f)} potential secret(s). Commit blocked.")
        return 1
    print(f"secret scan clean ({len(paths)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
