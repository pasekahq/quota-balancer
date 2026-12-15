"""Run the light local check: only steps that compile nothing, planned from the changed paths.

Stdlib only, Python 3.9+: ``python3 -m ci.light_check``. Always ``cargo fmt --all --check``, then
``cargo metadata --locked`` when ``Cargo.lock`` changed. It never builds, checks, lints or tests:
clippy, the test suite, the release build and the budgets run in CI.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

from ci.broad_check import _cargo

ROOT = Path(__file__).resolve().parent.parent
BASE_REF = "origin/main"
LOCKFILE = "Cargo.lock"


class Step(NamedTuple):
    argv: list[str]
    quiet: bool = False


def plan(changed: list[str], cargo: str) -> list[Step]:
    """Returns fmt, then a stdout-discarding metadata step when the lockfile changed."""
    steps = [Step([cargo, "fmt", "--all", "--check"])]
    if LOCKFILE in changed:
        steps.append(Step([cargo, "metadata", "--locked", "--format-version", "1"], quiet=True))
    return steps


def _git(*args: str) -> str:
    done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"light_check: git {' '.join(args)} failed: {done.stderr.strip()}")
    return done.stdout


def changed_paths() -> list[str]:
    """Paths changed since the merge base with ``origin/main``, plus untracked files."""
    found = subprocess.run(["git", "rev-parse", "--verify", "--quiet", BASE_REF + "^{commit}"],
                           cwd=ROOT, capture_output=True, check=False)
    if found.returncode != 0:
        raise SystemExit(f"light_check: no {BASE_REF} ref; run `git fetch origin main` first")
    base = _git("merge-base", "HEAD", BASE_REF).strip()
    diffed = _git("diff", "--name-only", "--no-renames", "-z", base)
    untracked = _git("ls-files", "--others", "--exclude-standard", "-z")
    return sorted({path for path in (diffed + untracked).split("\0") if path})


def main() -> int:
    cargo = _cargo()
    env = dict(os.environ)
    env["PATH"] = str(Path(cargo).parent) + os.pathsep + env.get("PATH", "")
    for step in plan(changed_paths(), cargo):
        shown = " ".join(step.argv[1:])
        status = subprocess.run(step.argv, cwd=ROOT, env=env, check=False,
                                stdout=subprocess.DEVNULL if step.quiet else None).returncode
        if status != 0:
            print(f"light_check: FAILED ({status}) {shown}", file=sys.stderr, flush=True)
            return status
        print("light_check: ok " + shown, file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
