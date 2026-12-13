"""Run the full tagged Go suite with the default ten-minute timeout per process.

Run 'test' first, then 'race' with the same output directory and clean commit.
Use the ordinary round's observed subtests to divide long-running race packages.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shlex
import subprocess
import time

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "walletd"
HEAVY = {"internal/bootstrap/composition", "internal/application/keyruntime",
         "internal/adapters/mpc/tauruscmp", "internal/adapters/storage/sqlite"}


def output(*args):
    return subprocess.check_output(args, cwd=MODULE, text=True).strip()


def events(path):
    with path.open() as f:
        for line in f:
            if line.startswith("{"):
                yield json.loads(line)


def inventory():
    paths = output("go", "list", "-tags=agentcli", "./...").splitlines()
    names = {p: [] for p in paths}
    lines = output("go", "test", "-p", "2", "-tags=agentcli", "-list=.", "-json", "./...")
    for line in lines.splitlines():
        row = json.loads(line)
        name = row.get("Output", "").strip()
        if row["Action"] == "output" and re.fullmatch(r"(Test|Example|Fuzz)\w*", name):
            names[row["Package"]].append(name)
    return names


def results(folder):
    durations, children = {}, {}
    for log in folder.glob("group-*.log"):
        for row in events(log):
            if "Test" not in row or row["Action"] not in {"pass", "skip"}:
                continue
            name = row["Test"]
            key = row["Package"], name.split("/")[0]
            if "/" not in name:
                durations[key] = row.get("Elapsed", 0)
            else:
                children.setdefault(key, set()).add(name.split("/", 1)[1])
    return durations, children


def exact(names):
    return "^(" + "|".join(re.escape(n) for n in names) + ")$"


def groups(names, durations, children, race):
    module = output("go", "list", "-m")
    small = [p for p in names if p.removeprefix(module + "/") not in HEAVY]
    yield small, ""
    for pkg in sorted(set(names) - set(small)):
        batch, cost = [], 0
        for name in names[pkg]:
            key = pkg, name
            seconds = durations.get(key, 1)
            subs = sorted(children.get(key, ()))
            if not race and name == "TestBindingCLIFlow":
                yield [pkg], exact([name])
                continue
            if race and seconds > 12 and subs and not name.startswith("Fuzz"):
                # Go also accepts t.Run("KEYGEN/2/after-true", ...). Such a
                # test emits the leaf event without an event for "KEYGEN".
                # Select each first path component and verify all leaf names.
                for first in sorted({sub.split("/", 1)[0] for sub in subs}):
                    yield [pkg], exact([name]) + "/" + exact([first])
                continue
            if batch and (len(batch) >= 8 or race and cost + seconds > 16):
                yield [pkg], exact(batch)
                batch, cost = [], 0
            batch.append(name)
            cost += seconds
        if batch:
            yield [pkg], exact(batch)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("round", choices=["test", "race"])
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    folder = args.evidence.resolve() / args.round
    folder.mkdir(parents=True, exist_ok=False)
    head = output("git", "rev-parse", "HEAD")
    assert not output("git", "status", "--porcelain"), "Expected a clean candidate"
    names = inventory()
    normal = folder.parent / "test"
    durations, children = {}, {}
    if args.round == "race":
        first = json.loads((normal / "summary.json").read_text())
        assert first["commit"] == head and first["passed"], first
        durations, children = results(normal)
    plan = list(groups(names, durations, children, args.round == "race"))
    (folder / "plan.json").write_text(json.dumps(dict(commit=head, names=names, groups=plan)))
    started = time.time()

    def run(item):
        i, (pkgs, pattern) = item
        flags = ["-json", "-count=1", "-p=2", "-tags=agentcli", "-timeout=10m"]
        if pattern:
            flags.append("-run=" + pattern)
        # Make expands dollars before the shell parses the quoted test name.
        cmd = ["make", args.round, "TEST_FLAGS=" + shlex.join(flags).replace("$", "$$"),
               "TEST_PACKAGES=" + " ".join(pkgs)]
        with (folder / f"group-{i:03d}.log").open("w") as log:
            status = subprocess.run(cmd, cwd=MODULE, stdout=log, stderr=subprocess.STDOUT).returncode
        print(f"{i+1}/{len(plan)} exit={status} {pkgs[-1]} {pattern}", flush=True)
        return status

    with ThreadPoolExecutor(args.jobs) as pool:
        codes = list(pool.map(run, enumerate(plan)))
    observed, observed_children = results(folder)
    missing = [(pkg, n) for pkg, tests in names.items() for n in tests if (pkg, n) not in observed]
    missing_subs = sorted((pkg, n, sub) for (pkg, n), subs in children.items()
                          for sub in subs - observed_children.get((pkg, n), set()))
    passed = not any(codes) and not missing and not missing_subs and head == output("git", "rev-parse", "HEAD")
    summary = dict(commit=head, round=args.round, passed=passed, packages=len(names), groups=len(plan),
                   codes=codes, observed=len(observed), missing=missing, missing_subtests=missing_subs,
                   started=started, ended=time.time())
    (folder / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary), flush=True)
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
