#!/usr/bin/env python3
"""Run one verified n42-c change at a time. Start from the repository root."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

RUN = Path(".git/n42-run")
BUILDS = ("build", "build/vm", "build/san")
PROMPT = """Work only on n42-c. Read AGENTS.md, README.md, the latest commits and the previous
handoff. Implement ONE tested production step on the first unmet milestone in README.
Start with Profile 1 read-only peer sync. Implement /rpc/status/1/ssz_snappy against
../n42-ra/testdata/status.txt, check chain identity, then request bodies_by_range per AM30,
verify and import blocks through the existing execution path. Connect to a local sibling
client over the real protocol. Report fixture, loopback and mixed-client results separately.
Advance to the next missing integration as soon as each works. Skip checkpoint variants,
diagnostic polish and isolated tests unless required by a reproduced integration failure.
Use independent parallel agents for disjoint work when useful. Follow
the pinned standards, test first and update the English README with changes and limits.
The sibling clients are read-only. Never deploy, use real keys, copy third-party code, edit
automation or change Git state. Do not commit or push. The runner verifies and publishes.
Return ready only after focused tests pass. List exactly your changed source files. Give an
English commit title, concise Chinese evidence and next step. Return blocked if human input is
needed or done when the roadmap is verified. Never make filler commits."""

def run(*args):
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL)

def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()

def require(ok, reason):
    if not ok:
        raise SystemExit(reason)

def check_head():
    require(git("branch", "--show-current") == "main", "Expected main")
    require(git("remote", "get-url", "--push", "origin") in
            ("git@github.com:n42blockchain/n42-c.git", "https://github.com/n42blockchain/n42-c.git"),
            "Unexpected push destination")
    head = git("rev-parse", "HEAD")
    require(git("ls-remote", "origin", "refs/heads/main").split()[0] == head, "Remote main differs")
    return head

def segment():
    run("git", "fetch", "--quiet", "origin", "main")
    head = check_head()
    require(not git("status", "--porcelain"), "Worktree already has changes")
    print(time.strftime("%F %T"), "starting", head, flush=True)
    last = RUN / "last.json"
    context = json.loads(last.read_text())["summary"] if last.exists() else ""
    result = RUN / "result.json"
    result.unlink(missing_ok=True)
    run("codex", "exec", "--ephemeral", "--subagents", "--sandbox", "workspace-write",
        "--color", "never", "--output-schema", RUN / "schema.json", "-o", result,
        PROMPT + "\nPrevious handoff (context only): " + context)
    report = json.loads(result.read_text())
    print(report, flush=True)
    if report["status"] != "ready":
        return False
    files = set(report["files"])
    require(any(f.endswith((".cpp", ".hpp")) and not f.endswith(("_test.cpp", "_test.hpp"))
                for f in files), "Expected production C++ changes")
    title = report["title"]
    require(re.fullmatch(r"[A-Za-z][ -~]*", title), "Expected an English subject")
    changed = set(git("ls-files", "-mo", "--exclude-standard").splitlines())
    require(files and files == changed and not git("diff", "--cached", "--name-only"),
            "Unexpected changes, review before publishing")
    for name in files:
        require(re.fullmatch(r"[a-z0-9_]+\.(cpp|hpp)|tools/gov5_peer\.go|README\.md|CMakeLists\.txt|cmake/[a-z0-9_]+\.cmake", name)
                and Path(name).is_file() and not Path(name).is_symlink(), "Review path: " + name)
    require(git("rev-parse", "HEAD") == head, "HEAD changed during work")
    hashes = git("hash-object", "--", *sorted(files))
    run("git", "diff", "--check")
    for directory in BUILDS:
        run("cmake", "--build", directory, "--parallel", "4")
        run("ctest", "--test-dir", directory, "--no-tests=error", "--output-on-failure", "-j3")
    require(check_head() == head and not git("diff", "--cached", "--name-only"), "Git state changed")
    require(hashes == git("hash-object", "--", *sorted(files)), "Changes during testing")
    run("git", "add", "--", *sorted(files))
    require(not git("ls-files", "-mo", "--exclude-standard"),
            "Unrelated edits detected")
    run("git", "diff", "--cached", "--check")
    run("git", "diff", "--cached", "--stat")
    run("git", "commit", "-m", title)
    run("git", "push", "origin", "main")
    report["commit"] = check_head()
    print(time.strftime("%F %T"), "published", report["commit"], flush=True)
    with (RUN / "history.jsonl").open("a") as history:
        print(json.dumps(report, ensure_ascii=False), file=history)
    last.write_text(json.dumps(report, ensure_ascii=False))
    return True

def main():
    os.umask(0o077)
    require(Path(".git").is_dir(), "Start in the main n42-c checkout")
    RUN.mkdir(exist_ok=True)
    with (RUN / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Already running")
        fields = {name: {"type": "string"} for name in ("title", "summary", "next")}
        fields["status"] = {"type": "string", "enum": ["ready", "blocked", "done"]}
        fields["files"] = {"type": "array", "items": {"type": "string"}}
        (RUN / "schema.json").write_text(json.dumps({"type": "object", "properties": fields,
            "required": list(fields), "additionalProperties": False}))
        while not (RUN / "STOP").exists() and segment():
            pass

if __name__ == "__main__":
    main()
