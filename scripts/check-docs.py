#!/usr/bin/env python3
"""Cheap guard against documentation drift (run by the `docs` CI job).

Fails when
  * a relative Markdown link in a *.md file points to a file that does not exist,
  * a backticked repository path in AGENTS.md or docs/*.md (e.g. `internal/x/y.go`)
    does not exist,
  * AGENTS.md carries status text that goes stale (unmerged, feature branches, ...).

It cannot tell whether the prose is right; it only catches what rots mechanically.
"""
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent
tracked = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout.split()
md_files = [f for f in tracked if f.endswith(".md") and not f.startswith("testdata/")]
errors = []

link_re = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
for f in md_files:
    text = (root / f).read_text()
    text = re.sub(r"```.*?```", "", text, flags=re.S)  # code blocks: examples, not links
    for target in link_re.findall(text):
        if re.match(r"^(https?:|mailto:|#)", target):
            continue
        path = target.split("#")[0]
        if path and not ((root / f).parent / path).resolve().exists():
            errors.append(f"{f}: broken link {target}")

# generated or runtime paths that legitimately do not exist in a checkout
ignore_paths = {"web/static/data.json", "data/rules.yaml", "deploy/caddy/certs/fullchain.pem"}
path_re = re.compile(r"`((?:cmd|internal|web|docs|scripts|samples|testdata|deploy|\.github)/[A-Za-z0-9_./-]+)`")
for f in [f for f in md_files if f == "AGENTS.md" or f.startswith("docs/")]:
    for p in path_re.findall((root / f).read_text()):
        if p in ignore_paths or p.startswith("data/"):
            continue
        if not (root / p.rstrip("/")).exists():
            errors.append(f"{f}: `{p}` does not exist")

agents = (root / "AGENTS.md").read_text()
stale = re.compile(r"unmerged|unpushed|\bfeature/[\w.-]+|\bfeat/[\w.-]+|Do not (git )?push", re.I)
for n, line in enumerate(agents.splitlines(), 1):
    m = stale.search(line)
    if m:
        errors.append(f"AGENTS.md:{n}: status text that goes stale ({m.group(0)!r}); describe what exists, not where it lives")

if errors:
    print("\n".join(errors))
    sys.exit(1)
print(f"docs check ok ({len(md_files)} markdown files)")
