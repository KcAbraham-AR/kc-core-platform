#!/usr/bin/env python3
"""KC Core guard for Claude Code (PreToolUse hook).

Blocks (exit 2) anything outside the project's fixed permissions:
- file tools touching paths outside ~/kc-core-platform, or any .env file
- shell commands: sudo, systemctl, docker, tailscale, git push/merge/rebase/reset/checkout/switch,
  reading .env, and git commit on a branch that is not kc/*
Runs before the permission rules, so it holds even if a rule is loosened by mistake.
"""
import json, os, re, subprocess, sys

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))

def block(msg):
    print(f"kc-guard: {msg}", file=sys.stderr)
    sys.exit(2)

def inside_root(p):
    p = os.path.realpath(os.path.expanduser(p if os.path.isabs(os.path.expanduser(p)) else os.path.join(ROOT, p)))
    return p == ROOT or p.startswith(ROOT + os.sep), p

def is_env_file(p):
    name = os.path.basename(p)
    return name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample")))

data = json.load(sys.stdin)
tool = data.get("tool_name", "")
inp = data.get("tool_input") or {}

if tool in ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Glob", "Grep"):
    for key in ("file_path", "notebook_path", "path"):
        if inp.get(key):
            ok, real = inside_root(inp[key])
            if not ok:
                block(f"{tool} outside {ROOT} is not allowed: {real}")
            if is_env_file(real):
                block(".env files are off limits")
    sys.exit(0)

if tool == "Bash":
    cmd = inp.get("command", "")
    words = r"(?:^|[;&|(`$]\s*|\b(?:then|do|exec|xargs|env|nohup|time)\s+)"
    for pat, why in [
        (words + r"sudo\b", "sudo"),
        (words + r"systemctl\b", "systemctl"),
        (words + r"(?:docker|podman)\b", "docker"),
        (words + r"tailscale\b", "tailscale"),
        (r"\bgit\b[^;&|]*\b(?:push|merge|rebase|reset|checkout|switch|cherry-pick|filter-branch)\b", "git push/merge/branch changes (the orchestrator does those after approval)"),
        (r"(?:^|[\s'\"=/])\.env(?:\.[\w-]+)?(?:$|[\s'\";|&)])", ".env access"),
    ]:
        if re.search(pat, cmd):
            block(f"{why} is not allowed in this project")
    if re.search(r"\bgit\b[^;&|]*\bcommit\b", cmd):
        branch = subprocess.run(["git", "-C", ROOT, "branch", "--show-current"], capture_output=True, text=True).stdout.strip()
        if not branch.startswith("kc/") or branch == "kc/dev":
            block(f"commits are only allowed on kc/<task> branches (current: {branch or 'detached'})")
    sys.exit(0)

sys.exit(0)
