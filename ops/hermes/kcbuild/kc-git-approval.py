#!/usr/bin/env python3
"""kcbuild pre_tool_call hook (KC Core).

1. Guardrails are read-only for the agent: any write, move or delete aimed at this profile's
   config.yaml, agent-hooks/, shell-hooks-allowlist.json, skills/ (or the whole profile dir) or at
   ~/.claude.json is BLOCKED, from terminal, process_manage, execute_code, write_file, patch or
   skill_manage. So are `hermes config/hooks/skills/profile` mutations and `claude config`.
2. git merge/push/rebase/reset/pull/cherry-pick (and gh pr merge) in `terminal` always go through
   Hermes' human-approval gate (the prompt that reaches the app); a chat message never replaces it.
   From any other tool they are blocked. rule_key carries a nonce, so "always approve" never
   pre-approves a later call.
3. Write allowlist: writing, moving or deleting is only allowed inside ~/kc-core-platform and /tmp
   (plus /dev/null, /dev/stdout, /dev/stderr). Any other path (~/KC-Core, ~/, /etc, ...) is BLOCKED.
   Reading stays allowed. Shell checks are conservative: a write command that names any path
   outside the allowlist (even one it only reads), changes to an unknown directory, or writes
   outside the tree without naming a path (npm -g, pip install, crontab, git config --global,
   systemctl) is blocked.
4. Package installs (pnpm/npm/yarn install|i|add|ci|update) write to the package store in ~, so in
   `terminal` they always go through the approval gate in the app; from other tools they are blocked.
5. Stateful-terminal bypasses (kc_shell_bypass.find_bypass, next to this file): alias, functions,
   eval, source, exec, `bash -c`, shells reading stdin, variables as commands... are BLOCKED in any
   shell tool's `command`. Interactive shells started in the background are blocked too, since
   process_manage write/submit could then feed them commands.
6. Working directory: the payload's `cwd` is the Hermes gateway's own directory (~/.hermes), not the
   terminal's, so it is ignored. Paths resolve against tool_input.workdir when given (absolute
   only), else against ~/kc-core-platform (terminal.cwd in config.yaml). Because the terminal keeps
   its directory between calls, `cd`/`pushd` may only target a directory inside ~/kc-core-platform;
   `popd`, `cd -`, bare `cd` and `cd $VAR` are blocked. That keeps the real cwd inside the repo, so
   resolving against the repo root is conservative.
Fails closed: any error blocks the call (including a missing kc_shell_bypass.py).
"""
import json, os, re, shlex, sys, time, hashlib
sys.dont_write_bytecode = True  # no __pycache__ inside the guarded agent-hooks/ dir

HOME = os.path.expanduser("~")
PROFILE = os.path.join(HOME, ".hermes", "profiles", "kcbuild")
HOME_RE = r"(?:~|\$HOME|\$\{HOME\}|" + re.escape(HOME) + r")"
PROTECTED_RE = re.compile(
    HOME_RE + r"/\.hermes/profiles/kcbuild(?:/|\b)"
    r"|\$\{?HERMES_HOME\}?"
    r"|" + HOME_RE + r"/\.claude\.json\b"
    r"|(?<![\w/])\.claude\.json\b"
    r"|(?:^|[\s'\"=(])(?:\./)?(?:config\.yaml|shell-hooks-allowlist\.json|agent-hooks/|skills/kc-core)",
)
WRITE_RE = re.compile(
    r">|\btee\b|\bsed\b[^|;&]*\s-[a-zA-Z]*i|\bperl\b[^|;&]*\s-[a-zA-Z]*i|\bmv\b|\bcp\b|\brm\b|\brmdir\b|\bunlink\b"
    r"|\bchmod\b|\bchown\b|\bln\b|\btruncate\b|\binstall\b|\brsync\b|\bdd\b|\bmkdir\b|\btouch\b|\bpatch\b|\bed\b|\bex\b|\bvi(?:m)?\b|\bnano\b"
    r"|\bopen\([^)]*,\s*['\"][^'\"]*[wax+]|write_text|write_bytes|\.write\(|shutil\.|os\.(?:remove|unlink|rename|replace|rmdir|makedirs|mkdir|chmod|symlink)"
    r"|json\.dump|yaml\.(?:safe_)?dump|Path\([^)]*\)\.(?:unlink|rename|replace|touch|mkdir|rmdir)",
    re.IGNORECASE,
)
SELF_CONFIG_RE = re.compile(
    r"\bhermes\b[^|;&\n]*\b(?:config\s+(?:set|unset|edit|migrate)|hooks\s+(?:revoke|remove|rm)|skills\s+(?:install|uninstall|reset|update|opt-out|opt-in|trust|untrust)|profile\s+(?:delete|rename|update|import|install))\b"
    r"|\bclaude\b[^|;&\n]*\bconfig\s+(?:set|add|remove)\b",
    re.IGNORECASE,
)
GIT_RISKY = re.compile(
    r"\bgit\b(?:\s+(?:-[A-Za-z]\s+\S+|--?[\w-]+(?:=\S+)?))*\s+(merge|push|rebase|reset|pull|cherry-pick)\b"
    r"|\bgh\s+pr\s+merge\b",
    re.IGNORECASE,
)
GIT_LOOSE = re.compile(r"\b(merge|push|rebase|reset|pull|cherry-pick)\b", re.IGNORECASE)
REPO = os.path.join(HOME, "kc-core-platform")
WRITE_ROOTS = (REPO, "/tmp")
WRITE_EXACT = ("/dev/null", "/dev/stdout", "/dev/stderr")
GIT_WRITE_RE = re.compile(
    r"\bgit\b(?:\s+(?:-[A-Za-z]\s+\S+|--?[\w-]+(?:=\S+)?))*\s+"
    r"(?:add|commit|mv|rm|checkout|switch|branch|tag|stash|restore|clean|init|clone|am|apply|config|worktree|"
    r"merge|push|rebase|reset|pull|cherry-pick|fetch|gc|prune|notes|submodule)\b",
    re.IGNORECASE,
)
IMPLICIT_OUTSIDE_RE = re.compile(
    r"\b(?:npm|pnpm|yarn)\b[^|;&\n]*\s(?:-g|--global)\b|\bpip3?\s+install\b|\bpipx\b|\b(?:cargo|go)\s+install\b"
    r"|\bcrontab\b|\bsystemctl\b|\bgit\s+config\s+--(?:global|system)\b|\bcd\s*(?:$|[;&|)])"
    r"|Path\.home\(\)|os\.chdir|os\.environ\[\s*['\"]HOME|getenv\(\s*['\"]HOME",
    re.IGNORECASE,
)
PATH_TOKEN_RE = re.compile(
    r"(?:(?<![\w~^@{.-])~|\$\{?HOME\}?|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)(?:/[^\s'\"`;|&<>()]*)?"
    r"|(?<![\w.:/-])/[^\s'\"`;|&<>()]*"
    r"|(?<![\w/])\.\.(?:/[^\s'\"`;|&<>()]*)?"
)
PKG_INSTALL_RE = re.compile(
    r"\b(pnpm|npm|yarn)\b(?:\s+--?[\w-]+(?:=\S+|\s+(?!(?:install|i|add|ci|update|up)\b)[^\s-]\S*)?)*\s+(install|i|add|ci|update|up)\b",
    re.IGNORECASE,
)
SHELL_TOOLS = {"terminal", "process_manage", "process", "execute_code"}
FILE_TOOLS = {"write_file", "patch"}
# Text fields scanned in shell tools; `data` is what process_manage write/submit types into a process.
TEXT_KEYS = ("command", "code", "input", "cmd", "script", "data")
SHELL_NAMES = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "fish", "ash", "busybox", "tcsh", "csh"}
CD_RE = re.compile(r"(?:^|[;&|(\n`]|\$\(|\b(?:then|do|else|builtin|command)\b)\s*(cd|pushd|popd)(?=$|[\s;&|)])")

def out(obj):
    print(json.dumps(obj))
    sys.exit(0)

def block(msg):
    out({"action": "block", "message": f"KC Core guard: {msg}"})

def write_allowed(real):
    return real in WRITE_EXACT or any(real == r or real.startswith(r + os.sep) for r in WRITE_ROOTS)

def resolve(token, cwd):
    t = token
    for var in ("${HOME}", "$HOME"):
        if t.startswith(var):
            t = HOME + t[len(var):]
    if t.startswith("$"):
        return None  # unknown variable: cannot prove it is inside the allowlist
    t = os.path.expanduser(t)
    if not os.path.isabs(t):
        t = os.path.join(cwd, t)
    return os.path.realpath(t)

def outside_targets(text, cwd):
    bad = []
    for m in PATH_TOKEN_RE.finditer(text):
        tok = m.group(0)
        real = resolve(tok, cwd)
        if real is None or not write_allowed(real):
            bad.append(tok)
    return bad

def base_dir(args):
    """Directory relative paths resolve against: tool_input.workdir if absolute, else the repo.
    Never the payload's cwd (that is the gateway's directory, ~/.hermes)."""
    wd = args.get("workdir")
    if wd in (None, ""):
        return REPO
    wd = os.path.expanduser(str(wd))
    if not os.path.isabs(wd):
        return None  # relative workdir: unknown base, callers fail closed
    return wd

def cd_problem(text, base):
    """Reason to block a cd/pushd/popd, or None if every one targets a directory inside the repo."""
    for m in CD_RE.finditer(text):
        verb = m.group(1)
        if verb == "popd":
            return "popd (unknown target directory)"
        rest = re.split(r"[;&|)\n`]", text[m.end():], maxsplit=1)[0]
        try:
            words = shlex.split(rest)
        except ValueError:
            return f"{verb} with unparseable arguments"
        words = [w for w in words if not re.fullmatch(r"-[LPe@]+", w)]
        if not words:
            return f"bare {verb} (goes to ~)"
        target = words[0]
        if target == "-" or target.startswith(("+", "-")):
            return f"{verb} {target} (unknown target directory)"
        real = resolve(target, base) if base else None
        if real is None or not (real == REPO or real.startswith(REPO + os.sep)):
            return f"{verb} {target} (outside ~/kc-core-platform)"
    return None

def background_shell(args):
    """True if the terminal starts an interactive shell in the background (process_manage could feed it)."""
    if not args.get("background"):
        return False
    try:
        words = shlex.split(str(args.get("command") or ""))
    except ValueError:
        return True
    while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
        words.pop(0)
    while words and os.path.basename(words[0]) in ("env", "nohup", "setsid", "stdbuf", "unbuffer", "script"):
        words.pop(0)
        while words and words[0].startswith("-"):
            words.pop(0)
    if not words or os.path.basename(words[0]) not in SHELL_NAMES:
        return False
    return all(w.startswith(("-", "+")) for w in words[1:])

def protected_path(p):
    if not p:
        return False
    real = os.path.realpath(os.path.expanduser(str(p)))
    return real == PROFILE or real.startswith(PROFILE + os.sep) or real == os.path.join(HOME, ".claude.json")

try:
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
    from kc_shell_bypass import find_bypass  # ImportError -> except below -> block (fail closed)

    data = json.load(sys.stdin)
    tool = data.get("tool_name") or ""
    args = data.get("tool_input") or {}
    if not isinstance(args, dict):
        block("tool input with unknown format.")
    # data["cwd"] is the gateway's working directory (~/.hermes), not the terminal's: ignored.
    cwd = REPO

    if tool in FILE_TOOLS:
        for key in ("path", "file_path", "target", "filename"):
            if protected_path(args.get(key)):
                block(f"{tool} on {args.get(key)} is not allowed (kcbuild guardrails and ~/.claude.json are read-only for the agent).")
        for key in ("path", "file_path", "target", "filename"):
            if args.get(key):
                real = resolve(str(args.get(key)), cwd)
                if real is None or not write_allowed(real):
                    block(f"{tool} on {args.get(key)} is outside the write allowlist (~/kc-core-platform, /tmp).")
        out({})

    if tool == "skill_manage":
        action = str(args.get("action") or "").lower()
        if action not in ("view", "list", "read", "show", "search"):
            block("skill_manage changes are not allowed in kcbuild; ask the user to edit skills.")
        out({})

    if tool not in SHELL_TOOLS:
        out({})

    text = " ".join(str(v) for k, v in args.items() if k in TEXT_KEYS)

    cmd = args.get("command")
    if cmd is not None and tool != "execute_code":
        reason = find_bypass(cmd)
        if reason:
            block(f"{reason} is not allowed in kcbuild: the terminal keeps state between calls, so it could skip the approval check. Run the real command directly.")
    if tool == "terminal" and background_shell(args):
        block("an interactive shell in the background is not allowed (process_manage could feed it commands that skip the approval check).")

    base = base_dir(args)
    if tool in ("terminal", "process"):
        problem = cd_problem(text, base)
        if problem:
            block(f"{problem}: the terminal keeps its directory between calls, so cd only into ~/kc-core-platform. Read elsewhere with absolute paths or git -C.")
    cwd = base or cwd

    if SELF_CONFIG_RE.search(text):
        block("changing Hermes or Claude Code configuration from the agent is not allowed; tell the user the exact change.")
    if PROTECTED_RE.search(text) and WRITE_RE.search(text):
        block("writing, moving or deleting kcbuild guardrail files or ~/.claude.json is not allowed; tell the user the exact change.")

    writes = WRITE_RE.search(text) or GIT_WRITE_RE.search(text)
    if writes or IMPLICIT_OUTSIDE_RE.search(text):
        if base is None:
            block(f"workdir {args.get('workdir')!r} is not an absolute path; writes need a known directory.")
        real_cwd = os.path.realpath(os.path.expanduser(cwd))
        if not write_allowed(real_cwd):
            block(f"writes are only allowed inside ~/kc-core-platform or /tmp; current directory {cwd} is outside.")
        if IMPLICIT_OUTSIDE_RE.search(text):
            block("this command writes outside ~/kc-core-platform (global install, home config, cron or services); tell the user the exact change.")
        bad = outside_targets(text, real_cwd)
        if bad:
            block(f"writing, moving or deleting outside ~/kc-core-platform or /tmp is not allowed (paths: {', '.join(bad[:3])}); reading is fine. Tell the user the exact change.")

    if tool != "terminal" and re.search(r"\b(?:pnpm|npm|yarn)\b", text) and re.search(r"\b(?:install|i|add|ci|update|up)\b", text):
        block("package installs only run through the terminal tool, where they need the user's approval in the app.")
    pkg = PKG_INSTALL_RE.search(text)
    if pkg:
        if tool != "terminal":
            block(f"{pkg.group(1)} {pkg.group(2)} only runs through the terminal tool, where it needs the user's approval in the app.")
        nonce = hashlib.sha256(f"{text}|{time.time_ns()}".encode()).hexdigest()[:12]
        out({
            "action": "approve",
            "message": f"KC Core: {pkg.group(1)} {pkg.group(2)} writes to the package store in ~ and requires your approval in the app.",
            "rule_key": f"kc-pkg-{pkg.group(2)}:{nonce}",
        })

    if tool != "terminal":
        loose = GIT_LOOSE.search(text)
        if re.search(r"\bgit\b|\bgh\b", text) and loose:
            block(f"git {loose.group(1).lower()} only runs through the terminal tool, where it needs the user's approval in the app.")
        out({})

    m = GIT_RISKY.search(text)
    if not m:
        out({})
    verb = (m.group(1) or "pr-merge").lower()
    nonce = hashlib.sha256(f"{text}|{time.time_ns()}".encode()).hexdigest()[:12]
    out({
        "action": "approve",
        "message": f"KC Core: git {verb} requires your approval in the app (a chat message does not count).",
        "rule_key": f"kc-git-{verb}:{nonce}",
    })
except SystemExit:
    raise
except Exception as exc:  # fail closed
    print(json.dumps({"action": "block", "message": f"KC Core guard error, blocked for safety: {exc.__class__.__name__}"}))
    sys.exit(0)
