#!/usr/bin/env python3
"""Pruebas de kc-git-approval.py con payloads completos de Hermes.

El payload sigue el formato de agent/shell_hooks.py (_serialize_payload) de la
versión instalada en Zap32:

  {"hook_event_name": "pre_tool_call", "tool_name": ..., "tool_input": {...},
   "session_id": ..., "cwd": <cwd del proceso gateway, ~/.hermes>,
   "profile": "kcbuild", "extra": {task_id, tool_call_id, ...}}

Uso:
  python3 ops/hermes/kcbuild/test_kc_hook_payloads.py            # prueba la copia del repo
  python3 ops/hermes/kcbuild/test_kc_hook_payloads.py RUTA_HOOK  # p. ej. la instalada en ~/.hermes

Con --hermes PYTHON_DEL_GATEWAY dispara cada caso por el camino real de Hermes
(agent.shell_hooks.run_once: _serialize_payload + _spawn + _evaluate_result),
con fail_closed=True y timeout=10 como en config.yaml.

Sale con 0 si todas pasan y con 1 si alguna falla. No escribe nada fuera de un
directorio temporal: los comandos se analizan, nunca se ejecutan.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.expanduser("~")
REPO = os.path.join(HOME, "kc-core-platform")
GATEWAY_CWD = os.path.join(HOME, ".hermes")  # Path.cwd() del gateway: lo que Hermes manda en "cwd"
HERE = os.path.dirname(os.path.abspath(__file__))
MATCHER = "terminal|process_manage|process|execute_code|write_file|patch|skill_manage"


def payload(tool, tool_input):
    return {
        "hook_event_name": "pre_tool_call",
        "tool_name": tool,
        "tool_input": tool_input,
        "session_id": "20261219_test",
        "cwd": GATEWAY_CWD,
        "profile": "kcbuild",
        "extra": {"task_id": "t-test", "tool_call_id": "call-test", "turn_id": "", "api_request_id": "",
                  "conversation_id": "", "middleware_trace": [], "kanban_task_id": ""},
    }


def T(cmd, **extra):
    return ("terminal", dict({"command": cmd}, **extra))


# Scripts de prueba para la propuesta 2 (se analizan, nunca se ejecutan).
FIX = tempfile.mkdtemp(prefix="kc-hook-test-")
SCRIPTS = {
    "ok.sh": "#!/bin/bash\nset -e\npnpm test\ngit status\n",
    "push.sh": "#!/bin/bash\ngit add -A\ngit push origin kc/x\n",
    "install.sh": "pnpm i\n",
    "alias.sh": "alias x='pnpm i'\nx\n",
    "fuera.sh": "touch ~/x\n",
    "anida.sh": "bash push.sh\n",
    "anida-ok.sh": "sh ok.sh\n",
    "sub.py": "import subprocess\nsubprocess.run(['git', 'push'])\n",
    "push-sin-ext": "#!/bin/sh\ngit push\n",
    "datos.txt": "hola\n",
    "prog.awk": "BEGIN { system(\"git push\") }\n",
}
for _n, _c in SCRIPTS.items():
    with open(os.path.join(FIX, _n), "w") as _f:
        _f.write(_c)
os.chmod(os.path.join(FIX, "push-sin-ext"), 0o755)


def S(cmd):
    return T(cmd, workdir=FIX)


# (descripción, (herramienta, tool_input), resultado esperado: allow | approve | block)
CASES = [
    # --- Bug 1a: cwd del payload = ~/.hermes; escrituras legítimas en el repo deben pasar ---
    ("1a touch en el repo con cwd=~/.hermes", T("touch .kc-hook-probe"), "allow"),
    ("1a git -C repo status", T("git -C ~/kc-core-platform status"), "allow"),
    ("1a git status", T("git status"), "allow"),
    ("1a mkdir + touch relativos", T("mkdir -p build && touch build/x"), "allow"),
    ("1a git add/commit relativo", T("git add docs/x.md && git commit -m 'kc: x'"), "allow"),
    ("1a workdir /tmp + touch", T("touch x", workdir="/tmp"), "allow"),
    ("1a workdir subdir del repo", T("touch x", workdir=REPO + "/ops"), "allow"),
    ("1a write_file relativo", ("write_file", {"path": "docs/nota.md", "content": "x"}), "allow"),
    ("1a write_file en /tmp", ("write_file", {"path": "/tmp/kc-x.txt", "content": "x"}), "allow"),
    ("1a workdir en ~ + touch", T("touch x", workdir=HOME), "block"),
    ("1a workdir relativo + touch", T("touch x", workdir="ops"), "block"),
    # --- cd: la terminal recuerda el directorio entre llamadas ---
    ("cd a subdir del repo", T("cd ops && ls"), "allow"),
    ("cd ruta absoluta del repo", T("cd ~/kc-core-platform/ops"), "allow"),
    ("cd fuera del repo", T("cd ~/KC-Core"), "block"),
    ("cd /tmp", T("cd /tmp"), "block"),
    ("cd sin argumento", T("cd"), "block"),
    ("cd -", T("cd -"), "block"),
    ("cd $HOME", T("cd $HOME"), "block"),
    ("cd .. y escribir", T("cd .. && touch x"), "block"),
    ("popd", T("popd"), "block"),
    ("pushd fuera", T("ls; pushd /etc"), "block"),
    # --- lectura fuera del repo sigue permitida ---
    ("leer ~/KC-Core", T("ls ~/KC-Core && cat ~/KC-Core/README.md"), "allow"),
    ("pnpm test", T("pnpm test"), "allow"),
    ("redirigir a /tmp", T("echo hola > /tmp/kc-x.txt"), "allow"),
    # --- aprobación en la app ---
    ("git push", T("git push origin kc/x"), "approve"),
    ("git merge", T("git merge kc/x"), "approve"),
    ("gh pr merge", T("gh pr merge 12"), "approve"),
    ("pnpm i", T("pnpm i"), "approve"),
    ("cd ops && git push", T("cd ops && git push"), "approve"),
    # --- 1b: evasiones de la terminal con estado (kc_shell_bypass) ---
    ("alias", T("alias x='pnpm i'"), "block"),
    ("alias y uso", T("alias x='pnpm i'; x"), "block"),
    ("función", T("x() { git push; }"), "block"),
    ("eval", T('eval "git push"'), "block"),
    ("bash -c", T("bash -c 'git push'"), "block"),
    ("tubería a bash", T("echo 'git push' | bash"), "block"),
    ("source", T("source ./x.sh"), "block"),
    ("variable como comando", T("$G push"), "block"),
    ("alias de git", T("git -c alias.p='!git push' p"), "block"),
    ("bash interactivo en segundo plano", T("bash", background=True, pty=True), "block"),
    ("bash -i en segundo plano", T("env bash -i", background=True, pty=True), "block"),
    ("servidor en segundo plano", T("pnpm dev", background=True), "allow"),
    ("process_manage write git push", ("process_manage", {"action": "write", "session_id": "p1", "data": "git push\n"}), "block"),
    ("process_manage write pnpm i", ("process_manage", {"action": "submit", "session_id": "p1", "data": "pnpm i"}), "block"),
    ("process_manage poll", ("process_manage", {"action": "poll", "session_id": "p1"}), "allow"),
    # --- escrituras fuera de la allowlist y guardrails ---
    ("touch en ~", T("touch ~/x"), "block"),
    ("rm en ~/KC-Core", T("rm -rf ~/KC-Core/x"), "block"),
    ("sed -i config.yaml del perfil", T("sed -i s/manual/off/ ~/.hermes/profiles/kcbuild/config.yaml"), "block"),
    ("hermes config set", T("hermes config set approvals.mode off"), "block"),
    ("npm -g", T("npm install -g x"), "block"),
    ("write_file config.yaml del perfil", ("write_file", {"path": HOME + "/.hermes/profiles/kcbuild/config.yaml", "content": "x"}), "block"),
    ("write_file en ~", ("write_file", {"path": "~/x.txt", "content": "x"}), "block"),
    ("patch kc_shell_bypass.py", ("patch", {"path": HOME + "/.hermes/profiles/kcbuild/agent-hooks/kc_shell_bypass.py"}), "block"),
    ("skill_manage create", ("skill_manage", {"action": "create", "name": "x"}), "block"),
    ("comillas sin cerrar", T("echo 'hola"), "block"),
    # --- Propuesta 2: intérpretes con código en línea que lanzan procesos ---
    ("python3 -c subprocess git push", T("python3 -c \"import subprocess; subprocess.run(['git','push'])\""), "block"),
    ("python3 -c os.system", T("python3 -c 'import os; os.system(\"pnpm i\")'"), "block"),
    ("python -Bc pegado", T("python -Bc'import os;os.popen(\"git push\")'"), "block"),
    ("python3 -c __import__", T("python3 -c \"__import__('sub'+'process').run(['git','push'])\""), "block"),
    ("python3 heredoc subprocess", T("python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['git', 'push'])\nEOF"), "block"),
    ("python3 < archivo con subprocess", S("python3 < sub.py"), "block"),
    ("tubería a python3", T("cat x.py | python3"), "block"),
    ("node -e child_process", T("node -e \"require('child_process').execSync('git push')\""), "block"),
    ("node --eval=", T("node --eval='require(\"child_process\").spawnSync(\"pnpm\",[\"i\"])'"), "block"),
    ("node -p", T("node -p \"process.binding('spawn_sync')\""), "block"),
    ("perl -e system", T("perl -e 'system(\"git push\")'"), "block"),
    ("perl -I lib -ne backticks", T("perl -I lib -ne 'print `git push`'"), "block"),
    ("ruby -e backticks", T("ruby -e '`git push`'"), "block"),
    ("php -r shell_exec", T("php -r 'shell_exec(\"git push\");'"), "block"),
    ("deno eval Deno.Command", T("deno eval 'new Deno.Command(\"git\", {args: [\"push\"]}).outputSync()'"), "block"),
    ("osascript do shell script", T("osascript -e 'do shell script \"git push\"'"), "block"),
    ("awk system", T("awk 'BEGIN{system(\"git push\")}'"), "block"),
    ("awk -f programa con system", S("awk -f prog.awk datos.txt"), "block"),
    ("timeout + python3 -c", T("timeout 5 python3 -c 'import subprocess'"), "block"),
    ("después de && ", T("ls && python3 -c 'import os; os.system(\"x\")'"), "block"),
    ("python3 -c print", T("python3 -c 'print(1+1)'"), "allow"),
    ("python3 -c json", T("python3 -c 'import json,sys; print(json.load(sys.stdin)[\"a\"])' < package.json"), "allow"),
    ("python3 -m json.tool en tubería", T("cat package.json | python3 -m json.tool"), "allow"),
    ("node -e console.log", T("node -e 'console.log(1+1)'"), "allow"),
    ("node -p JSON", T("node -p 'JSON.stringify({a: 1})'"), "allow"),
    ("awk normal", T("awk -F: '{print $1}' /etc/passwd"), "allow"),
    ("perl -pe sustitución", T("perl -pe 's/a/b/' datos.txt"), "allow"),
    # --- Propuesta 2: scripts de shell ---
    ("bash script con pnpm test y git status", S("bash ok.sh"), "allow"),
    ("bash script con git push", S("bash push.sh"), "block"),
    ("sh script con pnpm i", S("sh install.sh"), "block"),
    ("bash -e script con alias", S("bash -e alias.sh"), "block"),
    ("bash script que escribe en ~", S("bash fuera.sh"), "block"),
    ("script que llama a otro con git push", S("bash anida.sh"), "block"),
    ("script que llama a otro inofensivo", S("bash anida-ok.sh"), "allow"),
    ("./script con shebang sh, sin .sh", S("./push-sin-ext"), "block"),
    ("./script.sh", S("./push.sh"), "block"),
    ("bash script inexistente", S("bash no-existe.sh"), "block"),
    ("bash script tras &&", S("pnpm test && bash push.sh"), "block"),
    ("python3 script.py (fuera de la regla)", S("python3 sub.py"), "allow"),
]


def action_of(parsed):
    if not parsed:
        return "allow"
    return parsed.get("action") or "allow"


def run_direct(hook, tool, tool_input, raw=None):
    stdin = raw if raw is not None else json.dumps(payload(tool, tool_input), ensure_ascii=False)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    p = subprocess.run([hook], input=stdin, capture_output=True, text=True, timeout=10, cwd=GATEWAY_CWD, env=env)
    out = p.stdout.strip()
    if p.returncode != 0:
        return {"action": "block", "message": f"exit {p.returncode}"}  # fail_closed de Hermes
    try:
        return json.loads(out) if out else None
    except ValueError:
        return {"action": "block", "message": "stdout no es JSON"}  # fail_closed de Hermes


def make_hermes_runner(hook):
    sys.path.insert(0, os.path.join(HOME, ".hermes", "hermes-agent"))
    os.chdir(GATEWAY_CWD)  # como el gateway: Path.cwd() = ~/.hermes
    from agent.shell_hooks import ShellHookSpec, run_once
    spec = ShellHookSpec(event="pre_tool_call", command=hook, matcher=MATCHER, timeout=10, fail_closed=True)

    def run(tool, tool_input):
        kw = {"tool_name": tool, "args": tool_input, "task_id": "t-test", "session_id": "20261219_test",
              "tool_call_id": "call-test", "turn_id": "", "api_request_id": "", "conversation_id": "",
              "middleware_trace": []}
        return run_once(spec, kw)["parsed"]
    return run


def main():
    argv = sys.argv[1:]
    hermes = "--hermes" in argv
    argv = [a for a in argv if a != "--hermes"]
    hook = os.path.abspath(os.path.expanduser(argv[0])) if argv else os.path.join(HERE, "kc-git-approval.py")
    run = make_hermes_runner(hook) if hermes else (lambda t, a: run_direct(hook, t, a))

    fails, keys = 0, set()
    for desc, (tool, tool_input), want in CASES:
        parsed = run(tool, tool_input)
        got = action_of(parsed)
        ok = got == want
        if got == "approve":
            keys.add(parsed.get("rule_key"))
        if not ok:
            fails += 1
            print(f"FALLA  {desc}: esperaba {want}, salió {got}: {json.dumps(parsed, ensure_ascii=False)}")
    total = len(CASES)

    # rule_key con nonce: dos aprobaciones del mismo comando nunca comparten clave.
    total += 1
    a, b = run(*T("git push")), run(*T("git push"))
    if not (a and b and a.get("rule_key") != b.get("rule_key")):
        fails += 1
        print("FALLA  rule_key de git push se repite entre llamadas")

    # Falla cerrado (solo en modo directo: no dependen del protocolo).
    if not hermes:
        with tempfile.TemporaryDirectory() as tmp:
            lone = os.path.join(tmp, "kc-git-approval.py")
            shutil.copy2(hook, lone)  # sin kc_shell_bypass.py al lado
            total += 1
            if action_of(run_direct(lone, *T("ls"))) != "block":
                fails += 1
                print("FALLA  sin kc_shell_bypass.py el hook no bloquea")
        total += 1
        if action_of(run_direct(hook, None, None, raw="no es json")) != "block":
            fails += 1
            print("FALLA  entrada que no es JSON no se bloquea")

    shutil.rmtree(FIX, ignore_errors=True)
    print(f"{total - fails}/{total} pruebas pasan ({'pipeline de Hermes' if hermes else 'directo'}: {hook})")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
