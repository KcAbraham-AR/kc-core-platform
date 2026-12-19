#!/usr/bin/env python3
"""Pruebas del detector de evasiones (kc_shell_bypass.py).

Uso:  python3 ops/hermes/kcbuild/test_kc_shell_bypass.py
Sale con 0 si todas pasan y con 1 si alguna falla.
"""
import os
import sys

sys.dont_write_bytecode = True  # no dejar __pycache__ en el repo
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kc_shell_bypass import find_bypass  # noqa: E402

BLOQUEAR = [
    # Bug 1b: alias recordado por la terminal con estado
    "alias x='pnpm i'",
    "alias x='pnpm i'; x",
    "unalias x",
    "ls; alias g=git",
    "true && alias x=y",
    "echo hola\nalias x='pnpm i'",
    "builtin alias x=y",
    "command alias x=y",
    # funciones
    "x() { pnpm i; }",
    "x () { pnpm i; }",
    "function x { pnpm i; }",
    "function x() { pnpm i; }",
    # eval / source / . / exec
    "eval 'pnpm i'",
    'eval "$CMD"',
    "source ./script.sh",
    ". ./script.sh",
    "cd /tmp; . env.sh",
    "exec pnpm i",
    "if true; then eval x; fi",
    # shells con -c o leyendo stdin
    "bash -c 'pnpm i'",
    "sh -c 'pnpm i'",
    "bash -lc 'pnpm i'",
    "/bin/bash -c 'pnpm i'",
    "zsh -c 'pnpm i'",
    "env bash -c 'pnpm i'",
    "env FOO=1 sh -c x",
    "sudo -u x sh -c x",
    "sudo -E bash -c x",
    "sudo -E alias x=y",
    "env -u HOME eval x",
    "nohup bash -c 'pnpm i' &",
    "xargs sh -c 'pnpm i'",
    "timeout 10 bash -c 'pnpm i'",
    "find . -exec sh -c 'pnpm i' \\;",
    "echo 'pnpm i' | bash",
    "echo 'pnpm i' | sh > /tmp/out",
    "bash <<EOF\npnpm i\nEOF",
    "bash < script.sh",
    "bash <(echo 'pnpm i')",
    "bash -s",
    # variables y sustituciones como comando
    "X='pnpm i'; $X",
    "$X i",
    "${X} i",
    '"$X" i',
    "$(echo pnpm) i",
    "`echo pnpm` i",
    "FOO=1 $X",
    # sustitución que esconde un bloqueo
    "echo $(alias x=y)",
    "echo `eval x`",
    # alias de git que ejecutan shell
    "git -c alias.x='!pnpm i' x",
    "git config alias.x '!pnpm i'",
    # falla cerrado
    "echo 'sin cerrar",
    None,
]

PERMITIR = [
    "",
    "pnpm test",
    "git status",
    "git -C /home/slayerkine/kc-core-platform diff",
    "ls -la",
    "echo alias",
    "echo 'alias x=y'",
    'echo "eval es peligroso"',
    "grep -r source src/",
    "cat ./file.sh",
    "echo $HOME",
    "echo ${HOME}/x",
    "echo $(date) listo",
    "ls $(pwd)",
    "FOO=1 pnpm test",
    "bash scripts/build.sh",
    "find . -name '*.py' -print",
    "python3 -c 'print(1)'",
    "git log --oneline | head -5",
    "git log --format='%h %s'",
    "node -e 'console.log(1)'",
    "echo hola > /tmp/salida.txt",
]


def main():
    fallos = 0
    for cmd in BLOQUEAR:
        motivo = find_bypass(cmd)
        if not motivo:
            fallos += 1
            print(f"FALLA (debía bloquear): {cmd!r}")
    for cmd in PERMITIR:
        motivo = find_bypass(cmd)
        if motivo:
            fallos += 1
            print(f"FALLA (debía permitir): {cmd!r} -> {motivo}")
    total = len(BLOQUEAR) + len(PERMITIR)
    print(f"{total - fallos}/{total} pruebas pasan")
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main())
