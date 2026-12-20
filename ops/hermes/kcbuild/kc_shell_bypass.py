#!/usr/bin/env python3
"""Detector de evasiones de la terminal con estado de Hermes (perfil kcbuild).

La terminal de Hermes conserva estado entre llamadas, así que un comando inocente
puede preparar otro que evite la aprobación del hook kc-git-approval.py:

    alias x='pnpm i'     # primera llamada: parece inofensiva
    x                    # segunda llamada: corre pnpm i sin aprobación

Este módulo no conoce el protocolo de Hermes: recibe el texto del comando y
devuelve el motivo del bloqueo, o None si no encuentra nada. El hook lo llama
antes de su lógica de aprobación y bloquea si hay motivo.

Bloquea, en posición de comando:
  alias, unalias, definición de funciones (`f() {...}`, `function f`), eval,
  source, `.`, exec, intérpretes de shell con -c (bash -c, sh -c, ...), un shell
  que lee de una tubería (`... | bash`), y variables o sustituciones usadas como
  comando (`$X ...`, `${X} ...`, `$(...) ...`, `` `...` ...``).

Falla cerrado: si no puede analizar el comando (comillas sin cerrar, etc.),
devuelve un motivo de bloqueo.
"""
import os
import re
import shlex

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "fish", "ash", "busybox"}
BLOCKED_WORDS = {
    "alias": "alias",
    "unalias": "unalias",
    "eval": "eval",
    "source": "source",
    ".": "`.` (source)",
    "exec": "exec",
    "function": "definición de funciones",
}
# Después de estas palabras viene otro comando.
RESET_WORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "time"}
# Envoltorios que ejecutan el comando que les sigue.
WRAPPERS = {"env", "command", "builtin", "nohup", "xargs", "nice", "timeout",
            "stdbuf", "setsid", "sudo", "doas", "unbuffer", "chronic"}
WRAPPER_OPTS_WITH_ARG = {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U",
                         "--user", "--group", "-S", "--split-string", "--chdir",
                         "-k", "--kill-after", "-s", "--signal", "-n", "-I",
                         "-L", "-P", "-d", "-a", "-E"}
# Como el argumento solo se salta si no es bloqueable, una opción de más en esta
# lista nunca abre un hueco: solo evita falsos positivos.
OPERATORS = {";", "&", "|", "&&", "||", ";;", "(", ")", "|&"}
PUNCT = set(";&|()<>")
OPS_BY_LEN = ["<<<", "&&", "||", ";;", "|&", ">>", "<<", "<>", ">&", "<&",
              ";", "&", "|", "(", ")", "<", ">"]
ASSIGNMENT =re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
SHELL_C_FLAG = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")


def _tokens(cmd):
    # Los saltos de línea separan comandos igual que `;`.
    text = cmd.replace("\r", "\n").replace("\n", " ; ")
    # Las comillas invertidas son `$(...)`: se alternan apertura y cierre.
    parts = text.split("`")
    text = "".join(p + ((" $( " if k % 2 == 0 else " ) ") if k < len(parts) - 1 else "")
                   for k, p in enumerate(parts))
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    out = []
    for tok in lex:
        if tok and set(tok) <= PUNCT:
            # shlex junta signos seguidos (`);`, `<(`, `()`): se separan.
            while tok:
                op = next(o for o in OPS_BY_LEN if tok.startswith(o))
                out.append(op)
                tok = tok[len(op):]
        else:
            out.append(tok)
    return out


def _git_context(toks, i):
    """True si el token i es argumento de un comando git del mismo segmento."""
    j = i - 1
    while j >= 0 and toks[j] not in OPERATORS:
        if os.path.basename(toks[j]) == "git":
            return True
        j -= 1
    return False


def find_bypass(cmd):
    """Devuelve el motivo del bloqueo, o None si el comando no intenta evadir."""
    if not isinstance(cmd, str):
        return "comando con formato desconocido"
    if not cmd.strip():
        return None
    try:
        toks = _tokens(cmd)
    except ValueError as exc:  # comillas sin cerrar, etc.
        return f"no se pudo analizar el comando ({exc})"

    at_cmd = True          # el siguiente token es una palabra de comando
    in_wrapper = False     # estamos saltando las opciones de un envoltorio
    prev_op = None         # operador justo antes del comando actual
    pending_arg = False    # el token anterior era una opción con argumento
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else None

        if set(t) <= PUNCT and t:
            # `nombre ( )` justo después de una palabra = definición de función
            if t == "(" and nxt == ")" and i > 0 and toks[i - 1] not in OPERATORS:
                return "definición de funciones"
            prev_op = t
            if t == ")":
                # Tras cerrar un subcomando siguen argumentos u operadores.
                at_cmd, in_wrapper = False, False
            elif not t.startswith(("<", ">")):
                at_cmd, in_wrapper = True, False
            i += 1
            continue

        if not at_cmd:
            # find -exec / -execdir / -ok: lo que sigue es otro comando.
            if t in ("-exec", "-execdir", "-ok", "-okdir"):
                at_cmd, in_wrapper = True, False
            # git -c alias.x='!cmd' o git config alias.x: alias de git con shell.
            elif re.match(r"^alias\.[^=\s]+", t) and _git_context(toks, i):
                return "alias de git"
            i += 1
            continue

        if t in RESET_WORDS:
            i += 1
            continue
        if ASSIGNMENT.match(t):
            i += 1
            continue
        if in_wrapper and (t.startswith("-") or re.fullmatch(r"[0-9.]+[smhd]?", t)):
            # Opciones que pueden llevar argumento aparte: el siguiente token
            # se revisa igual y solo se salta si no es nada bloqueable.
            pending_arg = t in WRAPPER_OPTS_WITH_ARG
            i += 1
            continue

        # Variable o sustitución como comando: $X, ${X}, "$X", $(...).
        if t.startswith("$"):
            return "variable o sustitución usada como comando"
        if t in BLOCKED_WORDS:
            return BLOCKED_WORDS[t]
        if nxt == "(" and i + 2 < len(toks) and toks[i + 2] == ")":
            return "definición de funciones"
        if t.endswith("()"):
            return "definición de funciones"

        base = os.path.basename(t)
        if in_wrapper and pending_arg and base not in SHELLS and base not in WRAPPERS:
            pending_arg = False
            i += 1
            continue
        pending_arg = False
        if base in WRAPPERS:
            in_wrapper = True
            i += 1
            continue
        if base in SHELLS:
            # Opciones del shell hasta el primer argumento que no sea opción.
            j = i + 1
            script_arg = False
            while j < len(toks) and toks[j] not in OPERATORS:
                a = toks[j]
                if SHELL_C_FLAG.match(a) or a in ("--command", "-command"):
                    return f"{base} -c"
                if a == "-s" or a.startswith("<"):
                    return f"{base} leyendo comandos de la entrada estándar"
                if a.startswith(">"):
                    j += 2  # redirección de salida y su destino
                    continue
                if not a.startswith("-") and not a.startswith("+"):
                    script_arg = True
                    break
                j += 1
            if prev_op in ("|", "|&") and not script_arg:
                return f"{base} leyendo comandos de una tubería"
            if base == "busybox" and script_arg and os.path.basename(toks[j]) in SHELLS:
                return "busybox sh"

        # Palabra de comando normal: lo que sigue son argumentos.
        at_cmd, in_wrapper = False, False
        i += 1
    return None


REDIRECTS = {"<", ">", ">>", "<<", "<<<", "<>", ">&", "<&"}


def simple_commands(cmd):
    """Lista de comandos simples: (palabras, entrada) por cada uno.

    `palabras` empieza en el programa (sin asignaciones `X=1`, palabras como
    `then`/`do` ni envoltorios como `env`, `nohup`, `timeout 5`), sin las
    redirecciones. `entrada` dice de dónde lee stdin: "pipe" si viene de una
    tubería, "heredoc" (`<<`, `<<<`), la ruta de `< archivo`, o None.
    Lanza ValueError si no se puede analizar (el hook bloquea).
    """
    toks = _tokens(cmd)
    segs, cur, prev = [], [], None
    for t in toks + [";"]:
        if t in OPERATORS or t in ("$", "$("):
            if cur:
                segs.append((cur, prev))
            cur, prev = [], t
        else:
            cur.append(t)
    result = []
    for seg, op in segs:
        words, stdin, k = [], "pipe" if op in ("|", "|&") else None, 0
        while k < len(seg):
            t = seg[k]
            if t in REDIRECTS:
                target = seg[k + 1] if k + 1 < len(seg) else None
                if t in ("<<", "<<<"):
                    stdin = "heredoc"
                elif t == "<" and target is not None:
                    stdin = target
                k += 2
                continue
            words.append(t)
            k += 1
        while words and (words[0] in RESET_WORDS or ASSIGNMENT.match(words[0])):
            words.pop(0)
        while words and os.path.basename(words[0]) in WRAPPERS:
            words.pop(0)
            while words and (words[0].startswith("-") or re.fullmatch(r"[0-9.]+[smhd]?", words[0])
                             or ASSIGNMENT.match(words[0])):
                opt = words.pop(0)
                if opt in WRAPPER_OPTS_WITH_ARG and words:
                    words.pop(0)
        if words:
            result.append((words, stdin))
    return result


if __name__ == "__main__":
    import sys
    reason = find_bypass(sys.stdin.read())
    if reason:
        print(f"bloqueado: {reason}")
        sys.exit(2)
    print("permitido")
