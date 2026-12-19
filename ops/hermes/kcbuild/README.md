# Guardrails del perfil Hermes `kcbuild`

Estado: **borrador incompleto** (2026-12-19). Esta carpeta debe terminar con el
hook de aprobación de git del perfil `kcbuild`, sus pruebas, la lista de hooks
permitidos y la sección de hooks/aprobaciones de `config.yaml`, sin secretos.

Hoy contiene solo el detector de evasiones de la terminal con estado (Tarea 1b)
y sus pruebas. El hook en uso, `shell-hooks-allowlist.json` y `config.yaml`
viven en `~/.hermes/profiles/kcbuild/` y la sesión que preparó esto no pudo
leerlos: su guard (`.claude/hooks/kc-guard.py`) no deja leer fuera de este
repositorio. Ver `docs/REPORTE-2026-12-18-noche.md`.

## Contenido

| Archivo | Qué es |
| --- | --- |
| `kc_shell_bypass.py` | `find_bypass(cmd)`: devuelve el motivo del bloqueo o `None`. No depende del protocolo de Hermes. |
| `test_kc_shell_bypass.py` | Pruebas con comandos de ejemplo: evasiones que deben bloquearse y comandos normales que deben pasar. |

Pendiente de copiar aquí (Tarea 2): `kc-git-approval.py`, sus pruebas de
payloads completos, `shell-hooks-allowlist.json` y un extracto de `config.yaml`.

## Qué bloquea el detector

En posición de comando (inicio de línea, tras `;`, `&&`, `||`, `|`, `&`, `(`,
`$(`, comillas invertidas, `then`/`do`, envoltorios como `env`, `command`,
`builtin`, `sudo`, `xargs`, `nohup`, `timeout`, y tras `find -exec`):

- `alias`, `unalias`
- definición de funciones: `f() { ...; }`, `function f`
- `eval`, `source`, `.`, `exec`
- `bash -c`, `sh -c`, `zsh -c` y otros shells con `-c` (también `-lc`, rutas como `/bin/bash`)
- un shell que lee comandos de la entrada estándar: `... | bash`, `bash <<EOF`, `bash < f`, `bash <(...)`, `bash -s`
- variables o sustituciones usadas como comando: `$X ...`, `${X} ...`, `"$X" ...`, `$(...) ...`, `` `...` ...``
- alias de git, que pueden ejecutar shell: `git -c alias.x='!cmd' x`, `git config alias.x ...`

Falla cerrado: si el comando no se puede analizar (comillas sin cerrar) o no
es texto, devuelve un motivo de bloqueo. Puede dar falsos positivos raros (por
ejemplo `echo ";" alias`); se prefieren a un hueco.

## Cómo integrarlo en el hook

En `kc-git-approval.py`, antes de la lógica de aprobación y solo para la
herramienta de terminal:

```python
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kc_shell_bypass import find_bypass

reason = find_bypass(command)   # command: el texto que Hermes va a ejecutar
if reason:
    block(f"kcbuild: {reason} no está permitido (evita la aprobación)")
```

`block` es la función del hook que ya devuelve el bloqueo en el formato de
Hermes. Si el import falla, el hook debe bloquear (fallar cerrado): no envuelvas
el import en un `try` que lo ignore.

Instalación: copia `kc_shell_bypass.py` junto al hook, en
`~/.hermes/profiles/kcbuild/agent-hooks/`, tras respaldar la carpeta en
`~/backups/`. Si `shell-hooks-allowlist.json` fija el hash o la ruta de cada
script, actualízalo también.

## Cómo probarlo

```sh
python3 ops/hermes/kcbuild/test_kc_shell_bypass.py
```

Sale con 0 si todas las pruebas pasan. Resultado al escribir esto: `75/75 pruebas pasan`.
