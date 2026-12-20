# Guardrails del perfil Hermes `kcbuild`

Estado (2026-12-19, noche): el hook con el detector integrado está **instalado** en
`~/.hermes/profiles/kcbuild/agent-hooks/` (`kc-git-approval.py` + `kc_shell_bypass.py`).
Esta carpeta guarda la copia versionada. Respaldo de lo anterior:
`~/backups/kcbuild-agent-hooks-2026-12-19-220112/`.

`shell-hooks-allowlist.json` y `config.kcbuild.extracto.yaml` (secciones
`terminal` y `hooks` de `config.yaml`, sin credenciales) son copias de referencia
del perfil instalado; el original sigue en `~/.hermes/profiles/kcbuild/`.

## Contenido

| Archivo | Qué es |
| --- | --- |
| `kc-git-approval.py` | Hook `pre_tool_call` del perfil `kcbuild` (copia de la versión instalada). |
| `kc_shell_bypass.py` | `find_bypass(cmd)`: devuelve el motivo del bloqueo o `None`. No depende del protocolo de Hermes. Va junto al hook. |
| `test_kc_shell_bypass.py` | Pruebas del detector con comandos sueltos. |
| `shell-hooks-allowlist.json` | Copia de la allowlist de hooks del perfil (aprueba el hook por ruta). |
| `config.kcbuild.extracto.yaml` | Extracto de `config.yaml`: solo `terminal` (con `cwd`) y `hooks`. No es un config completo. |
| `test_kc_hook_payloads.py` | Pruebas del hook con payloads completos de Hermes (aprobación, bloqueo, permitido, cwd, falla cerrado). |

## Tarea 1a: el cwd del payload

Hermes (`agent/shell_hooks.py`, `_payload_fields`) manda en `cwd` el
`Path.cwd()` del proceso gateway, que en Zap32 es `~/.hermes`, no el directorio
de la terminal. El hook viejo resolvía las rutas contra ese `cwd`, así que
bloqueaba toda escritura legítima en el repo e incluso `git push`/`merge`, que
debían pedir aprobación. El payload no trae el directorio real de la terminal;
la herramienta `terminal` solo acepta `workdir` (absoluto, para ese comando).

El hook ahora:

- ignora `cwd` del payload;
- resuelve rutas contra `tool_input.workdir` si es absoluto, o contra
  `~/kc-core-platform` (`terminal.cwd` en `config.yaml`, ya configurado);
- como la terminal recuerda el directorio entre llamadas, solo permite `cd`/`pushd`
  a carpetas dentro de `~/kc-core-platform` y bloquea `popd`, `cd -`, `cd` solo y
  `cd $VAR`. Así el directorio real siempre está dentro del repo y resolver contra
  la raíz del repo es conservador (en caso de duda, bloquea). Leer fuera sigue
  permitido con rutas absolutas o `git -C`.

Otros huecos cerrados en el mismo cambio:

- `process_manage` write/submit: el texto va en `data`, que el hook no revisaba.
  Ahora se revisa (git y pnpm desde ahí se bloquean, como en otras herramientas).
- Shells interactivos en segundo plano (`bash` con `background`), que
  `process_manage` podría alimentar: bloqueados.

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

## Propuesta 2: intérpretes y scripts (en revisión, **no instalada**)

Esta rama (`kc/kcbuild-guardrails`) añade al hook dos reglas que la versión
instalada no tiene:

- **Intérpretes con código en línea**: `python3 -c`, `node -e/-p/--eval`,
  `perl -e`, `ruby -e`, `php -r`, `deno eval`, `osascript -e`, `awk` (programa y
  `-f`), y el programa leído de stdin (heredoc, `< archivo`). Se bloquean si el
  código puede lanzar procesos: `subprocess`, `os.system/popen/exec*/spawn*`,
  `__import__`, `importlib`, `exec(`/`eval(`/`getattr(`, `child_process`,
  `require(`, `system`, comillas invertidas en perl/ruby/php, etc. Un intérprete
  que lee su programa de una tubería (`... | python3`) se bloquea porque no se
  puede revisar. `python3 -c 'print(1)'`, `python3 -m json.tool` y
  `node -p 'JSON...'` siguen pasando.
- **Scripts de shell**: `bash/sh/zsh... script.sh` y `./script` (con `.sh` o
  shebang de shell). El hook lee el script y se aplica a sí mismo sobre su
  contenido (hasta 3 niveles de scripts anidados). Si el contenido se bloquearía,
  o necesitaría aprobación (`git push`, `pnpm i`), el script se bloquea: hay que
  correr ese comando directamente para que la app pida la aprobación. Script
  ilegible, inexistente o de más de 256 KB: bloqueado.

Es estricto a propósito: puede bloquear código inofensivo (por ejemplo
`node -e "require('fs')..."` o `platform.system()`); se prefiere a un hueco.

Sigue sin cubrir: `python3 archivo.py` / `node archivo.js` que llamen a
`subprocess`, scripts de `package.json` (`pnpm run x`, `pnpm test`), `make`,
`npx`, y un script modificado entre la revisión y la ejecución por un proceso en
segundo plano.

### Instalar (tras revisarlo)

```sh
cp -a ~/.hermes/profiles/kcbuild/agent-hooks ~/backups/kcbuild-agent-hooks-$(date +%F-%H%M%S)
install -m 755 ~/kc-core-platform-wt/kcbuild-guardrails/ops/hermes/kcbuild/kc-git-approval.py ~/.hermes/profiles/kcbuild/agent-hooks/kc-git-approval.py
install -m 644 ~/kc-core-platform-wt/kcbuild-guardrails/ops/hermes/kcbuild/kc_shell_bypass.py ~/.hermes/profiles/kcbuild/agent-hooks/kc_shell_bypass.py
python3 ~/kc-core-platform-wt/kcbuild-guardrails/ops/hermes/kcbuild/test_kc_hook_payloads.py ~/.hermes/profiles/kcbuild/agent-hooks/kc-git-approval.py
```

No hace falta reiniciar Hermes ni tocar la allowlist (aprueba por ruta).

## Integración en el hook

Hecha: el hook importa `find_bypass` dentro de su `try`, así que si falta
`kc_shell_bypass.py` bloquea (falla cerrado), y lo aplica al campo `command` de
las herramientas de terminal. `shell-hooks-allowlist.json` aprueba el hook por
ruta (no por hash), así que no hubo que cambiarlo. Hermes lanza el script en
cada llamada: los cambios rigen sin reiniciar.

## Cómo probarlo

```sh
python3 ops/hermes/kcbuild/test_kc_shell_bypass.py
python3 ops/hermes/kcbuild/test_kc_hook_payloads.py                       # copia del repo
python3 ops/hermes/kcbuild/test_kc_hook_payloads.py ~/.hermes/profiles/kcbuild/agent-hooks/kc-git-approval.py
```

Con `--hermes` (y el Python del venv del gateway) cada caso pasa por
`agent.shell_hooks.run_once`, el mismo camino que usa Hermes. Resultados en esta
rama: 75/75, 96/96 y 94/94 por el pipeline de Hermes. El hook instalado hoy
(sin la propuesta 2) da 67/96.
