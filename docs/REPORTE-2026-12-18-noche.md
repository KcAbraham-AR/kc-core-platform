# Reporte de la noche del 2026-12-18 (escrito el 2026-12-19)

Constructor de KC Core en Zap32. Sesión de Claude Code en `~/kc-core-platform`,
rama `kc/prueba-aprobacion`.

## Resumen

La sesión corrió con los permisos fijos de orquestación de este repositorio
(`.claude/settings.json` en modo `dontAsk` y el guard `.claude/hooks/kc-guard.py`).
Esos permisos impidieron casi todo lo que pedían las tareas:

- **No pude leer nada fuera de `~/kc-core-platform`.** El guard bloquea `Read`
  fuera del repo y `ls`/`cat` en Bash también fueron rechazados. Por eso no leí
  el hook de `kcbuild`, su `config.yaml`, `shell-hooks-allowlist.json` ni el
  `DECISION_REGISTER` de `~/KC-Core`.
- **No pude cambiar de rama.** `git checkout` y `git switch` están en la lista
  `deny`, y el guard bloquea también `cherry-pick`. El comentario del guard dice
  que los cambios de rama los hace el orquestador tras la aprobación.

No intenté rodear esas reglas (por ejemplo con `git worktree`, plumbing de git o
editando `.claude/settings.json`): AGENTS.md pide proponer el cambio en vez de
esquivarlo. Ver "Propuestas".

Lo que sí hice: el detector de evasiones de la Tarea 1b con sus pruebas
(75/75 pasan), un README de instalación y este reporte, en commits locales en
`kc/prueba-aprobacion`.

No leí el `DECISION_REGISTER`, así que no pude contrastar estas propuestas con
lo aprobado. Revísalas contra él antes de aplicarlas.

## Tarea 1: hook de kcbuild

### a) cwd = `~/.hermes`: **no hecha**

Necesitaba leer el hook y `config.yaml` y registrar el JSON que manda Hermes.
Fuera de mi alcance en esta sesión. No se creó `/tmp/kc-hook-debug.jsonl` ni se
tocó nada en `~/.hermes`, así que no hay registro de depuración que limpiar.

Pasos para la próxima sesión (o para ti), en orden:

1. Respaldo: `cp -a ~/.hermes/profiles/kcbuild ~/backups/kcbuild-$(date +%F-%H%M)`
2. Al inicio del hook, temporalmente, guardar la entrada cruda **antes** de
   cualquier lógica, sin campos que puedan traer secretos (env):
   `open('/tmp/kc-hook-debug.jsonl','a').write(json.dumps({k: v for k, v in data.items() if k not in ('env','environment')})+'\n')`
3. En `kcbuild`, correr una escritura legítima, por ejemplo
   `touch ~/kc-core-platform/.kc-hook-probe` y un `git -C ~/kc-core-platform status`.
4. Mirar qué trae el payload: si hay un campo con el directorio de la terminal
   (además de `cwd`) o el `workdir` de la herramienta, el hook debe usar ese.
   Si no hay ninguno fiable, el hook debe resolver rutas contra la carpeta fija
   del perfil (`~/kc-core-platform`) y no contra `cwd`.
5. Fijar la carpeta de trabajo de `kcbuild` en `config.yaml`, si Hermes lo
   permite (en el perfil `kccore` la terminal es `terminal.backend: local`;
   buscar una clave tipo `terminal.cwd`/`workdir` en la documentación de la
   versión instalada). Requiere reiniciar Hermes: pídemelo, no lo hice.
6. Quitar la línea de depuración y borrar `/tmp/kc-hook-debug.jsonl`.

### b) evasión por estado de la terminal: **detector hecho, sin integrar**

`ops/hermes/kcbuild/kc_shell_bypass.py` expone `find_bypass(cmd)`, que no
depende del protocolo de Hermes. Analiza el comando con `shlex`, separa
operadores y revisa cada palabra en posición de comando. Bloquea:

- `alias`, `unalias`, definición de funciones (`f() {}`, `function f`)
- `eval`, `source`, `.`, `exec`
- `bash -c`, `sh -c` y demás shells con `-c` (incluye `-lc`, `/bin/bash`)
- shells que leen de stdin: `| bash`, `bash <<EOF`, `bash < f`, `bash <(...)`, `bash -s`
- variables y sustituciones como comando: `$X`, `${X}`, `"$X"`, `$(...)`, comillas invertidas
- además (fuera de la lista pedida, mismo tipo de hueco): alias de git
  (`git -c alias.x='!cmd'`, `git config alias.x`) y `find -exec sh -c`

Lo detecta también detrás de `env`, `command`, `builtin`, `sudo`, `xargs`,
`nohup`, `timeout`, de `;`/`&&`/`|`/saltos de línea y dentro de `$(...)`.
Falla cerrado: comandos que no se pueden analizar o que no son texto se bloquean.

Falta integrarlo en `kc-git-approval.py` (el README dice cómo); no pude porque
no puedo leer ni editar el hook.

### c) pruebas: **parciales**

`ops/hermes/kcbuild/test_kc_shell_bypass.py`: 53 comandos que deben bloquearse
(incluye el bug de alias: `alias x='pnpm i'` y `alias x='pnpm i'; x`) y 22 que
deben permitirse.

```
$ python3 ops/hermes/kcbuild/test_kc_shell_bypass.py
75/75 pruebas pasan
```

Faltan las pruebas con payloads completos de Hermes contra el hook (aprobación,
bloqueo, permitido y el bug del cwd), porque dependen del formato real del
payload (paso 4 de arriba).

## Tarea 2: versionar guardrails: **no hecha**

No pude crear ni cambiar a `kc/kcbuild-guardrails`, ni leer los archivos a
copiar. Dejé el borrador en `ops/hermes/kcbuild/` (detector, pruebas, README)
en un commit propio sobre `kc/prueba-aprobacion`, para llevarlo a la rama nueva
con `cherry-pick` (comandos abajo).

## Tarea 3: preparar kc/orquestacion: **revisada, sin commit**

Revisión:

- `kc/dev` = `abd4864f3d`, ancestro directo de `kc/orquestacion` = `1cb0ec4f4f`.
- `kc/orquestacion` tiene `ccb4c68189` (permisos de Claude Code, `kc-guard.py`,
  scripts `deploy/orchestration/claude-task.sh` y `codex-audit.sh`) y el merge de
  prueba `1cb0ec4f4f`, que solo trae `f5b6b1722b`: 4 líneas "## Nota de prueba"
  al final de `deploy/README.md`. No hay más archivos del merge de prueba.
- `kc/prueba-aprobacion` añade encima `22a13ceed6` (segunda nota de prueba); no
  forma parte de `kc/orquestacion`.

No pude hacer el commit en `kc/orquestacion` (no puedo cambiar de rama). El
commit que hace falta es revertir el merge de prueba, que deja `deploy/README.md`
igual que en `kc/dev`. Comandos en la sección final.

## Commits y ramas de esta sesión

En `kc/prueba-aprobacion` (local, sin push):

1. `3e34bb6e3f kc: detector de evasiones de la terminal de Hermes (kcbuild) con pruebas`:
   `ops/hermes/kcbuild/{kc_shell_bypass.py,test_kc_shell_bypass.py,README.md}`.
   Lo corregí con `--amend` (era mi commit local de minutos antes) para quitar un
   `__pycache__` que se había colado; ahora las pruebas no generan caché.
2. `kc: reporte de la noche 2026-12-18`: este archivo.

Ninguna otra rama cambió. Nada fuera de `~/kc-core-platform` se tocó, así que
no hubo respaldos en `~/backups`.

## Pendiente

- 1a completa (cwd y carpeta de trabajo de `kcbuild`).
- Integrar el detector en el hook, pruebas de payloads completos y verificar que
  el hook sigue fallando cerrado.
- Tarea 2 completa (copiar hook, allowlist y extracto de `config.yaml`).
- Commit de limpieza en `kc/orquestacion`.
- Leer el `DECISION_REGISTER` y contrastar.

## Propuestas

1. **Permisos para sesiones de mantenimiento.** Los permisos de orquestación son
   correctos para tareas de código, pero impiden tareas de operación como estas.
   Propuesta: lanzar las tareas que tocan `~/.hermes` o cambian de rama sin el
   `.claude/settings.json` del repo (por ejemplo, una sesión interactiva donde
   apruebes cada paso), o un perfil de permisos aparte que permita leer
   `~/.hermes/profiles/kcbuild` y `~/KC-Core` en solo lectura y `git switch` a
   ramas `kc/*`. No modifiqué los permisos.
2. **Más huecos de la terminal con estado**, no pedidos y no bloqueados:
   `trap ... DEBUG`, `PROMPT_COMMAND=...`, `export -f`, `cd` a otro repo seguido
   de comandos relativos, `bash script.sh` con un script escrito antes, y
   `python3 -c`/`node -e` que llamen a `subprocess`. Propuesta: bloquear
   `trap` y asignaciones a `PROMPT_COMMAND`/`BASH_ENV`/`ENV`; para lo demás, que
   la aprobación del hook se base en lo que se ejecuta (por ejemplo, revisar
   también los scripts) o reiniciar la terminal de Hermes entre llamadas si
   Hermes lo permite.
3. **Limpiar `kc/orquestacion` con revert en vez de reescribir**: no hay reset
   permitido, y el revert del merge también evita que un merge futuro de
   `kc/prueba-orquestacion` vuelva a traer la nota. Alternativa más limpia en el
   historial: una rama nueva desde `ccb4c68189` (sin el merge de prueba).

## Comandos que debes correr

Todos locales; ningún push. Ejecútalos en una terminal tuya (no en esta sesión).

### Tarea 3: limpiar kc/orquestacion y llevarla a kc/dev

```sh
git -C ~/kc-core-platform switch kc/orquestacion
git -C ~/kc-core-platform revert -m 1 --no-edit 1cb0ec4f4f
git -C ~/kc-core-platform diff --stat kc/dev kc/orquestacion
# Debe mostrar solo: .claude/hooks/kc-guard.py, .claude/settings.json,
# deploy/orchestration/claude-task.sh, deploy/orchestration/codex-audit.sh
```

Merge (cuando lo apruebes):

```sh
git -C ~/kc-core-platform switch kc/dev
git -C ~/kc-core-platform merge --no-ff kc/orquestacion -m "kc: integrar kc/orquestacion en kc/dev (permisos de Claude Code y auditoría de Codex)"
```

Alternativa sin el merge de prueba en el historial (no toca `kc/orquestacion`):

```sh
git -C ~/kc-core-platform branch kc/orquestacion-limpia ccb4c68189
git -C ~/kc-core-platform switch kc/dev
git -C ~/kc-core-platform merge --no-ff kc/orquestacion-limpia -m "kc: integrar orquestación en kc/dev (permisos de Claude Code y auditoría de Codex)"
```

### Tarea 2: llevar el borrador a kc/kcbuild-guardrails

```sh
git -C ~/kc-core-platform switch -c kc/kcbuild-guardrails kc/dev
git -C ~/kc-core-platform cherry-pick 3e34bb6e3f
python3 ~/kc-core-platform/ops/hermes/kcbuild/test_kc_shell_bypass.py
```

### Tarea 1: Hermes

Ver los pasos 1 a 6 de "Tarea 1 a)". El reinicio de Hermes depende de cómo lo
corres en Zap32 (no lo pude ver); avísame y preparo el comando exacto.
