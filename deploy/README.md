# KC Core platform — despliegue en zap32

Fork cercano de [Paperclip](https://github.com/paperclipai/paperclip) (MIT, ver `LICENSE`).
Todo lo propio de KC vive en `deploy/` para no chocar con upstream.

| Pieza | Valor |
|---|---|
| Servicio | `kc-core-platform.service` (systemd --user), Node 24.24.0 de nvm por ruta absoluta |
| Escucha | `127.0.0.1:3100`, modo `authenticated/private`, telemetría apagada |
| Acceso remoto | `tailscale serve` → `https://zap32.tail1f65ed.ts.net` (solo tailnet) |
| Base de datos | contenedor `kc-core-postgres` (postgres:17), `127.0.0.1:5433`, volumen `kc-core-pgdata` |
| Respaldos | `kc-core-pg-backup.timer` diario 03:30 → `/srv/ai-lab/backups/kc-core-platform`, últimos 14 |
| Secretos | `~/kc-core-platform/.env` (600, ignorado por git) |
| Config | `~/.paperclip/instances/default/config.json` (copia sin secretos: `deploy/paperclip/config.json`) |

## Instalar las unidades

```sh
ln -sf ~/kc-core-platform/deploy/systemd/*.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now kc-core-platform.service kc-core-pg-backup.timer
```

## Operación

```sh
systemctl --user start|stop|restart|status kc-core-platform.service
journalctl --user -u kc-core-platform.service -f
curl -s http://127.0.0.1:3100/api/health
systemctl --user start kc-core-pg-backup.service        # respaldo manual
ls -1t /srv/ai-lab/backups/kc-core-platform/
```

## Restaurar un respaldo

```sh
systemctl --user stop kc-core-platform.service
~/kc-core-platform/deploy/bin/pg-restore.sh /srv/ai-lab/backups/kc-core-platform/paperclip-AAAAMMDD-HHMMSS.dump
systemctl --user start kc-core-platform.service
```

## Compilar tras actualizar desde upstream

```sh
git fetch upstream && git merge upstream/master        # en kc/dev
export PATH=$HOME/.cargo/bin:$HOME/.nvm/versions/node/v24.24.0/bin:$PATH NODE_OPTIONS=--max-old-space-size=4096
pnpm install --frozen-lockfile
node server/scripts/prepare-runner-vendor.mjs
pnpm --filter @paperclipai/ui build && pnpm --filter @paperclipai/plugin-sdk build
PAPERCLIP_TSC_EMIT_ONLY=1 pnpm --filter @paperclipai/server build && pnpm --filter @paperclipai/server build:runtime
systemctl --user start kc-core-pg-backup.service && systemctl --user restart kc-core-platform.service
```

## Agentes

- **Hermes** (`hermes_local`): `~/.local/bin/hermes` con el perfil **`kccore`** (`HERMES_HOME=~/.hermes/profiles/kccore` en el env del agente), modelo `qwen4-256k` (Qwen4 en 127.0.0.1:8083), `quiet: true`, `maxConcurrentRuns: 1`, cwd `workspaces/hermes`. El perfil `kccore` se clonó del default sin canales de mensajería y usa `terminal.backend: local`: el sandbox docker del default no alcanza 127.0.0.1:3100. El perfil default no se modifica.
- **Claude Code** (`claude_local`, runner legacy, `engine: cli`): sesión OAuth de slayerkine, sin API key, `maxConcurrentRuns: 1`, cwd `workspaces/claude`. El engine ACP empaquetado no resuelve en una instalación desde código.
- Codex: no conectado.

## Nota de prueba

Esto es una nota de prueba agregada por la orquestación kc/prueba-orquestacion.

## Segunda nota de prueba

Esto es la segunda línea de prueba agregada por la orquestación kc/prueba-aprobacion.
