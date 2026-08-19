# opencode-ssh-guard

A safety plugin for [opencode](https://opencode.ai) that protects remote devices — Linux/SSH servers and MikroTik routers — from accidental state-changing commands executed by the AI agent.

Read-only commands (configuration inspection and data fetching) always pass through **without any blocking**: `/ip address print`, `/export`, `ls`, `cat`, `ps`, `docker ps`, `git status`, `systemctl status`, `free`, `df`, `curl -s`, and so on. Only commands that **modify state** on the device are intercepted and require explicit user approval.

## How it works

- Hooks into the `tool.execute.before` event for the `mikrotik-ssh-mcp_execute` and `ssh-mcp-server_execute-command` tools.
- Classifies every command:
  - **safe by default** — read-only commands pass through untouched;
  - **sensitive** when it matches a mutation blacklist:
    - MikroTik: action verbs (`add`, `set`, `remove`, `enable`, `disable`, `reboot`, `shutdown`, `reset`, `clear`, `backup save`, `tool fetch`, `email send`, `certificate sign`, ...);
    - Linux: destructive/change commands (`rm`, `mv`, `chmod`, `systemctl start|stop|restart|enable`, `service ... start`, `iptables`, `ip addr add`, package managers `apt-get/dnf/yum/zypper/pacman/snap/flatpak`, `docker/podman run|exec|build|rm`, `kubectl apply|delete`, `helm upgrade`, `git push|checkout|merge`, `scp`, `rsync`, `tar -x`, `npm install`, `crontab -e`, `sudo bash/sh -c`, ...);
    - output redirection `>` (writes to files);
    - ambiguity is resolved in favor of safety for `python -c` / running `.py` scripts.
- Sensitive commands are **blocked** until the user confirms the exact command through a `question` prompt carrying a token `SSH-GUARD-xxxx`. After approval, the same command (normalized) is allowed for the rest of the session.
- Connections listed in `prod` are protected unconditionally — the guard cannot be turned off for them.

## Requirements

- opencode (any recent version with plugin support)
- A single self-contained TypeScript file. The `@opencode-ai/plugin` import is **type-only** (erased at build), the only runtime dependency is `node:fs`.

## Installation

### Option A — register via `opencode.json`

Put `ssh-guard.ts` anywhere (e.g. in this repository's checkout) and add it to `~/.config/opencode/opencode.json`:

```json
{
  "plugin": ["file:///absolute/path/to/ssh-guard.ts"]
}
```

### Option B — plugins folder

Copy `ssh-guard.ts` into the global plugins directory:

```
~/.config/opencode/plugins/ssh-guard.ts
```

After either option **restart opencode**. Verify the plugin loaded with the chat command `guard status`.

> Important: choose only one way to load the plugin — using both will load two instances of the guard.

## Configuration (optional)

The plugin reads `ssh-guard.json` from the **same directory** as the plugin file (if present):

```json
{
  "prod": ["mikrotik", "prod-server"]
}
```

- `prod` — connection names where the guard is **always ON** and cannot be disabled. Connection names:
  - `mikrotik` — for the `mikrotik-ssh-mcp_execute` tool;
  - the value of `connectionName` for `ssh-mcp-server_execute-command` (default connection is `default`).

Alternative: environment variable `SSH_GUARD_PROD="conn1,conn2"`.

See `ssh-guard.example.json`. The local `ssh-guard.json` is git-ignored so real production names are not committed accidentally.

## Chat commands

| Command | Effect |
| --- | --- |
| `guard status` | Show guard state (prod, all/specific connections) |
| `guard on` | Enable guard for all non-prod connections |
| `guard off` | Disable guard for this session (non-prod only) |
| `guard off <conn>` | Disable guard for a single connection |

Russian variants are supported: `guard статус`, `guard вкл/выкл`, `включить/отключить guard`, `включить/отключить подтверждения`.

## Approving a blocked command

When a state-changing command is blocked, confirm it in the prompt with words like `allow`, `yes`, `approve`, `confirm`, `ok`, `run`, `да`, `подтверждаю`, `ок`. Anything else keeps the command blocked.

## Development

The classification logic lives in two regexes:

- `MIKROTIK_MUTATOR` — MikroTik/RouterOS action verbs (word-boundary matched);
- `LINUX_MUTATOR` — Linux mutation patterns, matched at the subcommand level (e.g. `docker ps` is safe, `docker run` is not).

The `>` rule is applied separately in `classify()`. When extending the regexes, keep the default **safe** classification in mind: adding a too-broad pattern will start blocking read-only commands.

## License

[MIT](LICENSE)