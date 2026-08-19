import type { Plugin } from "@opencode-ai/plugin"
import { readFileSync } from "node:fs"

const EXECUTE_TOOLS = new Set(["mikrotik-ssh-mcp_execute", "ssh-mcp-server_execute-command"])

const MIKROTIK_CONN = "mikrotik"
const DEFAULT_CONN = "default"

const MIKROTIK_MUTATOR =
  /\b(add|set|remove|delete|enable|disable|reset|clear|move|copy|rename|restore|import|create|erase|cancel|disconnect|connect|stop|start|restart|reload|reboot|shutdown|upgrade|downgrade|update|save|password|sign|renew|release|assign|unassign|upload|download|write|generate|make|edit|send|call|flush)\b|\btool\s+fetch\b/i

const LINUX_MUTATOR =
  /\b(rm\b|rmdir|mv\b|cp\b|dd\b|mkfs|fdisk|parted|wipefs|shred|truncate|chmod|chown|chgrp|ln\b|touch|mknod|reboot|shutdown|poweroff|halt\b|init\b|kill\b|pkill|killall|systemctl\s+(start|stop|restart|reload|enable|disable|mask|unmask|daemon-reload|set-|reset-)|service\s+[a-z0-9_.-]+\s+(start|stop|restart|reload|enable|disable)|iptables|iptables-save|ip6tables|nft\b|ufw\b|ip\s+(link|addr|route|neigh|rule|tunnel|set)\s+(set|add|del|delete|change|replace|flush|up|down)|ifconfig\s+[a-z0-9]+\s+down|useradd|userdel|usermod|passwd|chpasswd|groupadd|groupdel|groupmod|apt-get\s+(install|remove|purge|autoremove|update|upgrade|dist-upgrade|download)|apt\s+(install|remove|purge|autoremove|update|upgrade|dist-upgrade)|dpkg\s+-[ir]|rpm\s+-[iUeF]|dnf\s+(install|remove|erase|upgrade|update|downgrade)|yum\s+(install|remove|erase|upgrade|update)|zypper\s+(install|remove|update|upgrade)|pacman\s+-[SRU]|snap\s+(install|remove|refresh|revert|switch)|flatpak\s+(install|uninstall|update|repair)|docker\s+(run|start|stop|restart|kill|rm|rmi|build|push|pull|create|commit|save|load|tag|untag|exec|cp|update|login|logout|network\s+(create|rm|connect|disconnect)|volume\s+(create|rm)|compose\s+(up|down|build|pull|push|rm|restart|stop|start))|podman\s+(run|start|stop|restart|kill|rm|rmi|build|push|pull|create|commit|save|load|tag|exec|cp|update|network\s+(create|rm)|volume\s+(create|rm)|compose\s+(up|down|build|rm|restart|stop|start))|kubectl\s+(apply|create|delete|edit|patch|replace|rollout|scale|exec|run|label|annotate|taint|cordon|uncordon|drain|cp|autoscale|expose|set\b|auth\s+reconcile|port-forward)|helm\s+(install|upgrade|uninstall|rollback|push|repo|create|delete|dependency)|scp\b|rsync|tar\s+-[xzcC]|gzip|gunzip|bzip2|xz\b|unzip|zip\b|7z\b|make\s+install|cmake|npm\s+(install|uninstall|publish|ci)|pnpm\s+(install|uninstall|publish|ci)|yarn\b|pip\s+(install|uninstall|download)|pip3\s+(install|uninstall|download)|conda\s+(install|remove|create|update|env\s+create|env\s+remove)|poetry\s+(install|add|remove|build|publish)|git\s+(commit|push|reset|clean|rm|checkout|merge|rebase|stash|submodule|cherry-pick|revert|switch|restore|tag\s+[a-zA-Z0-9])|sudo\s+(sh|bash|zsh|fish|dash|tcsh|ksh)\b|sudo\s+-i\b|tee\b|sed\s+-i|python\d?\s+(-[a-zA-Z]*c\b|[a-zA-Z0-9_./-]+\.py\b)|crontab\s+(-[a-zA-Z]*[er]\b|[a-zA-Z0-9_./][a-zA-Z0-9_./-]*|-(?=$|\s))|nmcli\s+(con|connection|dev|device|radio|general|networking)\s+(up|down|modify|add|delete|reload|off|on|set|remove|reapply|disconnect|connect|clone|import|export)|systemd-run|wget\b|curl\s+-[a-zA-Z]*[oO]\b)/i

const APPROVE_WORDS =
  /\b(allow|allowed|yes|approve|approved|confirm|confirmed|ok|accept|accepted|run|proceed|go ahead|да|разрешить|разрешаю|подтвердить|подтверждаю|ок)\b/i

type Pending = { id: string; command: string; tool: string }

const pending = new Map<string, Pending>()
const approved = new Set<string>()
const disabledConns = new Set<string>()
let disabledAll = false

function prodConns(): Set<string> {
  let names: string[] = []
  try {
    const cfg = JSON.parse(readFileSync(new URL("./ssh-guard.json", import.meta.url), "utf8")) as {
      prod?: string[]
    }
    if (Array.isArray(cfg.prod)) names = cfg.prod.map(String)
  } catch {}
  if (!names.length && process.env.SSH_GUARD_PROD) {
    names = process.env.SSH_GUARD_PROD.split(",").map((s) => s.trim()).filter(Boolean)
  }
  return new Set(names)
}
const prod = prodConns()

function isProd(conn: string): boolean {
  return prod.has(conn)
}

function connectionFor(tool: string, args: Record<string, unknown>): string {
  if (tool === "mikrotik-ssh-mcp_execute") return MIKROTIK_CONN
  const name = String(args.connectionName ?? "")
  return name.trim() ? name.trim() : DEFAULT_CONN
}

function guardDisabledFor(conn: string): boolean {
  if (isProd(conn)) return false
  return disabledAll || disabledConns.has(conn)
}

function norm(value: string): string {
  return value.replace(/\s+/g, " ").trim().toLowerCase()
}

function keyOf(tool: string, command: string): string {
  return `${tool}::${norm(command)}`
}

function classify(tool: string, command: string): "safe" | "sensitive" {
  const cmd = command.trim()
  if (!cmd) return "safe"

  const lower = cmd.toLowerCase()

  if (tool === "mikrotik-ssh-mcp_execute") {
    return MIKROTIK_MUTATOR.test(lower) ? "sensitive" : "safe"
  }

  if (LINUX_MUTATOR.test(lower)) return "sensitive"
  if (cmd.includes(">")) return "sensitive"
  return "safe"
}

const OFF_DIRECTIVES = [
  /guard\s+off\b/i,
  /guard\s+(?:выкл|отключ|выключ)\w*/i,
  /(?:отключ|выключ)\w*\s+guard\b/i,
  /(?:отключ|выключ)\w*\s+подтверждени\w*/i,
  /подтверждени\w*\s+(?:отключ|выкл|выключ)/i,
]

const ON_DIRECTIVES = [
  /guard\s+on\b/i,
  /guard\s+вкл\w*/i,
  /включ\w*\s+guard\b/i,
  /включ\w*\s+подтверждени\w*/i,
  /подтверждени\w*\s+вкл\w*/i,
]

const STATUS_DIRECTIVES = [/guard\s+(?:status|state|статус|состояние)/i]

function targetOf(text: string, directive: RegExp): string | undefined {
  const rest = text.replace(directive, "").replace(/^\s*(?:на|for|on)\s+/, "").trim()
  const m = rest.match(/([a-zA-Z0-9_.\-]+)$/)
  return m ? m[1].toLowerCase() : undefined
}

function guardStatus(): string {
  const prodList = [...prod].join(", ") || "none"
  const offList = [...disabledConns].join(", ") || "none"
  return `[ssh-guard] PROD (guard always ON): ${prodList} | All non-prod: ${disabledAll ? "OFF" : "ON"} | Disabled conns: ${offList}`
}

export const SshGuard: Plugin = async ({ client }) => {
  await client.app.log({
    body: {
      service: "ssh-guard",
      level: "info",
      message: `ssh-guard v2.2 initialized (prod: ${[...prod].join(", ") || "none"}, read-only commands pass through, guard blocks only state-changing commands)`,
    },
  })
  return {
    "chat.message": async (_input, output) => {
      const text = (output.parts ?? [])
        .filter((p) => p.type === "text")
        .map((p) => p.text)
        .join(" ")
        .trim()
      if (!text) return
      const lower = text.toLowerCase()
      const notes: string[] = []

      if (STATUS_DIRECTIVES.some((re) => re.test(lower))) {
        notes.push(guardStatus())
      }

      const off = OFF_DIRECTIVES.find((re) => re.test(lower))
      if (off) {
        const target = targetOf(lower, off)
        if (target) {
          if (isProd(target)) {
            notes.push(`[ssh-guard] REFUSED: connection "${target}" is PROD, guard stays ON`)
          } else {
            disabledConns.add(target)
            notes.push(`[ssh-guard] Guard DISABLED for connection "${target}" this session`)
          }
        } else {
          disabledAll = true
          notes.push(`[ssh-guard] Guard DISABLED this session for all non-prod connections (prod: ${[...prod].join(", ") || "none"})`)
        }
      }

      const on = ON_DIRECTIVES.find((re) => re.test(lower))
      if (on) {
        const target = targetOf(lower, on)
        if (target) {
          disabledConns.delete(target)
          notes.push(`[ssh-guard] Guard ENABLED for connection "${target}"`)
        } else {
          disabledAll = false
          disabledConns.clear()
          notes.push(`[ssh-guard] Guard ENABLED for all connections this session`)
        }
      }

      if (notes.length) {
        output.message.system = `${output.message.system ?? ""}\n${notes.join("\n")}`
      }
    },

    "tool.execute.before": async (input, output) => {
      if (!EXECUTE_TOOLS.has(input.tool)) return
      const args = (output.args ?? {}) as Record<string, unknown>
      const command = String(args.command ?? args.cmdString ?? "")
      if (!command.trim()) return

      const conn = connectionFor(input.tool, args)
      if (guardDisabledFor(conn)) return
      if (classify(input.tool, command) === "safe") return
      if (approved.has(keyOf(input.tool, command))) return

      const id = `SSH-GUARD-${Math.random().toString(36).slice(2, 10)}`
      pending.set(id, { id, command, tool: input.tool })

      throw new Error(
        `BLOCKED by ssh-guard: this command changes state on the remote device and requires explicit user approval.\n\n` +
          `Tool: ${input.tool}\n` +
          `Connection: ${conn}\n` +
          `Command: ${command}\n\n` +
          `Required flow (do NOT run the command yet):\n` +
          `1. Call the \`question\` tool to ask the user to confirm THIS EXACT command, e.g.:\n` +
          `   question({ questions: [{ question: "Run this command on the device: ${command} [${id}]", options: ["Allow", "Deny"] }] })\n` +
          `2. Only if the user chooses "Allow", call this tool again with the exact same command.\n` +
          `3. If the user chooses "Deny" or anything else, do NOT run the command.`,
      )
    },

    "tool.execute.after": async (input, output) => {
      if (input.tool !== "question") return
      const questions =
        ((input.args as { questions?: Array<{ question?: unknown }> } | undefined)?.questions ?? []) as Array<{
          question?: unknown
        }>
      const answers =
        ((output.metadata as { answers?: Array<string[]> } | undefined)?.answers ?? []) as Array<string[]>

      for (let i = 0; i < questions.length; i++) {
        const text = String(questions[i]?.question ?? "")
        const match = text.match(/SSH-GUARD-([a-z0-9]+)/i)
        if (!match) continue
        const id = match[0]
        const entry = pending.get(id)
        if (!entry) continue
        pending.delete(id)

        const answer = (answers[i] ?? []).join(" ").toLowerCase()
        if (APPROVE_WORDS.test(answer)) {
          approved.add(keyOf(entry.tool, entry.command))
        }
      }
    },
  }
}

export default SshGuard