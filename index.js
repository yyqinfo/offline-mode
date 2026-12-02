/**
 * offline-mode — the "禁止联网模式" Agent preset's enforcement half.
 *
 * The preset mounts only local tools. This plugin adds three layers:
 *
 * 1. Visibility: global tools whose names belong to a network-capable family
 *    (MCP, web, browser, terminal, subagent, workflow, schedule, …) are hidden
 *    from this preset's agents through a scoped restriction.
 * 2. Execution: a monotonic guard refuses those tools even if a call is made
 *    by name, and a pre-execute screen refuses obvious network shell commands.
 * 3. Egress: inside every tool execution the plugin opens an AsyncLocalStorage
 *    offline scope. A process-wide fetch/http/https/net/tls guard consults that
 *    scope, and every child process spawned from it receives a dead proxy plus
 *    a Node `--require` guard. The model call itself runs outside a tool
 *    execution, so it keeps working.
 *
 * A preset-scoped listener only receives that preset's tool calls, so other
 * sessions in the same process keep their network access.
 *
 * This is a process-level guard, not an OS firewall. See README.md.
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import { fileURLToPath } from 'node:url'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'
import dns from 'node:dns'
import policy from './lib/policy.cjs'

export const name = 'offline-mode'
export const inject = ['tools', 'subprocess']

const STATE_KEY = Symbol.for('dsh.offline-mode.state')
const SUBPROCESS_KEY = Symbol.for('dsh.offline-mode.subprocess')
const GUARD_PATH = fileURLToPath(new URL('./lib/guard-child.cjs', import.meta.url)).replaceAll('\\', '/')
const DEAD_PROXY = 'http://127.0.0.1:9'

const DEFAULT_DENY_PATTERNS = [
  /^mcp__/i,
  /^web_/i,
  /^browser_/i,
  /^fetch$/i,
  /^search$/i,
  /^http_/i,
  /^download/i,
  /^remote_/i,
  /^ssh/i,
  /^scp$/i,
  /^cloud_/i,
  /^mail_/i,
  /^github_/i,
  /^terminal_/i,
  /^subagent/i,
  /^workflow/i,
  /^ralph$/i,
  /^agent_/i,
  /^computer/i,
  /^cua_/i,
  /^forge_/i,
  /^dsh_docs$/i,
  /^dsh_plugin/i,
  /^chat_import/i,
  /^schedule_/i,
  /^plugin_/i,
  /^run_code$/i,
  /^send_message$/i,
]

const DEFAULT_SHELL_TOOLS = ['bash', 'pwsh', 'shell', 'run_command']

/** Process-wide state shared by every preset instance (one apply per session). */
const state = globalThis[STATE_KEY] ??= {
  als: new AsyncLocalStorage(),
  refs: 0,
  allow: new Set(),
  installed: false,
  restore: [],
  logged: false,
}

function isOffline() {
  return state.als.getStore()?.offline === true
}

function patch(target, key, factory) {
  const original = target[key]
  if (typeof original !== 'function') return
  const wrapped = factory(original)
  target[key] = wrapped
  state.restore.push(() => {
    if (target[key] === wrapped) target[key] = original
  })
}

function guardHttpCall(args, scheme) {
  if (!isOffline()) return
  const target = policy.httpTarget(args, scheme)
  if (target !== undefined && !policy.isHostAllowed(target.host, state.allow)) {
    throw policy.blockedError(target.display)
  }
}

function guardNetCall(args) {
  if (!isOffline()) return
  const target = policy.netTarget(args)
  if (target !== undefined && !policy.isHostAllowed(target.host, state.allow)) {
    throw policy.blockedError(target.display)
  }
}

function dnsBlockReason(hostname) {
  if (!isOffline()) return undefined
  if (policy.isHostAllowed(hostname, state.allow)) return undefined
  return policy.blockedError(String(hostname))
}

function installDnsGuard() {
  const lookup = dns.lookup
  if (typeof lookup === 'function') {
    const guardedLookup = function guardedLookup(hostname, options, callback) {
      const blocked = dnsBlockReason(hostname)
      if (blocked !== undefined) {
        const cb = typeof options === 'function' ? options : callback
        if (typeof cb === 'function') {
          process.nextTick(() => cb(blocked))
          return undefined
        }
        throw blocked
      }
      return lookup.apply(this, arguments)
    }
    dns.lookup = guardedLookup
    state.restore.push(() => {
      if (dns.lookup === guardedLookup) dns.lookup = lookup
    })
  }
  const promises = dns.promises
  if (promises && typeof promises.lookup === 'function') {
    const lookupPromise = promises.lookup
    const guardedLookupPromise = function guardedLookupPromise(hostname, options) {
      const blocked = dnsBlockReason(hostname)
      if (blocked !== undefined) return Promise.reject(blocked)
      return lookupPromise.call(this, hostname, options)
    }
    promises.lookup = guardedLookupPromise
    state.restore.push(() => {
      if (promises.lookup === guardedLookupPromise) promises.lookup = lookupPromise
    })
  }
  for (const name of ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt']) {
    const original = dns[name]
    if (typeof original !== 'function') continue
    const guarded = function guardedResolve(hostname, ...rest) {
      const blocked = dnsBlockReason(hostname)
      if (blocked !== undefined) {
        const callback = rest.find(value => typeof value === 'function')
        if (typeof callback === 'function') {
          process.nextTick(() => callback(blocked))
          return undefined
        }
        throw blocked
      }
      return original.call(this, hostname, ...rest)
    }
    dns[name] = guarded
    state.restore.push(() => {
      if (dns[name] === guarded) dns[name] = original
    })
  }
  if (promises) {
    for (const name of ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt']) {
      const original = promises[name]
      if (typeof original !== 'function') continue
      const guarded = function guardedResolvePromise(hostname, ...rest) {
        const blocked = dnsBlockReason(hostname)
        if (blocked !== undefined) return Promise.reject(blocked)
        return original.call(this, hostname, ...rest)
      }
      promises[name] = guarded
      state.restore.push(() => {
        if (promises[name] === guarded) promises[name] = original
      })
    }
  }
}

function fetchBlockReason(input) {
  if (!isOffline()) return undefined
  const url = policy.urlOf(input)
  if (url && (url.protocol === 'http:' || url.protocol === 'https:')) {
    if (!policy.isHostAllowed(url.hostname, state.allow)) {
      return policy.blockedError(url.protocol + '//' + url.host)
    }
  }
  return undefined
}

function installGlobalGuard() {
  if (state.installed) return
  state.installed = true

  patch(globalThis, 'fetch', original => function guardedFetch(input, init) {
    const blocked = fetchBlockReason(input)
    if (blocked !== undefined) return Promise.reject(blocked)
    return original.call(this, input, init)
  })
  patch(http, 'request', original => function guardedRequest(...args) {
    guardHttpCall(args, 'http:')
    return original.apply(this, args)
  })
  patch(http, 'get', original => function guardedGet(...args) {
    guardHttpCall(args, 'http:')
    return original.apply(this, args)
  })
  patch(https, 'request', original => function guardedRequest(...args) {
    guardHttpCall(args, 'https:')
    return original.apply(this, args)
  })
  patch(https, 'get', original => function guardedGet(...args) {
    guardHttpCall(args, 'https:')
    return original.apply(this, args)
  })
  patch(net, 'connect', original => function guardedConnect(...args) {
    guardNetCall(args)
    return original.apply(this, args)
  })
  patch(net, 'createConnection', original => function guardedConnection(...args) {
    guardNetCall(args)
    return original.apply(this, args)
  })
  patch(tls, 'connect', original => function guardedTlsConnect(...args) {
    guardNetCall(args)
    return original.apply(this, args)
  })

  installDnsGuard()

  const WebSocketClass = globalThis.WebSocket
  if (typeof WebSocketClass === 'function') {
    const GuardedWebSocket = class extends WebSocketClass {
      constructor(url, protocols) {
        const parsed = policy.urlOf(String(url))
        if (isOffline() && parsed && (parsed.protocol === 'ws:' || parsed.protocol === 'wss:')) {
          if (!policy.isHostAllowed(parsed.hostname, state.allow)) {
            throw policy.blockedError(parsed.protocol + '//' + parsed.host)
          }
        }
        super(url, protocols)
      }
    }
    globalThis.WebSocket = GuardedWebSocket
    state.restore.push(() => {
      if (globalThis.WebSocket === GuardedWebSocket) globalThis.WebSocket = WebSocketClass
    })
  }
}

function uninstallGlobalGuard() {
  for (const restore of state.restore.splice(0).reverse()) restore()
  state.installed = false
}

function offlineEnv(base = {}) {
  const env = { ...base }
  for (const key of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) {
    env[key] = DEAD_PROXY
  }
  const noProxy = ['localhost', '127.0.0.1', '::1', ...state.allow].join(',')
  for (const key of ['NO_PROXY', 'no_proxy']) env[key] = noProxy
  env.NODE_USE_ENV_PROXY = '1'
  env.DSH_OFFLINE_MODE = '1'
  env.DSH_OFFLINE_ALLOW_HOSTS = [...state.allow].join(',')
  const requireArg = '--require "' + GUARD_PATH + '"'
  env.NODE_OPTIONS = typeof base.NODE_OPTIONS === 'string' && base.NODE_OPTIONS.trim().length > 0
    ? base.NODE_OPTIONS + ' ' + requireArg
    : requireArg
  return env
}

function withOfflineSpec(spec) {
  return { ...spec, env: offlineEnv(spec && spec.env ? spec.env : {}) }
}

function installSubprocessGuard(subprocess) {
  if (!subprocess || subprocess[SUBPROCESS_KEY]) return
  const record = {
    spawn: subprocess.spawn,
    spawnTerminal: subprocess.spawnTerminal,
  }
  if (typeof record.spawn === 'function') {
    const original = record.spawn
    subprocess.spawn = function guardedSpawn(spec) {
      return original.call(this, isOffline() ? withOfflineSpec(spec) : spec)
    }
  }
  if (typeof record.spawnTerminal === 'function') {
    const original = record.spawnTerminal
    subprocess.spawnTerminal = function guardedSpawnTerminal(spec) {
      return original.call(this, isOffline() ? withOfflineSpec(spec) : spec)
    }
  }
  subprocess[SUBPROCESS_KEY] = record
}

function uninstallSubprocessGuard(subprocess) {
  const record = subprocess && subprocess[SUBPROCESS_KEY]
  if (!record) return
  if (typeof record.spawn === 'function') subprocess.spawn = record.spawn
  if (typeof record.spawnTerminal === 'function') subprocess.spawnTerminal = record.spawnTerminal
  delete subprocess[SUBPROCESS_KEY]
}

function acquire(allowHosts, subprocess) {
  for (const host of allowHosts) state.allow.add(host)
  if (state.refs === 0) installGlobalGuard()
  state.refs += 1
  installSubprocessGuard(subprocess)
  let released = false
  return () => {
    if (released) return
    released = true
    state.refs -= 1
    if (state.refs <= 0) {
      state.refs = 0
      uninstallSubprocessGuard(subprocess)
      uninstallGlobalGuard()
      state.allow.clear()
    }
  }
}

function listOf(value) {
  if (Array.isArray(value)) return value.filter(item => typeof item === 'string' && item.trim().length > 0).map(item => item.trim())
  if (typeof value === 'string' && value.trim().length > 0) return value.split(',').map(item => item.trim()).filter(Boolean)
  return []
}

function normalizeConfig(config = {}) {
  const allowTools = new Set(listOf(config.allowTools))
  const denyTools = new Set(listOf(config.denyTools))
  const shellTools = new Set([...DEFAULT_SHELL_TOOLS, ...listOf(config.shellTools)])
  const patterns = [...DEFAULT_DENY_PATTERNS]
  for (const source of listOf(config.denyPatterns)) {
    try {
      patterns.push(new RegExp(source, 'i'))
    } catch {
      // Ignore an invalid operator-supplied pattern; the default set still applies.
    }
  }
  return {
    allowHosts: listOf(config.allowHosts),
    allowTools,
    denyTools,
    shellTools,
    patterns,
    blockShellNetworkCommands: config.blockShellNetworkCommands !== false,
  }
}

function isDenied(toolName, cfg) {
  if (cfg.allowTools.has(toolName)) return false
  if (cfg.denyTools.has(toolName)) return true
  return cfg.patterns.some(pattern => pattern.test(toolName))
}

function toolReason(toolName) {
  return '[offline-mode] 禁止联网模式：工具 "' + toolName +
    '" 可能访问互联网，已拒绝执行。本模式只允许调用大模型与本地操作；需要联网时请切换到标准模式。'
}

function extractCommand(args) {
  if (!args || typeof args !== 'object') return ''
  for (const key of ['command', 'cmd', 'input', 'text', 'script']) {
    if (typeof args[key] === 'string') return args[key]
  }
  return ''
}

function maskGlobalTools(ctx, cfg) {
  let restriction
  let maskedKey
  let applying = false
  return () => {
    if (applying) return
    applying = true
    try {
      const names = []
      for (const definition of ctx.tools.definitions()) {
        if (definition.name === 'run_code') continue
        if (isDenied(definition.name, cfg)) names.push(definition.name)
      }
      names.sort()
      const key = names.join('\n')
      if (key === maskedKey) return
      maskedKey = key
      let next
      try {
        next = names.length === 0 ? undefined : ctx.tools.restrict({ deny: names })
      } catch {
        // A name disappeared between reading and restricting; tools/change retries.
        maskedKey = undefined
        return
      }
      const previous = restriction
      restriction = next
      previous?.()
    } finally {
      applying = false
    }
  }
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx - preset-scoped context
 * @param {{ allowHosts?: string[], allowTools?: string[], denyTools?: string[], denyPatterns?: string[], shellTools?: string[], blockShellNetworkCommands?: boolean }} [config]
 */
export function apply(ctx, config = {}) {
  const cfg = normalizeConfig(config)
  const release = acquire(cfg.allowHosts, ctx.subprocess)

  ctx.tools.guard(execution => isDenied(execution.name, cfg) ? toolReason(execution.name) : undefined)

  ctx.on('tools/pre-execute', async (execution, next) => {
    if (cfg.blockShellNetworkCommands && cfg.shellTools.has(execution.name)) {
      const command = extractCommand(execution.arguments)
      const match = policy.matchNetworkCommand(command)
      if (match !== undefined) {
        return {
          kind: 'deny',
          reason: '[offline-mode] 禁止联网模式：检测到联网命令 "' + match +
            '"，已拒绝执行。本模式只允许本地命令；需要联网时请切换到标准模式。',
        }
      }
    }
    return next()
  })

  ctx.on('tools/execute', (_execution, next) => state.als.run({ offline: true }, () => next()))

  const mask = maskGlobalTools(ctx, cfg)
  ctx.on('tools/change', mask)
  mask()

  ctx.effect(() => () => release(), 'offline-mode')
  if (!state.logged) {
    state.logged = true
    console.log(
      '[offline-mode] 禁止联网模式已启用：除模型调用外，工具及其子进程的互联网访问将被阻止' +
      (cfg.allowHosts.length > 0 ? '（放行：' + cfg.allowHosts.join(', ') + '）' : '（仅允许本机回环地址）'),
    )
  }
}
