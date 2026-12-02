'use strict'

/**
 * Address policy shared by the in-process guard and the child-process guard.
 * This module is dependency-free CommonJS so a bare `node --require` child can
 * load it without resolving any package.
 */

const LOOPBACK_V4 = /^127(?:\.\d{1,3}){3}$/
const LOOPBACK_V6 = /^(?:::1|0:0:0:0:0:0:0:1|::ffff:127(?:\.\d{1,3}){3})$/

/** Normalize a hostname: lower case, no brackets, no trailing dot, no :port. */
function normalizeHost(value) {
  if (value === undefined || value === null) return ''
  let host = String(value).trim().toLowerCase()
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1)
  host = host.replace(/\.$/, '')
  // A bare host may carry one :port (IPv6 literals keep several colons).
  if ((host.match(/:/g) || []).length === 1) {
    const colon = host.lastIndexOf(':')
    const port = host.slice(colon + 1)
    if (/^\d+$/.test(port)) host = host.slice(0, colon)
  }
  return host
}

/** Normalize one allow-list entry; a leading dot or *. means the same suffix. */
function normalizeAllowEntry(value) {
  let host = normalizeHost(value)
  if (host.startsWith('*.')) host = host.slice(2)
  if (host.startsWith('.')) host = host.slice(1)
  return host
}

/** Whether the host is a loopback/local address that this machine owns. */
function isLoopback(host) {
  const normalized = normalizeHost(host)
  if (normalized === '') return true
  if (normalized === 'localhost' || normalized.endsWith('.localhost')) return true
  if (normalized === '0.0.0.0' || normalized === '::') return true
  return LOOPBACK_V4.test(normalized) || LOOPBACK_V6.test(normalized)
}

/**
 * Whether a destination is permitted while offline.
 * @param {string} host
 * @param {Iterable<string>} allowHosts
 */
function isHostAllowed(host, allowHosts = []) {
  const normalized = normalizeHost(host)
  if (normalized === '') return true
  if (isLoopback(normalized)) return true
  for (const entry of allowHosts) {
    const allowed = normalizeAllowEntry(entry)
    if (allowed === '') continue
    if (normalized === allowed || normalized.endsWith('.' + allowed)) return true
  }
  return false
}

/** Build the stable error every guard raises for a blocked destination. */
function blockedError(target) {
  const error = new Error(
    '[offline-mode] 禁止联网模式已阻止访问 ' + String(target || '网络') +
    '。本模式只允许调用大模型，工具与其子进程不得访问互联网。',
  )
  error.code = 'OFFLINE_MODE_BLOCKED'
  return error
}

/** Extract a URL from a fetch-like input without throwing on malformed values. */
function urlOf(input) {
  try {
    if (input instanceof URL) return input
    if (typeof input === 'string') return new URL(input)
    if (input && typeof input === 'object' && typeof input.url === 'string') return new URL(input.url)
  } catch {
    return undefined
  }
  return undefined
}

/** Target of one node:http(s) request call, or undefined when it is local/non-HTTP. */
function httpTarget(args, scheme) {
  const first = args[0]
  if (typeof first === 'string' || first instanceof URL) {
    const url = urlOf(first)
    if (url === undefined || (url.protocol !== 'http:' && url.protocol !== 'https:')) return undefined
    return { host: normalizeHost(url.hostname), display: url.protocol + '//' + url.host }
  }
  if (first && typeof first === 'object') {
    if (typeof first.socketPath === 'string' && first.socketPath.length > 0) return undefined
    if (typeof first.path === 'string' && /^(?:\\\\.\\pipe\\|[\/])/.test(first.path) && !first.hostname && !first.host) return undefined
    const host = normalizeHost(first.hostname || first.host || 'localhost')
    const protocol = first.protocol || scheme
    const port = first.port === undefined ? '' : ':' + first.port
    return { host, display: protocol + '//' + host + port }
  }
  return { host: 'localhost', display: scheme + '//localhost' }
}

/** Target of one node:net / node:tls connect call, or undefined for a local socket. */
function netTarget(args) {
  const first = args[0]
  if (first && typeof first === 'object') {
    if (typeof first.path === 'string' && first.path.length > 0) return undefined
    if (typeof first.socketPath === 'string' && first.socketPath.length > 0) return undefined
    const host = normalizeHost(first.host || first.hostname || 'localhost')
    const port = first.port === undefined ? '' : ':' + first.port
    return { host, display: 'tcp://' + host + port }
  }
  if (typeof first === 'string' && /^(?:\\\\.\\pipe\\|[\/])/.test(first)) return undefined
  const host = typeof args[1] === 'string' ? normalizeHost(args[1]) : 'localhost'
  const port = typeof first === 'number' || typeof first === 'string' ? ':' + first : ''
  return { host, display: 'tcp://' + host + port }
}

/**
 * Match an obvious network command at a command boundary.
 * The guard is intentionally conservative: it names a command only when it
 * looks like an executable invocation, so reading a file called curl.md does
 * not trip it.
 * @param {string} command
 * @returns {string | undefined} the matched command label
 */
function matchNetworkCommand(command) {
  if (typeof command !== 'string' || command.length === 0) return undefined
  const text = command.replace(/\r\n/g, '\n')
  const boundary = '(?:^|[;&|(\\n]\\s*)'
  const exe = '(?:[A-Za-z]:[\\\\/][^;&|\\n]*[\\\\/])?'
  const direct = new RegExp(
    boundary + exe +
    '("?)(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|Test-NetConnection|Resolve-DnsName|ssh|scp|sftp|ftp|telnet|ncat|nmap)(?:\\.exe)?\\b',
    'i',
  )
  const hit = direct.exec(text)
  if (hit) return hit[2]
  const patterns = [
    ['git', /(?:^|[;&|(\n]\s*)git\s+(?:clone|fetch|pull|push|ls-remote|submodule\s+update)\b/i],
    ['npm', /(?:^|[;&|(\n]\s*)(?:npm|pnpm|yarn|bun)\s+(?:install|i|add|update|upgrade|publish|create|dlx)\b/i],
    ['pip', /(?:^|[;&|(\n]\s*)(?:pip|pip3|uv)\s+(?:install|download|sync|add)\b/i],
    ['docker', /(?:^|[;&|(\n]\s*)docker\s+(?:pull|push|login)\b/i],
    ['cloud', /(?:^|[;&|(\n]\s*)(?:gh|az|aws|gcloud|kubectl|helm)\s+\S+/i],
    ['node-eval', /(?:^|[;&|(\n]\s*)node\s+(?:-e|--eval)\s+.*(?:fetch|https?:|net\.|dns\.)/i],
    ['python-eval', /(?:^|[;&|(\n]\s*)python[\d.]*\s+-c\s+.*(?:requests|urllib|socket|http\.client)/i],
    ['start-url', /(?:^|[;&|(\n]\s*)(?:start|Start-Process|explorer)(?:\.exe)?\s+.*https?:\/\//i],
  ]
  for (const [label, re] of patterns) if (re.test(text)) return label
  return undefined
}

module.exports = {
  normalizeHost,
  normalizeAllowEntry,
  isLoopback,
  isHostAllowed,
  blockedError,
  urlOf,
  httpTarget,
  netTarget,
  matchNetworkCommand,
}
