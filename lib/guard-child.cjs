'use strict'

/**
 * Child-process network guard for "禁止联网模式".
 *
 * The parent injects this file through NODE_OPTIONS for every Node child it
 * spawns from an offline tool call. It blocks HTTP(S), raw TCP/TLS, DNS and
 * fetch destinations that are not loopback or explicitly allow-listed.
 *
 * This is a cooperative in-process guard, not an OS firewall. A child that
 * replaces these APIs, spawns a different runtime, or uses a native network
 * library outside them is outside its reach; the parent's proxy environment and
 * command screening cover the common non-Node tools.
 */

const policy = require('./policy.cjs')

if (!globalThis.__dshOfflineChildGuard) {
  globalThis.__dshOfflineChildGuard = true

  const allowHosts = String(process.env.DSH_OFFLINE_ALLOW_HOSTS || '')
    .split(',')
    .map(value => value.trim())
    .filter(Boolean)

  const assertHost = (host, display) => {
    if (!policy.isHostAllowed(host, allowHosts)) throw policy.blockedError(display)
  }

  const guardHttp = (mod, scheme) => {
    for (const name of ['request', 'get']) {
      const original = mod[name]
      if (typeof original !== 'function') continue
      mod[name] = function guardedHttp(...args) {
        const target = policy.httpTarget(args, scheme)
        if (target) assertHost(target.host, target.display)
        return original.apply(this, args)
      }
    }
  }

  const guardNet = mod => {
    for (const name of ['connect', 'createConnection']) {
      const original = mod[name]
      if (typeof original !== 'function') continue
      mod[name] = function guardedConnect(...args) {
        const target = policy.netTarget(args)
        if (target) assertHost(target.host, target.display)
        return original.apply(this, args)
      }
    }
  }

  const guardDns = () => {
    const dns = require('node:dns')
    const lookup = dns.lookup
    dns.lookup = function guardedLookup(hostname, options, callback) {
      const cb = typeof options === 'function' ? options : callback
      if (!policy.isHostAllowed(hostname, allowHosts)) {
        const error = policy.blockedError(String(hostname))
        if (typeof cb === 'function') {
          process.nextTick(() => cb(error))
          return undefined
        }
        throw error
      }
      return lookup.apply(this, arguments)
    }
    const promises = dns.promises
    if (promises && typeof promises.lookup === 'function') {
      const lookupPromise = promises.lookup
      promises.lookup = function guardedLookupPromise(hostname, options) {
        if (!policy.isHostAllowed(hostname, allowHosts)) return Promise.reject(policy.blockedError(String(hostname)))
        return lookupPromise.call(this, hostname, options)
      }
    }
    for (const name of ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt']) {
      const original = dns[name]
      if (typeof original !== 'function') continue
      dns[name] = function guardedResolve(hostname, ...rest) {
        if (!policy.isHostAllowed(hostname, allowHosts)) {
          const error = policy.blockedError(String(hostname))
          const callback = rest.find(value => typeof value === 'function')
          if (callback) {
            process.nextTick(() => callback(error))
            return
          }
          throw error
        }
        return original.call(this, hostname, ...rest)
      }
    }
  }

  const guardFetch = () => {
    if (typeof globalThis.fetch !== 'function') return
    const original = globalThis.fetch
    globalThis.fetch = function guardedFetch(input, init) {
      const url = policy.urlOf(input)
      if (url && (url.protocol === 'http:' || url.protocol === 'https:')) {
        if (!policy.isHostAllowed(url.hostname, allowHosts)) {
          return Promise.reject(policy.blockedError(url.protocol + '//' + url.host))
        }
      }
      return original.call(this, input, init)
    }
  }

  const guardWebSocket = () => {
    const Original = globalThis.WebSocket
    if (typeof Original !== 'function') return
    const Guarded = class extends Original {
      constructor(url, protocols) {
        const parsed = policy.urlOf(String(url))
        if (parsed && (parsed.protocol === 'ws:' || parsed.protocol === 'wss:')) {
          assertHost(parsed.hostname, parsed.protocol + '//' + parsed.host)
        }
        super(url, protocols)
      }
    }
    globalThis.WebSocket = Guarded
  }

  guardHttp(require('node:http'), 'http:')
  guardHttp(require('node:https'), 'https:')
  guardNet(require('node:net'))
  guardNet(require('node:tls'))
  guardDns()
  guardFetch()
  guardWebSocket()
}
