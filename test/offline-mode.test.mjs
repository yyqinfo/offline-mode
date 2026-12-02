import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import net from 'node:net'
import dns from 'node:dns'
import { spawnSync, execFile } from 'node:child_process'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import policy from '../lib/policy.cjs'
import { apply } from '../index.js'

const here = dirname(fileURLToPath(import.meta.url))
const guardPath = join(here, '..', 'lib', 'guard-child.cjs')

function makeCtx(globals = ['read', 'write', 'web_fetch', 'mcp__demo__call', 'terminal_send', 'run_code']) {
  const listeners = new Map()
  const disposers = []
  let restriction
  const add = (event, listener) => {
    if (!listeners.has(event)) listeners.set(event, [])
    listeners.get(event).push(listener)
    const dispose = () => {
      const list = listeners.get(event)
      const index = list.indexOf(listener)
      if (index >= 0) list.splice(index, 1)
    }
    disposers.push(dispose)
    return dispose
  }
  const subprocess = {
    calls: [],
    spawn(spec) { this.calls.push(spec); return spec },
    spawnTerminal(spec) { this.calls.push(spec); return spec },
  }
  const ctx = {
    subprocess,
    tools: {
      definitions: () => globals.map(name => ({ name })),
      guard: listener => add('guard', listener),
      restrict: filter => {
        restriction = filter
        const dispose = () => { restriction = undefined }
        disposers.push(dispose)
        return dispose
      },
    },
    on: add,
    effect: effect => {
      const dispose = effect()
      disposers.push(dispose)
      return dispose
    },
  }
  return { ctx, listeners, disposers, subprocess, restriction: () => restriction }
}

function cleanup(harness) {
  for (const dispose of harness.disposers.splice(0).reverse()) {
    try { dispose() } catch {}
  }
}

test('host policy allows loopback and configured suffixes', () => {
  assert.equal(policy.isHostAllowed('localhost', []), true)
  assert.equal(policy.isHostAllowed('127.0.0.1', []), true)
  assert.equal(policy.isHostAllowed('[::1]', []), true)
  assert.equal(policy.isHostAllowed('example.com', []), false)
  assert.equal(policy.isHostAllowed('api.example.com', ['example.com']), true)
  assert.equal(policy.isHostAllowed('example.com.evil.test', ['example.com']), false)
  assert.equal(policy.isHostAllowed('api.deepseek.com', ['*.deepseek.com']), true)
})

test('network command screening is conservative', () => {
  assert.equal(policy.matchNetworkCommand('curl https://example.com'), 'curl')
  assert.equal(policy.matchNetworkCommand('Get-Content curl.md'), undefined)
  assert.equal(policy.matchNetworkCommand('git clone https://example.com/x.git'), 'git')
  assert.equal(policy.matchNetworkCommand('git status'), undefined)
  assert.equal(policy.matchNetworkCommand('npm install left-pad'), 'npm')
  assert.equal(policy.matchNetworkCommand('npm test'), undefined)
  assert.equal(policy.matchNetworkCommand('node --version'), undefined)
  assert.equal(policy.matchNetworkCommand('node -e "fetch(\'https://example.com\')"'), 'node-eval')
  assert.equal(policy.matchNetworkCommand('Write-Output ok'), undefined)
})

test('in-process guard blocks egress only inside a tool execution', async t => {
  const originalFetch = globalThis.fetch
  const server = http.createServer((_req, res) => res.end('ok'))
  t.after(() => { server.closeAllConnections(); server.close() })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port

  const harness = makeCtx()
  apply(harness.ctx, { allowHosts: [] })
  const execute = harness.listeners.get('tools/execute')[0]

  await execute({ name: 'read' }, async () => {
    await assert.rejects(globalThis.fetch('https://example.com'), error => error.code === 'OFFLINE_MODE_BLOCKED')
    assert.throws(() => http.get('http://example.com'), error => error.code === 'OFFLINE_MODE_BLOCKED')
    assert.throws(() => net.connect({ host: 'example.com', port: 80 }), error => error.code === 'OFFLINE_MODE_BLOCKED')
    await assert.rejects(dns.promises.lookup('example.com'), error => error.code === 'OFFLINE_MODE_BLOCKED')
    const response = await globalThis.fetch('http://127.0.0.1:' + port + '/')
    assert.equal(await response.text(), 'ok')
  })

  const response = await globalThis.fetch('http://127.0.0.1:' + port + '/')
  assert.equal(await response.text(), 'ok')

  cleanup(harness)
  server.closeAllConnections()
  await new Promise(resolve => server.close(resolve))
  assert.equal(globalThis.fetch, originalFetch)
})

test('subprocess environment is rewritten only inside a tool execution', () => {
  const harness = makeCtx()
  apply(harness.ctx, { allowHosts: ['api.example.com'] })
  const execute = harness.listeners.get('tools/execute')[0]

  const outside = harness.subprocess.spawn({ command: 'node', env: { KEEP: '1' } })
  assert.equal(outside.env.KEEP, '1')
  assert.equal(outside.env.HTTP_PROXY, undefined)

  let inside
  execute({ name: 'pwsh' }, () => {
    inside = harness.subprocess.spawn({ command: 'node', env: { KEEP: '1', NODE_OPTIONS: '--no-warnings' } })
    return Promise.resolve()
  })

  assert.equal(inside.env.KEEP, '1')
  assert.equal(inside.env.HTTP_PROXY, 'http://127.0.0.1:9')
  assert.equal(inside.env.HTTPS_PROXY, 'http://127.0.0.1:9')
  assert.match(inside.env.NO_PROXY, /127\.0\.0\.1/)
  assert.equal(inside.env.DSH_OFFLINE_ALLOW_HOSTS, 'api.example.com')
  assert.match(inside.env.NODE_OPTIONS, /--no-warnings/)
  assert.match(inside.env.NODE_OPTIONS, /guard-child\.cjs/)

  cleanup(harness)
})

test('guard, pre-execute screen and visibility mask agree', async () => {
  const harness = makeCtx()
  apply(harness.ctx, { allowHosts: [] })

  const guard = harness.listeners.get('guard')[0]
  assert.equal(typeof guard({ name: 'web_fetch' }), 'string')
  assert.equal(guard({ name: 'read' }), undefined)

  const pre = harness.listeners.get('tools/pre-execute')[0]
  const next = async () => ({ kind: 'allow' })
  const blocked = await pre({ name: 'pwsh', arguments: { command: 'curl https://example.com' } }, next)
  assert.equal(blocked.kind, 'deny')
  const allowed = await pre({ name: 'pwsh', arguments: { command: 'node --version' } }, next)
  assert.equal(allowed.kind, 'allow')

  const deny = harness.restriction()?.deny ?? []
  assert.deepEqual(deny, ['mcp__demo__call', 'terminal_send', 'web_fetch'])
  assert.ok(!deny.includes('read'))
  assert.ok(!deny.includes('run_code'))

  cleanup(harness)
})

test('global guard is reference counted across preset instances', () => {
  const originalFetch = globalThis.fetch
  const first = makeCtx()
  const second = makeCtx()
  apply(first.ctx, {})
  const patched = globalThis.fetch
  apply(second.ctx, {})
  assert.equal(globalThis.fetch, patched)
  cleanup(first)
  assert.equal(globalThis.fetch, patched)
  cleanup(second)
  assert.equal(globalThis.fetch, originalFetch)
})

test('child guard blocks fetch and still permits loopback', async t => {
  const server = http.createServer((_req, res) => res.end('ok'))
  t.after(() => { server.closeAllConnections(); server.close() })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port

  const blocked = spawnSync(process.execPath, ['--require', guardPath, '-e', `
    fetch('https://example.com').then(() => process.exit(2)).catch(error => {
      console.log(error.code || error.message)
      process.exit(error.code === 'OFFLINE_MODE_BLOCKED' ? 0 : 3)
    })
  `], {
    encoding: 'utf8',
    timeout: 15000,
    env: {
      ...process.env,
      HTTP_PROXY: 'http://127.0.0.1:9',
      HTTPS_PROXY: 'http://127.0.0.1:9',
      NO_PROXY: 'localhost,127.0.0.1,::1',
      DSH_OFFLINE_ALLOW_HOSTS: '',
      NODE_USE_ENV_PROXY: '1',
    },
  })
  assert.equal(blocked.status, 0, blocked.stderr)
  assert.match(blocked.stdout, /OFFLINE_MODE_BLOCKED/)

  const local = await execFileAsync(process.execPath, ['--require', guardPath, '-e', `
    fetch('http://127.0.0.1:${port}/').then(response => response.text()).then(text => {
      console.log(text)
      process.exit(text === 'ok' ? 0 : 4)
    }).catch(error => { console.error(error); process.exit(1) })
  `], {
    encoding: 'utf8',
    timeout: 15000,
    env: {
      ...process.env,
      HTTP_PROXY: 'http://127.0.0.1:9',
      HTTPS_PROXY: 'http://127.0.0.1:9',
      NO_PROXY: 'localhost,127.0.0.1,::1',
      DSH_OFFLINE_ALLOW_HOSTS: '',
      NODE_USE_ENV_PROXY: '1',
    },
  })
  assert.equal(local.stdout.trim(), 'ok')

  server.closeAllConnections()
  await new Promise(resolve => server.close(resolve))
})
