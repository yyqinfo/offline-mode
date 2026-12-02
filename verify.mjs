#!/usr/bin/env node
/**
 * Verify that the offline bundle is installed and its preset composes the
 * intended tool rows. Read-only: runs dsh --dump-config, changes no files.
 *
 * Usage: node verify.mjs [--profile web]
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const index = args.indexOf('--profile')
const profile = index >= 0 && args[index + 1] ? args[index + 1] : 'web'
const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
const profileDir = path.join(home, 'profiles', profile)
const packagePath = path.join(profileDir, 'package.json')
const failures = []

if (!fs.existsSync(packagePath)) {
  console.error('找不到 profile：' + packagePath)
  process.exit(2)
}

const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf8'))
const name = '@local/offline-mode'
if (!pkg.dependencies?.[name]) failures.push('package.json 缺少依赖 ' + name)
if (!pkg.dsh?.profile?.bundles?.includes(name)) failures.push('package.json 的 dsh.profile.bundles 未启用 ' + name)
if (!fs.existsSync(path.join(profileDir, 'node_modules', '@local', 'offline-mode'))) {
  failures.push('缺少 node_modules/@local/offline-mode junction')
}

let output = ''
try {
  const dshArgs = ['--profile', profile, '--dump-config']
  if (process.platform === 'win32') {
    const line = ['dsh', ...dshArgs].join(' ')
    output = execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', line], {
      cwd: home,
      encoding: 'utf8',
      timeout: 120000,
      windowsHide: true,
    })
  } else {
    output = execFileSync('dsh', dshArgs, {
      cwd: home,
      encoding: 'utf8',
      timeout: 120000,
    })
  }
} catch (error) {
  failures.push('dsh --dump-config 失败：' + (error.stderr || error.message))
}

const lines = output.split(/\r?\n/)
const start = lines.findIndex(line => /^\s*- id: preset-offline\s*$/.test(line))
if (start < 0) {
  failures.push('组合结果里没有 preset-offline（bundle 未生效或 dsh 未重启）')
} else {
  let end = lines.length
  for (let i = start + 1; i < lines.length; i++) {
    if (/^\s*- id: preset-/.test(lines[i])) { end = i; break }
  }
  const block = lines.slice(start, end).join('\n')
  for (const forbidden of ['tool-web', 'delegation', 'tool-schedule', 'tool-plugin-manager', 'tool-plugin-market']) {
    if (block.includes(forbidden)) failures.push('offline preset 意外包含 ' + forbidden)
  }
  if (!block.includes("name: '@local/offline-mode'")) failures.push('offline preset 缺少 @local/offline-mode 行')
  if (!block.includes('id: offline')) failures.push('offline preset 缺少 id: offline')
}

if (failures.length > 0) {
  console.error('FAIL')
  for (const failure of failures) console.error(' - ' + failure)
  process.exit(1)
}
console.log('PASS：禁止联网模式已安装，预设组合正确。重启 DSH 后新建会话选择「禁止联网模式」即可。')