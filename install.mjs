#!/usr/bin/env node
/**
 * Enable the 禁止联网模式 bundle in one DSH profile.
 *
 * Usage:
 *   node install.mjs [--profile web] [--plugin <dir>] [--dry-run]
 *
 * The script only touches the profile's package.json (with a timestamped
 * backup) and the @local junction. It never edits cordis.patch.yml, never
 * stops a running DSH, and prints the restart instruction at the end.
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)

function option(name, fallback) {
  const index = args.indexOf(name)
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback
}

const profile = option('--profile', 'web')
const pluginDir = path.resolve(option('--plugin', here))
const dryRun = args.includes('--dry-run')
const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
const profileDir = path.join(home, 'profiles', profile)
const packagePath = path.join(profileDir, 'package.json')

if (!fs.existsSync(packagePath)) {
  console.error('找不到 profile：' + packagePath)
  process.exit(1)
}

const raw = fs.readFileSync(packagePath, 'utf8')
const pkg = JSON.parse(raw)
pkg.dependencies ??= {}
pkg.dsh ??= {}
pkg.dsh.profile ??= {}
pkg.dsh.profile.bundles ??= []

const dependency = 'link:' + pluginDir.replaceAll('\\', '/')
const name = '@local/offline-mode'
const alreadyEnabled = pkg.dependencies[name] === dependency && pkg.dsh.profile.bundles.includes(name)
let changed = false

if (pkg.dependencies[name] !== dependency) {
  pkg.dependencies[name] = dependency
  changed = true
}
if (!pkg.dsh.profile.bundles.includes(name)) {
  pkg.dsh.profile.bundles.push(name)
  changed = true
}

const localDir = path.join(profileDir, 'node_modules', '@local')
const linkPath = path.join(localDir, name.split('/').pop())
let linkNeeded = !fs.existsSync(linkPath)

console.log('profile: ' + profileDir)
console.log('plugin : ' + pluginDir)
console.log('dependency: ' + dependency)
console.log('bundle    : ' + (alreadyEnabled ? 'already enabled' : 'will enable'))
console.log('junction  : ' + (linkNeeded ? 'missing' : 'present'))

if (dryRun) {
  console.log('\n[dry-run] 未写入任何文件。')
  process.exit(0)
}

if (changed) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const backup = packagePath + '.bak-' + stamp
  fs.copyFileSync(packagePath, backup)
  fs.writeFileSync(packagePath, JSON.stringify(pkg, null, 2) + '\n')
  console.log('package.json 已更新，备份：' + backup)
}

if (linkNeeded) {
  fs.mkdirSync(localDir, { recursive: true })
  fs.symlinkSync(pluginDir, linkPath, process.platform === 'win32' ? 'junction' : 'dir')
  console.log('已创建 junction：' + linkPath)
}

console.log('\n完成。请重启 DSH（例如重新启动 dsh web），然后新建会话并选择「禁止联网模式」。')
console.log('校验：node verify.mjs --profile ' + profile)
