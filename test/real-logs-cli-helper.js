/**
 * Shared test helpers for isolated real Fast-Https logs CLI integration tests.
 *
 * Kept outside `*.test.js` so `node --test "test/*.test.js"` does not register
 * integration tests twice when offline regression tests import these helpers.
 */

import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export function resolveRealLogsSkipReason({ enabled, cliPath, existsFn = existsSync }) {
  if (!enabled) {
    return 'Set FAST_HTTPS_REAL_CLI=1 to run isolated real Fast-Https logs CLI integration tests'
  }
  if (!existsFn(cliPath)) {
    return `BLOCKED: fast-https CLI not found at ${cliPath}`
  }
  return false
}

export function resolveRealLogsPermSkipReason({
  baseSkipReason,
  uid = (typeof process.getuid === 'function' ? process.getuid() : null),
}) {
  if (baseSkipReason) return baseSkipReason
  if (uid === 0) {
    return 'SKIP: running as root (uid=0) cannot reliably verify chmod 000 PERMISSION_DENIED'
  }
  return false
}

function pad2(n) {
  return String(n).padStart(2, '0')
}
function pad3(n) {
  return String(n).padStart(3, '0')
}

export function formatLocalLogTime(date) {
  const offsetMin = -date.getTimezoneOffset()
  const sign = offsetMin >= 0 ? '+' : '-'
  const abs = Math.abs(offsetMin)
  return (
    `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}` +
    `T${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}` +
    `.${pad3(date.getMilliseconds())}${sign}${pad2(Math.floor(abs / 60))}:${pad2(abs % 60)}`
  )
}

export function hasLoneSurrogate(text) {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1)
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true
      i++
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true
    }
  }
  return false
}

export function makeTarget(id, cliPath, read = true) {
  return {
    id,
    label: id,
    mode: 'local',
    cliPath,
    allow: { read, writeConfig: false, lifecycle: false },
  }
}

export function createIsolatedWorkspace({
  cliPath = '/usr/bin/fast-https',
  nodePath = process.execPath,
} = {}) {
  const tempRoot = mkdtempSync(join(tmpdir(), 'fh-real-logs-'))
  const protectedPaths = []
  let cleaned = false

  const cleanup = () => {
    if (cleaned) return
    cleaned = true
    for (const p of protectedPaths) {
      try {
        chmodSync(p, 0o600)
      } catch {
        // Ignore if already removed.
      }
    }
    rmSync(tempRoot, { recursive: true, force: true })
  }

  const onSignal = () => {
    cleanup()
    process.exit(130)
  }
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)

  const makeLab = (name) => {
    const dir = join(tempRoot, name)
    const logDir = join(dir, 'logs')
    const cfgPath = join(dir, 'fast-https.json')
    const wrapperPath = join(dir, 'fh-lab-wrapper.sh')
    mkdirSync(logDir, { recursive: true })
    writeFileSync(cfgPath, JSON.stringify({ log_root: logDir }, null, 2))
    const escapedCli = cliPath.replaceAll("'", "'\\''")
    const escapedCfg = cfgPath.replaceAll("'", "'\\''")
    const escapedLogDir = logDir.replaceAll("'", "'\\''")
    const escapedNode = nodePath.replaceAll("'", "'\\''")
    const wrapper = [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      'deny() {',
      "  printf 'FH_TEST_WRAPPER_DENIED\\n' >&2",
      '  exit 64',
      '}',
      'validate_cfg() {',
      `  [[ -f '${escapedCfg}' && ! -L '${escapedCfg}' && -r '${escapedCfg}' && -s '${escapedCfg}' ]] || deny`,
      `  '${escapedNode}' -e 'const fs = require("node:fs"); const cfg = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); if (!cfg || typeof cfg !== "object" || Array.isArray(cfg) || cfg.log_root !== process.argv[2]) process.exit(1);' '${escapedCfg}' '${escapedLogDir}' >/dev/null 2>&1 || deny`,
      '}',
      'if [[ $# -eq 3 && "$1" == "service" && "$2" == "version" && "$3" == "--json" ]]; then',
      `  exec '${escapedCli}' service version --json`,
      'fi',
      'if [[ $# -ge 3 && "$1" == "logs" && ( "$2" == "access" || "$2" == "error" ) ]]; then',
      '  validate_cfg',
      '  sub="$2"',
      '  shift 2',
      '  seen_json=0',
      '  seen_since=0',
      '  seen_limit=0',
      '  seen_domain=0',
      '  seen_status=0',
      '  rest=()',
      '  while [[ $# -gt 0 ]]; do',
      '    case "$1" in',
      '      --json)',
      '        (( seen_json == 0 )) || deny',
      '        seen_json=1',
      '        rest+=("--json")',
      '        shift',
      '        ;;',
      '      --since)',
      '        (( seen_since == 0 )) || deny',
      '        [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || deny',
      '        seen_since=1',
      '        rest+=("--since" "$2")',
      '        shift 2',
      '        ;;',
      '      --limit)',
      '        (( seen_limit == 0 )) || deny',
      '        [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || deny',
      '        seen_limit=1',
      '        rest+=("--limit" "$2")',
      '        shift 2',
      '        ;;',
      '      --domain)',
      '        (( seen_domain == 0 )) || deny',
      '        [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || deny',
      '        seen_domain=1',
      '        rest+=("--domain" "$2")',
      '        shift 2',
      '        ;;',
      '      --status)',
      '        [[ "$sub" == "access" ]] || deny',
      '        (( seen_status == 0 )) || deny',
      '        [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || deny',
      '        seen_status=1',
      '        rest+=("--status" "$2")',
      '        shift 2',
      '        ;;',
      '      *)',
      '        deny',
      '        ;;',
      '    esac',
      '  done',
      '  (( seen_json == 1 )) || deny',
      `  exec '${escapedCli}' logs "$sub" --config '${escapedCfg}' "\${rest[@]}"`,
      'fi',
      'deny',
      '',
    ].join('\n')
    writeFileSync(wrapperPath, wrapper)
    chmodSync(wrapperPath, 0o700)
    return { dir, logDir, cfgPath, wrapperPath }
  }

  const writeJsonl = (filePath, lines) => {
    writeFileSync(
      filePath,
      lines.map((line) => JSON.stringify(line)).join('\n') + '\n',
      { mode: 0o600 },
    )
  }

  const dispose = () => {
    process.removeListener('SIGINT', onSignal)
    process.removeListener('SIGTERM', onSignal)
    cleanup()
  }

  return { tempRoot, protectedPaths, makeLab, writeJsonl, dispose }
}
