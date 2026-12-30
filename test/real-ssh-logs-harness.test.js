/**
 * Offline unit & anti-false-positive regression suite (LOGS-HARNESS-01 .. 12)
 * for `test/real-ssh-logs-harness.js`.
 *
 * Uses temporary placeholder files and stubbed subprocesses only. Zero network
 * connections, zero Docker calls, zero real SSH logins, and zero reads of
 * personal `~/.ssh` files or real business logs.
 */

import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { SYNTHETIC_LOG13_SECRETS } from '../scripts/verify-logs-cli.mjs'
import { RealSshConfigError, safeAssert } from './real-ssh-harness.js'
import {
  buildLogsLabServers,
  buildLogsScenarioPlan,
  createLogsPreSpawnGuard,
  getLogScenarioSkipReason,
  isRealSshLogsEnabled,
  loadRealSshLogsConfig,
  parseSelectedLogScenarios,
  SSH_LOG_PRIVACY_EXTRA_SECRETS,
  SSH_LOG_SCENARIO_IDS,
} from './real-ssh-logs-harness.js'
import {
  extractRemoteArgv,
  mountPluginForTest,
  summarizeSubprocessExecution,
} from './real-subprocess-helper.js'

function createSyntheticFixtureDir() {
  const root = mkdtempSync(join(tmpdir(), 'fh-logs-harness-test-'))
  const fakeHome = join(root, 'home')
  const sshDir = join(fakeHome, '.ssh')
  const keyFile = join(root, 'id_ed25519')
  const knownHostsFile = join(root, 'known_hosts')
  writeFileSync(keyFile, 'PLACEHOLDER_KEY_BYTES_NOT_A_REAL_KEY\n', { mode: 0o600 })
  writeFileSync(knownHostsFile, '[127.0.0.1]:22229 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIplaceholder\n', { mode: 0o644 })
  return {
    root,
    fakeHome,
    sshDir,
    keyFile,
    knownHostsFile,
    env: {
      FAST_HTTPS_REAL_SSH_LOGS: '1',
      FAST_HTTPS_SSH_HOST: '127.0.0.1',
      FAST_HTTPS_SSH_PORT: '22229',
      FAST_HTTPS_SSH_USER: 'fhlogreader',
      FAST_HTTPS_SSH_IDENTITY_FILE: keyFile,
      FAST_HTTPS_SSH_KNOWN_HOSTS_FILE: knownHostsFile,
      FAST_HTTPS_SSH_CLI_PATH: '/usr/bin/fast-https',
    },
    dispose() {
      rmSync(root, { recursive: true, force: true })
    },
  }
}

function makeSyntheticSubprocess(handler, beforeSpawn) {
  const resolveCalls = []
  const spawnCalls = []
  const executionRecords = []
  return {
    resolveCalls,
    spawnCalls,
    executionRecords,
    activeCount: 0,
    async resolveExecutable(cmd) {
      resolveCalls.push(cmd)
      return cmd === 'ssh' ? '/usr/bin/ssh' : cmd
    },
    spawn({ argv, cwd }) {
      if (beforeSpawn) beforeSpawn({ argv: [...argv], cwd })
      const index = spawnCalls.length
      spawnCalls.push([...argv])
      const remoteArgv = extractRemoteArgv(argv)
      const outcome = handler({ argv, remoteArgv, index })
      const {
        exitCode = 0,
        stdout = '',
        stderr = '',
        stdoutTruncated = false,
        stderrTruncated = false,
      } = outcome
      executionRecords.push(summarizeSubprocessExecution({
        index,
        transport: 'ssh',
        remoteArgv,
        exitCode,
        signal: null,
        spawnError: false,
        stdout,
        stderr,
        stdoutTruncated,
        stderrTruncated,
      }))
      return {
        done: Promise.resolve({ exitCode, signal: null }),
        terminate() {},
        collected: {
          stdout: { readFrom: () => ({ text: stdout, nextOffset: stdout.length, lossy: stdoutTruncated }) },
          stderr: { readFrom: () => ({ text: stderr, nextOffset: stderr.length, lossy: stderrTruncated }) },
        },
      }
    },
    async cleanup() {},
  }
}

function makeSyntheticAccessRecords() {
  const s = SYNTHETIC_LOG13_SECRETS
  const ex = SSH_LOG_PRIVACY_EXTRA_SECRETS
  return [
    { time: '2026-12-30T16:20:00.000+08:00', kind: 'access', level: 'info', method: 'GET', path: '/a', host: 'api.demo.test', status: 502, remote_addr: '203.0.113.10:1234' },
    { time: '2026-12-30T16:21:00.000+08:00', kind: 'access', level: 'info', method: 'GET', path: '/b', host: 'API.DEMO.TEST', status: 503, remote_addr: '203.0.113.11:1234' },
    { time: '2026-12-30T16:22:00.000+08:00', kind: 'access', level: 'info', method: 'GET', path: '/c', host: 'web.demo.test', status: 500, remote_addr: '203.0.113.12:1234' },
    { time: '2026-12-30T16:23:00.000+08:00', kind: 'access', level: 'info', method: 'GET', path: '/d', host: 'api.demo.test', status: 502, remote_addr: '203.0.113.13:1234' },
    { time: '2026-12-30T16:24:00.000+08:00', kind: 'access', level: 'info', method: 'GET', path: '/e', host: 'api.demo.test', status: 200, remote_addr: '203.0.113.14:1234' },
    {
      time: '2026-12-30T16:25:00.000+08:00',
      kind: 'access',
      level: 'info',
      method: 'GET',
      host: '2001:1234:5678:1234:1234:1234:1234:1234',
      status: 502,
      path: `/login?token=${s.qsToken}&api_key=${s.qsApiKey}&x-api-key=${s.qsXApiKey}&session_id=${s.qsSession}&safe=1`,
      remote_addr: '203.0.113.99:44321',
      remote_ip: '203.0.113.99',
      message:
        `GET /api/me?session_id=${ex.relSess} HTTP/1.1; ` +
        `client:203.0.113.4 client:2001:db8::1 client=2001:db8:abcd::1234:5678; ` +
        `session_id="${ex.quotedSess}"; {"session_id":"${ex.jsonSess}"} ` +
        `{"session_id":\n"${ex.lfSess}"} {"session_id":\r\n  "${ex.crlfSess}"}; ` +
        `Authorization: Bearer ${s.bearer}; Authorization: Basic ${s.basic}; ` +
        `Cookie: ${s.cookie}; Set-Cookie: ${s.setCookie}; X-API-Key: ${s.xApiKey}; ` +
        `password=${s.inlinePwd}; user=demo@example.invalid phone=13800000000`,
    },
    {
      time: '2026-12-30T16:26:00.000+08:00',
      kind: 'access',
      level: 'info',
      method: 'GET',
      host: 'privacy.demo.test',
      status: 500,
      path: '/pem',
      message: `-----BEGIN PRIVATE KEY-----\n${s.pemBody}\n-----END PRIVATE KEY-----`,
    },
    {
      time: '2026-12-30T16:27:00.000+08:00',
      kind: 'access',
      level: 'info',
      method: 'GET',
      host: 'privacy.demo.test',
      status: 500,
      path: '/pem-unclosed',
      message: `-----BEGIN PRIVATE KEY-----\n${s.unclosedPem}`,
    },
  ]
}

function makeBulkAccessRecords() {
  return Array.from({ length: 120 }, (_, i) => ({
    time: '2026-12-30T16:25:00.000+08:00',
    kind: 'access',
    level: 'info',
    method: 'GET',
    host: 'bulk.demo.test',
    status: 502,
    path: `/路径/${i}`,
    message: '上游网关超时🚨'.repeat(40),
  }))
}

function defaultSyntheticHandler({ argv, remoteArgv }) {
  const dest = argv[argv.indexOf('--') + 1]
  const user = dest.split('@')[0]
  const sub = `${remoteArgv[1]} ${remoteArgv[2]}`

  if (sub === 'service version') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({ ok: true, command: 'service.version', data: { cli_version: 'V1.7.1', server_version: 'V1.7.1' } }),
    }
  }
  if (sub === 'config validate') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'config.validate',
        data: { valid: true, file: '/etc/fast-https/fast-https.json' },
      }),
    }
  }
  if (sub === 'runtime status') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({ ok: true, command: 'runtime.status', data: { state: 'running', pid: 42 } }),
    }
  }
  if (sub === 'site list') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'site.list',
        data: {
          include_dirs: ['/etc/fast-https/conf.d'],
          sites: [{
            name: 'logs-lab-site',
            enabled: true,
            file: '/etc/fast-https/conf.d/logs-lab-site.json',
            listen: '18089',
            server_name: 'logs-lab.local',
          }],
        },
      }),
    }
  }
  if (sub === 'cert list') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({ ok: true, command: 'cert.list', data: { certificates: [] } }),
    }
  }

  if (user === 'fhlogpolicy') {
    return { exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n' }
  }
  if (user === 'fhlogdenied') {
    return {
      exitCode: 3,
      stdout: JSON.stringify({ ok: false, command: 'logs.access', error: { code: 'PERMISSION_DENIED', message: 'open /var/log/fast-https/access.log: permission denied' } }),
    }
  }
  if (user === 'fhlogedge' && sub === 'logs access') {
    return {
      exitCode: 9,
      stdout: JSON.stringify({ ok: false, command: 'logs.access', error: { code: 'LOG_SOURCE_UNAVAILABLE', message: 'symlink /var/log/fast-https-edge/access.log -> /var/log/fast-https-symlink-outside/outside.log refused' } }),
    }
  }
  if (user === 'fhlogedge' && sub === 'logs error') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'logs.error',
        data: { records: [], source: { file: 'error.log', scanned_bytes: 0 }, range_complete: false, scan_truncated: false, output_truncated: false, truncated: false },
      }),
    }
  }
  if (user === 'fhlogbulk' && sub === 'logs access') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'logs.access',
        data: { records: makeBulkAccessRecords(), source: { file: 'access.log', scanned_bytes: 120000 }, range_complete: true, scan_truncated: false, output_truncated: false, truncated: false },
      }),
    }
  }
  if (sub === 'logs error') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'logs.error',
        data: {
          records: [
            { time: '2026-12-30T16:25:00.000+08:00', kind: 'error', level: 'error', host: 'api.demo.test', message: 'upstream dial timeout' },
            { time: '2026-12-30T16:27:00.000+08:00', kind: 'error', level: 'error', host: 'web.demo.test', message: 'upstream connection reset' },
          ],
          source: { file: 'error.log', scanned_bytes: 400 },
          range_complete: true,
          scan_truncated: false,
          output_truncated: false,
          truncated: false,
        },
      }),
    }
  }

  // Reader access filtering simulation matching lab fixtures
  let recs = makeSyntheticAccessRecords()
  const domIdx = remoteArgv.indexOf('--domain')
  if (domIdx >= 0) {
    const dom = remoteArgv[domIdx + 1].toLowerCase()
    recs = recs.filter((r) => r.host.toLowerCase() === dom)
  }
  const stIdx = remoteArgv.indexOf('--status')
  if (stIdx >= 0) {
    const pat = remoteArgv[stIdx + 1]
    if (/^\d{3}$/.test(pat)) recs = recs.filter((r) => r.status === Number(pat))
    else if (/^[1-5]xx$/.test(pat)) recs = recs.filter((r) => Math.floor(r.status / 100) === Number(pat[0]))
    else if (/^(\d{3})-(\d{3})$/.test(pat)) {
      const [lo, hi] = pat.split('-').map(Number)
      recs = recs.filter((r) => r.status >= lo && r.status <= hi)
    }
  }
  const limIdx = remoteArgv.indexOf('--limit')
  if (limIdx >= 0) recs = recs.slice(0, Number(remoteArgv[limIdx + 1]))

  return {
    exitCode: 0,
    stdout: JSON.stringify({
      ok: true,
      command: 'logs.access',
      data: {
        records: recs,
        source: { file: 'access.log', scanned_bytes: 2048 },
        range_complete: true,
        scan_truncated: false,
        output_truncated: false,
        truncated: false,
      },
      warnings: ['skipped 1 non-json log lines'],
    }),
  }
}

async function runScenarioWithMock(cfg, scenarioId, handler) {
  const plan = buildLogsScenarioPlan(cfg, scenarioId)
  const subprocess = makeSyntheticSubprocess(handler, createLogsPreSpawnGuard(plan))
  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: cfg.commandTimeoutSecs,
      servers: buildLogsLabServers(cfg),
    },
  })
  try {
    await plan.run({ cfg, ctx, subprocess, signal: AbortSignal.timeout(10000) })
  } finally {
    ctx.teardown()
  }
}

test('LOGS-HARNESS-01 enforces independent gate and strict scenario selection', () => {
  assert.equal(isRealSshLogsEnabled({}), false)
  assert.equal(isRealSshLogsEnabled({ FAST_HTTPS_REAL_SSH: '1' }), false)
  assert.equal(isRealSshLogsEnabled({ FAST_HTTPS_REAL_SSH_FAILURES: '1' }), false)
  assert.equal(isRealSshLogsEnabled({ FAST_HTTPS_REAL_SSH_RUNNING: '1' }), false)
  assert.equal(isRealSshLogsEnabled({ FAST_HTTPS_REAL_CLI: '1' }), false)
  assert.equal(isRealSshLogsEnabled({ FAST_HTTPS_REAL_SSH_LOGS: 'true' }), false)
  assert.equal(isRealSshLogsEnabled({ FAST_HTTPS_REAL_SSH_LOGS: '1' }), true)

  assert.equal(typeof getLogScenarioSkipReason('SSH-LOG-01', { FAST_HTTPS_REAL_SSH: '1' }), 'string')
  assert.equal(getLogScenarioSkipReason('SSH-LOG-01', { FAST_HTTPS_REAL_SSH_LOGS: '1' }), false)
  assert.equal(
    typeof getLogScenarioSkipReason('SSH-LOG-02', { FAST_HTTPS_REAL_SSH_LOGS: '1', FAST_HTTPS_SSH_LOGS_SCENARIOS: 'SSH-LOG-01' }),
    'string',
  )
  assert.equal(parseSelectedLogScenarios({ FAST_HTTPS_SSH_LOGS_SCENARIOS: 'ALL' }).size, 12)
  assert.throws(
    () => parseSelectedLogScenarios({ FAST_HTTPS_SSH_LOGS_SCENARIOS: 'SSH-LOG-99' }),
    (err) => err instanceof RealSshConfigError && err.code === 'INVALID_SCENARIO_SELECTION',
  )
})

test('LOGS-HARNESS-02 enforces loopback, distinct non-root users, key hygiene, and forbids overrides', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const valid = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    assert.equal(Object.keys(valid.users).length, 5)
    assert.equal(buildLogsLabServers(valid).length, 6)

    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_HOST: 'example.com' }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'NON_LOOPBACK_HOST',
    )
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_LOGS_READER_USER: 'Root' }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'ROOT_USER_FORBIDDEN',
    )
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_LOGS_DENIED_USER: 'fhlogreader' }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'DUPLICATE_LOG_USER',
    )
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_EXTRA_ARGS: '-o StrictHostKeyChecking=no' }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'FORBIDDEN_ENV_OVERRIDE',
    )
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE: '255' }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'OUT_OF_RANGE',
    )
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE: '126' }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'INVALID_EXPECTATION',
    )

    chmodSync(fx.keyFile, 0o644)
    await assert.rejects(
      () => loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome }),
      (err) => err.code === 'INVALID_KEY_PERMISSIONS',
    )
    chmodSync(fx.keyFile, 0o600)

    const symKey = join(fx.root, 'sym-key')
    symlinkSync(fx.keyFile, symKey)
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_IDENTITY_FILE: symKey }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'SYMLINK_FORBIDDEN',
    )

    const hardKnown = join(fx.root, 'hard-known')
    linkSync(fx.keyFile, hardKnown)
    await assert.rejects(
      () => loadRealSshLogsConfig({ ...fx.env, FAST_HTTPS_SSH_KNOWN_HOSTS_FILE: hardKnown }, { homeDir: fx.fakeHome }),
      (err) => err.code === 'SAME_IDENTITY_AND_KNOWN_HOSTS',
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-03 runs all 12 SSH-LOG scenarios cleanly against synthetic subprocess', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    for (const id of SSH_LOG_SCENARIO_IDS) {
      await runScenarioWithMock(cfg, id, defaultSyntheticHandler)
    }
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-04 SSH-LOG-06 rejects SSH 255 or empty logs masquerading as PERMISSION_DENIED', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-06', () => ({ exitCode: 255, stdout: '', stderr: 'Permission denied (publickey)' })),
    )
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-06', () => ({
        exitCode: 0,
        stdout: JSON.stringify({ ok: true, command: 'logs.access', data: { records: [], source: { file: 'access.log', scanned_bytes: 0 }, range_complete: false } }),
      })),
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-05 SSH-LOG-07 rejects non-exact policy marker or truncated stderr', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-07', () => ({ exitCode: 64, stdout: '', stderr: 'ForceCommand: command not allowed\n' })),
    )
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-07', () => ({ exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n', stderrTruncated: true })),
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-06 SSH-LOG-08 rejects missing and empty masquerading as each other', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-08', () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          command: 'logs.error',
          data: { records: [], source: { file: 'error.log', scanned_bytes: 120 }, range_complete: true, scan_truncated: false, output_truncated: false, truncated: false },
        }),
      })),
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-07 SSH-LOG-09 rejects path leaks inside LOG_SOURCE_UNAVAILABLE', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-09', () => ({
        exitCode: 9,
        stdout: JSON.stringify({
          ok: false,
          command: 'logs.access',
          error: { code: 'LOG_SOURCE_UNAVAILABLE', message: 'FAST_HTTPS_SSH_POLICY_DENIED' },
        }),
      })),
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-08 SSH-LOG-10 rejects any synthetic secret leak in warnings or records', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-10', (info) => {
        const base = defaultSyntheticHandler(info)
        const obj = JSON.parse(base.stdout)
        obj.warnings = ['skipped non-json', SYNTHETIC_LOG13_SECRETS.bearer]
        return { ...base, stdout: JSON.stringify(obj) }
      }),
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-09 SSH-LOG-11 rejects non-truncated oversized bulk output', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-11', () => ({
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          command: 'logs.access',
          data: {
            records: [{ time: '2026-12-30T16:25:00.000+08:00', kind: 'access', status: 502, path: '/small' }],
            source: { file: 'access.log', scanned_bytes: 100 },
            range_complete: true,
            scan_truncated: false,
            output_truncated: false,
            truncated: false,
          },
        }),
      })),
    )
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-10 pre-spawn guard blocks wrong user, wrong remote command, and extra retries', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })
    const plan = buildLogsScenarioPlan(cfg, 'SSH-LOG-06')
    const guard = createLogsPreSpawnGuard(plan)
    const validArgv = [
      '/usr/bin/ssh',
      '-F', 'none',
      '-o', 'ConnectTimeout=10',
      '-o', 'ConnectionAttempts=1',
      '-o', 'StrictHostKeyChecking=yes',
      '-o', 'UpdateHostKeys=no',
      '-o', 'BatchMode=yes',
      '-o', 'PasswordAuthentication=no',
      '-o', 'KbdInteractiveAuthentication=no',
      '-o', 'HostbasedAuthentication=no',
      '-o', 'GSSAPIAuthentication=no',
      '-o', 'PreferredAuthentications=publickey',
      '-o', 'PubkeyAuthentication=yes',
      '-o', 'ForwardAgent=no',
      '-o', 'ForwardX11=no',
      '-o', 'ForwardX11Trusted=no',
      '-o', 'ClearAllForwardings=yes',
      '-o', 'RequestTTY=no',
      '-o', 'Tunnel=no',
      '-o', 'ControlMaster=no',
      '-o', 'ControlPath=none',
      '-o', 'PermitLocalCommand=no',
      '-o', `UserKnownHostsFile=${fx.knownHostsFile}`,
      '-o', 'IdentitiesOnly=yes',
      '-o', 'IdentityAgent=none',
      '-o', 'CertificateFile=none',
      '-o', `IdentityFile=${fx.keyFile}`,
      '-p', '22229',
      '--',
      'fhlogdenied@127.0.0.1',
      "'/usr/bin/fast-https'", "'logs'", "'access'", "'--since'", "'30m'", "'--limit'", "'51'", "'--json'",
    ]
    guard({ argv: validArgv })
    // Extra spawn (retry) must be blocked
    assert.throws(() => guard({ argv: validArgv }), /retry forbidden/)

    // Wrong user must be blocked before spawn
    const g2 = createLogsPreSpawnGuard(plan)
    const wrongUser = [...validArgv]
    wrongUser[wrongUser.indexOf('fhlogdenied@127.0.0.1')] = 'fhlogreader@127.0.0.1'
    assert.throws(() => g2({ argv: wrongUser }))

    // Wrong command must be blocked before spawn
    const g3 = createLogsPreSpawnGuard(plan)
    const wrongCmd = [...validArgv.slice(0, -6), "'error'", ...validArgv.slice(-5)]
    assert.throws(() => g3({ argv: wrongCmd }))
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-11 safeAssert failures never echo synthetic secrets', () => {
  assert.throws(
    () => safeAssert(false, 'synthetic check failed'),
    (err) => err.actual === false && err.expected === true && !err.message.includes('SYNTH_'),
  )
})

test('LOGS-HARNESS-12 new real SSH logs test files are excluded from npm package payload', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  const included = new Set(pkg.files ?? [])
  const logFiles = readdirSync(new URL('.', import.meta.url)).filter((f) => f.startsWith('real-ssh-logs'))
  assert.deepEqual(
    logFiles.sort(),
    ['real-ssh-logs-harness.js', 'real-ssh-logs-harness.test.js', 'real-ssh-logs.integration.test.js'],
  )
  for (const f of logFiles) {
    assert.equal(included.has(`test/${f}`), false)
    assert.equal(included.has('test'), false)
    assert.equal(existsSync(new URL(`./${f}`, import.meta.url)), true)
  }
})

test('LOGS-HARNESS-13 scopes /etc/fast-https audit strictly per tool contract while blocking leaks', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })

    // Positive: official config validate & site list paths pass under SSH-LOG-12
    await runScenarioWithMock(cfg, 'SSH-LOG-12', defaultSyntheticHandler)

    // Negative A1: production fast_https_logs scrubs /etc/fast-https in warnings before output
    await runScenarioWithMock(cfg, 'SSH-LOG-02', (info) => {
      const base = defaultSyntheticHandler(info)
      if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'logs access') {
        const obj = JSON.parse(base.stdout)
        obj.warnings = [...(obj.warnings ?? []), 'config=/etc/fast-https/fast-https.json']
        return { ...base, stdout: JSON.stringify(obj) }
      }
      return base
    })

    // Negative A2: if fast_https_logs ever leaks /etc/fast-https unredacted, harness marker #5 still rejects it
    for (const scenarioId of ['SSH-LOG-02', 'SSH-LOG-12']) {
      const plan = buildLogsScenarioPlan(cfg, scenarioId)
      const subprocess = makeSyntheticSubprocess(defaultSyntheticHandler, createLogsPreSpawnGuard(plan))
      const ctx = mountPluginForTest({
        subprocess,
        config: {
          defaultServer: '',
          commandTimeoutSecs: cfg.commandTimeoutSecs,
          servers: buildLogsLabServers(cfg),
        },
      })
      const realLogsTool = ctx.registered.get('fast_https_logs')
      ctx.registered.set('fast_https_logs', {
        ...realLogsTool,
        async execute(args, meta) {
          const res = await realLogsTool.execute(args, meta)
          if (res?.data) {
            return {
              ...res,
              data: {
                ...res.data,
                warnings: [...(res.data.warnings ?? []), 'leaked /etc/fast-https/fast-https.json'],
              },
            }
          }
          return res
        },
      })
      try {
        await assert.rejects(
          () => plan.run({ cfg, ctx, subprocess, signal: AbortSignal.timeout(10000) }),
          /remote path\/marker #5/,
        )
      } finally {
        ctx.teardown()
      }
    }

    // Negative B: non-config tool (runtime status) must still reject /etc/fast-https
    await assert.rejects(() => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
      const base = defaultSyntheticHandler(info)
      if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'runtime status') {
        const obj = JSON.parse(base.stdout)
        obj.data.source = '/etc/fast-https/fast-https.json'
        return { ...base, stdout: JSON.stringify(obj) }
      }
      return base
    }))

    // Negative C: config/site tools must still reject log dirs, lab override configs, SSH user, key path, and policy marker
    for (const forbidden of [
      '/var/log/fast-https/access.log',
      '/etc/fast-https/lab-edge.json',
      cfg.users.reader,
      cfg.targets.reader.ssh.privateKeyPath,
      'FAST_HTTPS_SSH_POLICY_DENIED',
    ]) {
      await assert.rejects(() => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'config validate') {
          const obj = JSON.parse(base.stdout)
          obj.warnings = [`leaked ${forbidden}`]
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }))
      await assert.rejects(() => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'site list') {
          const obj = JSON.parse(base.stdout)
          obj.warnings = [`leaked ${forbidden}`]
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }))
    }
  } finally {
    fx.dispose()
  }
})

test('LOGS-HARNESS-14 rejects unexpected /etc/fast-https fields, unrelated config paths, empty sites, and extra render block leaks', async () => {
  const fx = createSyntheticFixtureDir()
  try {
    const cfg = await loadRealSshLogsConfig(fx.env, { homeDir: fx.fakeHome })

    // 1. GPT mutation 1: unexpected field in config validate data carrying /etc/fast-https
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'config validate') {
          const obj = JSON.parse(base.stdout)
          obj.data.diagnostic = '/etc/fast-https/unexpected.json'
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }),
      'must reject config validate data.diagnostic carrying /etc/fast-https/unexpected.json',
    )

    // 2. GPT mutation 2: config validate data.file changed to unrelated path
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'config validate') {
          const obj = JSON.parse(base.stdout)
          obj.data.file = '/tmp/unrelated.json'
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }),
      'must reject config validate data.file=/tmp/unrelated.json',
    )

    // 3. GPT mutation 3: site list data.sites changed to empty array
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'site list') {
          const obj = JSON.parse(base.stdout)
          obj.data.sites = []
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }),
      'must reject empty site list data.sites=[]',
    )

    // 4. Extra boundary: site list include_dirs points outside lab contract
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'site list') {
          const obj = JSON.parse(base.stdout)
          obj.data.include_dirs = ['/tmp/unrelated']
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }),
      'must reject unexpected include_dirs',
    )

    // 5. Extra boundary: site list missing expected logs-lab-site
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'site list') {
          const obj = JSON.parse(base.stdout)
          obj.data.sites = [{
            name: 'other-site',
            enabled: true,
            file: '/etc/fast-https/conf.d/other-site.json',
            listen: '18089',
            server_name: 'other.local',
          }]
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }),
      'must reject site list missing logs-lab-site',
    )

    // 6. Extra boundary: nested extra field carrying /etc/fast-https path
    await assert.rejects(
      () => runScenarioWithMock(cfg, 'SSH-LOG-12', (info) => {
        const base = defaultSyntheticHandler(info)
        if (`${info.remoteArgv[1]} ${info.remoteArgv[2]}` === 'site list') {
          const obj = JSON.parse(base.stdout)
          obj.data.extra = { leaked: '/etc/fast-https/conf.d/evil.json' }
          return { ...base, stdout: JSON.stringify(obj) }
        }
        return base
      }),
      'must reject nested extra field carrying /etc/fast-https path',
    )

    // 7. Extra boundary: secondary render block carries unexpected /etc/fast-https path
    {
      const plan = buildLogsScenarioPlan(cfg, 'SSH-LOG-12')
      const subprocess = makeSyntheticSubprocess(defaultSyntheticHandler, createLogsPreSpawnGuard(plan))
      const ctx = mountPluginForTest({
        subprocess,
        config: {
          defaultServer: '',
          commandTimeoutSecs: cfg.commandTimeoutSecs,
          servers: buildLogsLabServers(cfg),
        },
      })
      const realConfigTool = ctx.registered.get('fast_https_config')
      ctx.registered.set('fast_https_config', {
        ...realConfigTool,
        output: {
          ...realConfigTool.output,
          render(args, res) {
            return [
              ...realConfigTool.output.render(args, res),
              { type: 'text', text: 'extra /etc/fast-https/unexpected.json' },
            ]
          },
        },
      })
      try {
        await assert.rejects(
          () => plan.run({ cfg, ctx, subprocess, signal: AbortSignal.timeout(10000) }),
          'must reject secondary render block carrying unexpected /etc/fast-https path',
        )
      } finally {
        ctx.teardown()
      }
    }

    // 8. Audit must never mutate original tool return values
    {
      const plan = buildLogsScenarioPlan(cfg, 'SSH-LOG-12')
      const subprocess = makeSyntheticSubprocess(defaultSyntheticHandler, createLogsPreSpawnGuard(plan))
      const ctx = mountPluginForTest({
        subprocess,
        config: {
          defaultServer: '',
          commandTimeoutSecs: cfg.commandTimeoutSecs,
          servers: buildLogsLabServers(cfg),
        },
      })
      let observedConfigFile = null
      let observedSiteFile = null
      const realConfigTool = ctx.registered.get('fast_https_config')
      const realSiteTool = ctx.registered.get('fast_https_site')
      ctx.registered.set('fast_https_config', {
        ...realConfigTool,
        async execute(args, meta) {
          const res = await realConfigTool.execute(args, meta)
          observedConfigFile = res
          return res
        },
      })
      ctx.registered.set('fast_https_site', {
        ...realSiteTool,
        async execute(args, meta) {
          const res = await realSiteTool.execute(args, meta)
          observedSiteFile = res
          return res
        },
      })
      try {
        await plan.run({ cfg, ctx, subprocess, signal: AbortSignal.timeout(10000) })
        assert.equal(observedConfigFile?.data?.file, '/etc/fast-https/fast-https.json')
        assert.equal(observedSiteFile?.data?.sites?.[0]?.file, '/etc/fast-https/conf.d/logs-lab-site.json')
      } finally {
        ctx.teardown()
      }
    }
  } finally {
    fx.dispose()
  }
})
