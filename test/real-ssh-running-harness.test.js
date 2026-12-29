/**
 * Offline unit & anti-false-positive regression tests for the extended
 * real SSH running-state integration test harness (`RSSH-RUN-01..08`).
 *
 * Strictly synthetic:
 * - Zero real SSH connections, zero Docker commands, zero reads of ~/.ssh.
 * - All SSH argv expectations are literal arrays (never built via `buildCliArgv`
 *   or `sshArgv`).
 * - Verifies gate isolation, scenario selection, path/inode isolation,
 *   dynamic runtime metrics, cross-command consistency, legal empty lists,
 *   exact official business error exit codes, controlled policy denial,
 *   pre-spawn closed-whitelist guarding, full multi-block render sanitization,
 *   and zero dependency on `service status`.
 */

import assert from 'node:assert/strict'
import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { inspect } from 'node:util'
import {
  assertSingleSshRunningExecution,
  buildRunningLabServers,
  buildRunningScenarioPlan,
  createRunningPreSpawnGuard,
  getRunningScenarioSkipReason,
  isRealSshRunningEnabled,
  loadRealSshRunningConfig,
  OFFICIAL_CERT_CHECK_EXIT_CODES,
  parseSelectedRunningScenarios,
  runRsshRun01RuntimeStatus,
  runRsshRun02ConfigShow,
  runRsshRun03SiteList,
  runRsshRun04SiteShow,
  runRsshRun05CertList,
  runRsshRun06CertCheck,
  runRsshRun07ExtendedSecurityAudit,
  runRsshRun08PolicyDenied,
  RUNNING_SCENARIO_IDS,
} from './real-ssh-running-harness.js'
import {
  classifyControlledPolicyMarker,
  extractRemoteArgv,
  mountPluginForTest,
  summarizeSubprocessExecution,
} from './real-subprocess-helper.js'

const SYNTH_CLI = '/usr/bin/fast-https'
const SYNTH_HOST = '127.0.0.1'
const SYNTH_PORT = 22295
const SYNTH_USER = 'fhreader'
const SYNTH_SITE = 'lab-site'
const SYNTH_SERVER_NAME = 'lab.local'
const SYNTH_HTTP_PORT = 18081
const SYNTH_DENIED_SITE = 'other-site'

/**
 * Create an isolated temporary directory with synthetic identity and known_hosts
 * files outside `~/.ssh`.
 */
async function createRunningFixtureDir() {
  const root = await mkdtemp(join(tmpdir(), 'fh-running-harness-'))
  const fakeHome = join(root, 'home')
  const sshDir = join(fakeHome, '.ssh')
  const labDir = join(root, 'lab')
  await mkdir(sshDir, { recursive: true })
  await mkdir(labDir, { recursive: true })

  const identityFile = join(labDir, 'id_synth_running')
  const knownHostsFile = join(labDir, 'known_hosts_synth')
  const personalKey = join(sshDir, 'id_ed25519')
  const dotDotKey = join(sshDir, '..id_ed25519')

  await writeFile(identityFile, 'SYNTHETIC_NON_SECRET_PLACEHOLDER_KEY\n', 'utf8')
  await chmod(identityFile, 0o600)
  await writeFile(knownHostsFile, `[127.0.0.1]:${SYNTH_PORT} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthRunningPlaceholder\n`, 'utf8')
  await chmod(knownHostsFile, 0o600)
  await writeFile(personalKey, 'SYNTHETIC_PERSONAL_PLACEHOLDER\n', 'utf8')
  await chmod(personalKey, 0o600)
  await writeFile(dotDotKey, 'SYNTHETIC_DOTDOT_PLACEHOLDER\n', 'utf8')
  await chmod(dotDotKey, 0o600)

  const env = {
    FAST_HTTPS_REAL_SSH_RUNNING: '1',
    FAST_HTTPS_SSH_HOST: SYNTH_HOST,
    FAST_HTTPS_SSH_PORT: String(SYNTH_PORT),
    FAST_HTTPS_SSH_USER: SYNTH_USER,
    FAST_HTTPS_SSH_IDENTITY_FILE: identityFile,
    FAST_HTTPS_SSH_KNOWN_HOSTS_FILE: knownHostsFile,
    FAST_HTTPS_SSH_CLI_PATH: SYNTH_CLI,
    FAST_HTTPS_SSH_RUNNING_SITE_NAME: SYNTH_SITE,
    FAST_HTTPS_SSH_RUNNING_SERVER_NAME: SYNTH_SERVER_NAME,
    FAST_HTTPS_SSH_RUNNING_HTTP_PORT: String(SYNTH_HTTP_PORT),
    FAST_HTTPS_SSH_RUNNING_DENIED_SITE_NAME: SYNTH_DENIED_SITE,
  }

  return {
    root,
    fakeHome,
    sshDir,
    labDir,
    identityFile,
    knownHostsFile,
    personalKey,
    dotDotKey,
    env,
    async cleanup() {
      await rm(root, { recursive: true, force: true })
    },
  }
}

/**
 * Official V1.7.1 sample responses matching live running-lab captures.
 */
function officialRunningResponses(overrides = {}) {
  return {
    runtimeStatus: {
      exitCode: 0,
      stderr: '',
      stdout: JSON.stringify({
        ok: true,
        command: 'runtime.status',
        request_id: null,
        data: {
          connections: { accepted_total: 14, active: 0, closed_total: 14, rejected_total: 0 },
          observed_at: '2026-12-29T05:36:48.171Z',
          pid: 21,
          requests: { active: 0, total: 3 },
          source: 'runtime',
          started_at: '2026-12-29T05:10:20.300Z',
          state: 'running',
          uptime_seconds: 1587,
        },
        warnings: ['connections.reading, writing and waiting are not collected'],
      }),
    },
    configShow: {
      exitCode: 0,
      stderr: '',
      stdout: JSON.stringify({
        ok: true,
        command: 'config.show',
        request_id: null,
        data: {
          config: {
            acme: { email: '', enabled: false },
            log_root: '/var/log/fast-https',
            waf: { mode: 'monitor' },
          },
          config_file: '/etc/fast-https/fast-https.json',
          files: ['/etc/fast-https/fast-https.json', '/etc/fast-https/conf.d/lab-site.json'],
          sites: [{
            file: '/etc/fast-https/conf.d/lab-site.json',
            name: 'lab-site',
            server: {
              listen: [18081],
              server_name: 'lab.local',
              location: [{ url: '/', type: 'local', root: '/var/www/fh-running-lab', index: ['index.html'] }],
            },
          }],
          source: 'disk',
        },
        warnings: [],
      }),
    },
    siteList: {
      exitCode: 0,
      stderr: '',
      stdout: JSON.stringify({
        ok: true,
        command: 'site.list',
        request_id: null,
        data: {
          include_dirs: ['/etc/fast-https/conf.d'],
          sites: [{
            name: 'lab-site',
            file: '/etc/fast-https/conf.d/lab-site.json',
            listen: '18081',
            server_name: 'lab.local',
            locations: ['/ → local /var/www/fh-running-lab'],
            enabled: true,
          }],
        },
        warnings: [],
      }),
    },
    siteShow: {
      exitCode: 0,
      stderr: '',
      stdout: JSON.stringify({
        ok: true,
        command: 'site.show',
        request_id: null,
        data: {
          name: 'lab-site',
          source: '/etc/fast-https/conf.d/lab-site.json',
          merged: false,
          server: {
            listen: [18081],
            server_name: 'lab.local',
            location: [{ url: '/', type: 'local', root: '/var/www/fh-running-lab', index: ['index.html'] }],
          },
        },
        warnings: [],
      }),
    },
    certList: {
      exitCode: 0,
      stderr: '',
      stdout: JSON.stringify({
        ok: true,
        command: 'cert.list',
        request_id: null,
        data: { renew_before_days: 30, certificates: [] },
        warnings: ['no ssl server block is configured'],
      }),
    },
    certCheck: {
      exitCode: 9,
      stderr: '',
      stdout: JSON.stringify({
        ok: false,
        command: 'cert.check',
        request_id: null,
        error: { code: 'NOT_FOUND', message: 'not found: no ssl server block declares "lab.local"', details: [] },
      }),
    },
    policyDenied: {
      exitCode: 64,
      stdout: '',
      stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
      stderrTruncated: false,
    },
    ...overrides,
  }
}

/**
 * Create a synthetic mounted running-lab test env using scripted replies.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshRunningConfig>>} cfg
 * @param {(remoteArgv: string[], spawnArgv: string[], callIndex: number) => {
 *   exitCode: number | null,
 *   stdout: string,
 *   stderr?: string,
 *   stdoutTruncated?: boolean,
 *   stderrTruncated?: boolean,
 *   signal?: string | null,
 *   omitRecord?: boolean,
 *   overrideRecord?: Record<string, unknown>,
 * }} responder
 * @param {{ beforeSpawn?: (info: { argv: readonly string[], cwd: string }) => void }} [options]
 */
function createSyntheticRunningEnv(cfg, responder, options = {}) {
  const resolveCalls = []
  const spawnCalls = []
  const executionRecords = []
  const subprocess = {
    resolveCalls,
    spawnCalls,
    executionRecords,
    activeCount: 0,
    async resolveExecutable(name) {
      resolveCalls.push(name)
      return `/usr/bin/${name}`
    },
    spawn({ argv, cwd }) {
      if (typeof options.beforeSpawn === 'function') {
        options.beforeSpawn({ argv: [...argv], cwd })
      }
      const callIndex = spawnCalls.length
      spawnCalls.push([...argv])
      const remoteArgv = extractRemoteArgv(argv)
      const reply = responder(remoteArgv, argv, callIndex)
      const stdout = reply.stdout ?? ''
      const stderr = reply.stderr ?? ''
      const stdoutTruncated = Boolean(reply.stdoutTruncated)
      const stderrTruncated = Boolean(reply.stderrTruncated)
      if (!reply.omitRecord) {
        const base = summarizeSubprocessExecution({
          index: callIndex,
          transport: 'ssh',
          remoteArgv,
          exitCode: reply.exitCode,
          signal: reply.signal ?? null,
          spawnError: false,
          stdout,
          stderr,
          stdoutTruncated,
          stderrTruncated,
        })
        executionRecords.push(reply.overrideRecord ? Object.freeze({ ...base, ...reply.overrideRecord }) : base)
      }
      return {
        done: Promise.resolve({ exitCode: reply.exitCode, signal: reply.signal ?? null }),
        terminate() {},
        collected: {
          stdout: { readFrom: () => ({ text: stdout, nextOffset: stdout.length, lossy: stdoutTruncated }) },
          stderr: { readFrom: () => ({ text: stderr, nextOffset: stderr.length, lossy: stderrTruncated }) },
        },
      }
    },
  }

  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: cfg.commandTimeoutSecs,
      servers: buildRunningLabServers(cfg),
    },
  })

  return {
    cfg,
    ctx,
    subprocess,
    signal: new AbortController().signal,
    close() {
      ctx.teardown()
    },
  }
}

/**
 * Route a scripted running response dictionary by literal remote argv.
 */
function routeByRemoteArgv(map) {
  return (remoteArgv) => {
    const cmd = remoteArgv.slice(1).join(' ')
    if (cmd === 'runtime status --json') return map.runtimeStatus
    if (cmd === 'config show --json') return map.configShow
    if (cmd === 'site list --json') return map.siteList
    if (cmd === `site show ${SYNTH_SITE} --json`) return map.siteShow
    if (cmd === 'cert list --json') return map.certList
    if (cmd === `cert check --domain ${SYNTH_SERVER_NAME} --json`) return map.certCheck
    if (cmd === `site show ${SYNTH_DENIED_SITE} --json`) return map.policyDenied
    throw new Error(`unexpected remote command in synthetic fixture: ${cmd}`)
  }
}

/**
 * Build a literal valid isolated SSH argv (never calling production `sshArgv`).
 */
function buildLiteralSshArgv(cfg, remoteArgv, overrides = {}) {
  const port = overrides.port ?? cfg.ssh.port
  const user = overrides.user ?? cfg.ssh.user
  const host = overrides.host ?? cfg.ssh.host
  const key = overrides.privateKeyPath ?? cfg.ssh.privateKeyPath
  const kh = overrides.knownHostsFile ?? cfg.ssh.knownHostsFile
  const extraOpts = overrides.extraOpts ?? []
  const quote = (v) => `'${String(v).replaceAll("'", `'\\''`)}'`
  return [
    '/usr/bin/ssh',
    '-F', 'none',
    '-o', `ConnectTimeout=${cfg.ssh.connectTimeoutSecs}`,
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
    '-o', `UserKnownHostsFile=${kh}`,
    '-o', 'IdentitiesOnly=yes',
    '-o', 'IdentityAgent=none',
    '-o', 'CertificateFile=none',
    '-o', `IdentityFile=${key}`,
    ...extraOpts,
    '-p', String(port),
    '--',
    `${user}@${host}`,
    ...remoteArgv.map(quote),
  ]
}

test('RUN-HARNESS-01 independent gate stays closed unless FAST_HTTPS_REAL_SSH_RUNNING is strictly "1"', async () => {
  assert.equal(isRealSshRunningEnabled({}), false)
  assert.equal(isRealSshRunningEnabled({ FAST_HTTPS_REAL_SSH_RUNNING: '0' }), false)
  assert.equal(isRealSshRunningEnabled({ FAST_HTTPS_REAL_SSH_RUNNING: 'true' }), false)
  assert.equal(isRealSshRunningEnabled({ FAST_HTTPS_REAL_SSH: '1' }), false)
  assert.equal(isRealSshRunningEnabled({ FAST_HTTPS_REAL_SSH_FAILURES: '1' }), false)
  assert.equal(isRealSshRunningEnabled({ FAST_HTTPS_REAL_SSH_RUNNING: '1' }), true)

  for (const id of RUNNING_SCENARIO_IDS) {
    assert.equal(typeof getRunningScenarioSkipReason(id, {}), 'string')
    assert.equal(typeof getRunningScenarioSkipReason(id, { FAST_HTTPS_REAL_SSH: '1' }), 'string')
    assert.equal(typeof getRunningScenarioSkipReason(id, { FAST_HTTPS_REAL_SSH_FAILURES: '1' }), 'string')
    assert.equal(getRunningScenarioSkipReason(id, { FAST_HTTPS_REAL_SSH_RUNNING: '1' }), false)
  }

  await assert.rejects(
    () => loadRealSshRunningConfig({ FAST_HTTPS_REAL_SSH: '1' }),
    (err) => err?.name === 'RealSshConfigError' && err.code === 'NOT_ENABLED',
  )
})

test('RUN-HARNESS-02 scenario selection supports ALL, strict subset, and rejects invalid IDs', () => {
  const all = parseSelectedRunningScenarios({})
  assert.equal(all.size, 8)
  const subset = parseSelectedRunningScenarios({ FAST_HTTPS_SSH_RUNNING_SCENARIOS: ' rssh-run-01, RSSH-RUN-08 ' })
  assert.deepEqual([...subset], ['RSSH-RUN-01', 'RSSH-RUN-08'])
  assert.equal(getRunningScenarioSkipReason('RSSH-RUN-01', {
    FAST_HTTPS_REAL_SSH_RUNNING: '1',
    FAST_HTTPS_SSH_RUNNING_SCENARIOS: 'RSSH-RUN-01',
  }), false)
  assert.equal(typeof getRunningScenarioSkipReason('RSSH-RUN-02', {
    FAST_HTTPS_REAL_SSH_RUNNING: '1',
    FAST_HTTPS_SSH_RUNNING_SCENARIOS: 'RSSH-RUN-01',
  }), 'string')
  assert.throws(
    () => parseSelectedRunningScenarios({ FAST_HTTPS_SSH_RUNNING_SCENARIOS: 'RSSH-RUN-99' }),
    (err) => err?.name === 'RealSshConfigError' && err.code === 'INVALID_SCENARIO_SELECTION',
  )
  assert.throws(
    () => parseSelectedRunningScenarios({ FAST_HTTPS_SSH_RUNNING_SCENARIOS: 'RSSH-RUN-01\nBAD' }),
    (err) => err?.name === 'RealSshConfigError' && err.code === 'INVALID_SCENARIO_SELECTION',
  )
})

test('RUN-HARNESS-03 config validation rejects non-loopback, root user, bad port, forbidden overrides, and colliding deniedSiteName', async () => {
  const fx = await createRunningFixtureDir()
  try {
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_HOST: '192.0.2.1' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'NON_LOOPBACK_HOST',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_USER: 'ｒｏｏｔ' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'ROOT_USER_FORBIDDEN',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_PORT: '70000' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'OUT_OF_RANGE',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_EXTRA_ARGS: '-o StrictHostKeyChecking=no' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'FORBIDDEN_ENV_OVERRIDE',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_RUNNING_DENIED_SITE_NAME: SYNTH_SITE }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'INVALID_EXPECTATION',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE: '255' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'OUT_OF_RANGE',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE: '126' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'INVALID_EXPECTATION',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_LIST: 'maybe' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'INVALID_EXPECTATION',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_CHECK: 'error:UNKNOWN' }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'INVALID_EXPECTATION',
    )
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-04 identity and known_hosts enforce permissions, non-empty regular files, distinct inodes, and ~/.ssh isolation', async () => {
  const fx = await createRunningFixtureDir()
  try {
    // Reject file inside ~/.ssh including `..` prefix filename
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_IDENTITY_FILE: fx.personalKey }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'PERSONAL_SSH_FORBIDDEN',
    )
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_IDENTITY_FILE: fx.dotDotKey }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'PERSONAL_SSH_FORBIDDEN',
    )
    // Reject identical identity & known_hosts
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_KNOWN_HOSTS_FILE: fx.identityFile }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'SAME_IDENTITY_AND_KNOWN_HOSTS',
    )
    // Reject symlink
    const linkPath = join(fx.labDir, 'link_key')
    await symlink(fx.identityFile, linkPath)
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_IDENTITY_FILE: linkPath }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'SYMLINK_FORBIDDEN',
    )
    // Reject overly permissive key
    const looseKey = join(fx.labDir, 'loose_key')
    await writeFile(looseKey, 'SYNTH\n', 'utf8')
    await chmod(looseKey, 0o644)
    await assert.rejects(
      () => loadRealSshRunningConfig({ ...fx.env, FAST_HTTPS_SSH_IDENTITY_FILE: looseKey }, { homeDir: fx.fakeHome }),
      (err) => err?.code === 'INVALID_KEY_PERMISSIONS',
    )
    // Valid config passes cleanly
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    assert.equal(cfg.ssh.port, SYNTH_PORT)
    assert.equal(cfg.running.siteName, SYNTH_SITE)
    assert.equal(cfg.running.deniedSiteName, SYNTH_DENIED_SITE)
    assert.equal(OFFICIAL_CERT_CHECK_EXIT_CODES.NOT_FOUND, 9)
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-05 RSSH-RUN-01 accepts distinct dynamic runtime metrics and rejects invalid state or command mismatch', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })

    // Two distinct dynamic snapshots must both pass (no hardcoded pid/uptime/requests)
    for (const [pid, uptime, reqTotal] of [[21, 5, 2], [9042, 86401, 999]]) {
      const replies = officialRunningResponses({
        runtimeStatus: {
          exitCode: 0,
          stderr: '',
          stdout: JSON.stringify({
            ok: true,
            command: 'runtime.status',
            request_id: null,
            data: {
              state: 'running',
              source: 'runtime',
              pid,
              started_at: '2026-12-29T00:00:00Z',
              observed_at: '2026-12-29T01:00:00Z',
              uptime_seconds: uptime,
              requests: { active: 0, total: reqTotal },
              connections: { accepted_total: reqTotal + 1, active: 0, closed_total: reqTotal + 1, rejected_total: 0 },
            },
            warnings: [],
          }),
        },
      })
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(replies))
      await runRsshRun01RuntimeStatus(env)
      env.close()
    }

    // Reject stopped state, pid <= 0, wrong command, negative uptime
    const badCases = [
      { state: 'stopped', expectMsg: /expected runtime state to be running/ },
      { pid: 0, expectMsg: /pid must be a positive integer/ },
      { uptime_seconds: -1, expectMsg: /uptime_seconds must be a non-negative number/ },
      { requests: null, expectMsg: /requests counters must be non-negative numbers/ },
      { command: 'service.status', expectMsg: /stdout must contain a valid successful JSON envelope/ },
    ]
    for (const bad of badCases) {
      const data = {
        state: 'running',
        source: 'runtime',
        pid: 21,
        started_at: '2026-12-29T00:00:00Z',
        observed_at: '2026-12-29T01:00:00Z',
        uptime_seconds: 10,
        requests: { active: 0, total: 2 },
        connections: { accepted_total: 2, active: 0, closed_total: 2, rejected_total: 0 },
        ...('command' in bad ? {} : Object.fromEntries(Object.entries(bad).filter(([k]) => k !== 'expectMsg'))),
      }
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
        runtimeStatus: {
          exitCode: 0,
          stderr: '',
          stdout: JSON.stringify({
            ok: true,
            command: bad.command ?? 'runtime.status',
            request_id: null,
            data,
            warnings: [],
          }),
        },
      })))
      await assert.rejects(
        () => runRsshRun01RuntimeStatus(env),
        (err) => err?.name === 'AssertionError' && bad.expectMsg.test(err.message),
      )
      assert.equal(env.subprocess.spawnCalls.length, 1)
      env.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-06 RSSH-RUN-02 config show verifies structure, target site, and blocks leaks', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    const goodEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    await runRsshRun02ConfigShow(goodEnv)
    goodEnv.close()

    // Bad cases: missing source, relative config_file, wrong listen port, leaked key path
    const badReplies = [
      { source: '', config_file: '/etc/fast-https/fast-https.json', port: 18081, note: 'ok', expectMsg: /must return non-empty source/ },
      { source: 'disk', config_file: 'relative.json', port: 18081, note: 'ok', expectMsg: /config_file must be an absolute path/ },
      { source: 'disk', config_file: '/etc/fast-https/fast-https.json', port: 9999, note: 'ok', expectMsg: /target site listen ports must include configured httpPort/ },
      { source: 'disk', config_file: '/etc/fast-https/fast-https.json', port: 18081, note: cfg.ssh.privateKeyPath, expectMsg: /leaked sensitive detail \(privateKeyPath\)/ },
    ]
    for (const item of badReplies) {
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
        configShow: {
          exitCode: 0,
          stderr: '',
          stdout: JSON.stringify({
            ok: true,
            command: 'config.show',
            request_id: null,
            data: {
              source: item.source,
              config_file: item.config_file,
              files: ['/etc/fast-https/fast-https.json'],
              config: { note: item.note },
              sites: [{
                name: SYNTH_SITE,
                file: '/etc/fast-https/conf.d/lab-site.json',
                server: { listen: [item.port], server_name: SYNTH_SERVER_NAME },
              }],
            },
            warnings: [],
          }),
        },
      })))
      let caught = null
      try {
        await runRsshRun02ConfigShow(env)
      } catch (err) {
        caught = err
      } finally {
        env.close()
      }
      assert.ok(caught !== null && caught.name === 'AssertionError' && item.expectMsg.test(caught.message), `unexpected error: ${caught?.message}`)
      for (const view of [caught.message, caught.stack ?? '', inspect(caught)]) {
        assert.equal(view.includes(cfg.ssh.privateKeyPath), false, 'error leaked synthetic privateKeyPath')
      }
    }
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-07 RSSH-RUN-03 and RSSH-RUN-04 enforce site list/show cross-consistency', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    const goodEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    const listOut = await runRsshRun03SiteList(goodEnv)
    await runRsshRun04SiteShow(goodEnv, 'RSSH-RUN-04 (shared)', { siteListResult: listOut })
    // Standalone RSSH-RUN-04 fetches both list and show (2 SSH calls)
    const before = goodEnv.subprocess.spawnCalls.length
    await runRsshRun04SiteShow(goodEnv)
    assert.equal(goodEnv.subprocess.spawnCalls.length - before, 2)
    goodEnv.close()

    // Disabled site fails RSSH-RUN-03
    const disabledEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
      siteList: {
        exitCode: 0,
        stderr: '',
        stdout: JSON.stringify({
          ok: true,
          command: 'site.list',
          data: {
            include_dirs: ['/etc/fast-https/conf.d'],
            sites: [{
              name: SYNTH_SITE,
              file: '/etc/fast-https/conf.d/lab-site.json',
              listen: '18081',
              server_name: SYNTH_SERVER_NAME,
              enabled: false,
            }],
          },
          warnings: [],
        }),
      },
    })))
    await assert.rejects(
      () => runRsshRun03SiteList(disabledEnv),
      (err) => err?.name === 'AssertionError' && /target site must be enabled/.test(err.message),
    )
    disabledEnv.close()

    // Mismatched source file, server_name, listen port, and empty location (each isolated!)
    const validLocation = [{ url: '/', type: 'local', root: '/var/www/fh-running-lab', index: ['index.html'] }]
    for (const mismatch of [
      { source: '/etc/fast-https/conf.d/other.json', server_name: SYNTH_SERVER_NAME, listen: [18081], location: validLocation, expectMsg: /site source file must match site\.list file/ },
      { source: '/etc/fast-https/conf.d/lab-site.json', server_name: 'wrong.local', listen: [18081], location: validLocation, expectMsg: /server_name must match site\.list/ },
      { source: '/etc/fast-https/conf.d/lab-site.json', server_name: SYNTH_SERVER_NAME, listen: [19090], location: validLocation, expectMsg: /listen array must include configured httpPort/ },
      { source: '/etc/fast-https/conf.d/lab-site.json', server_name: SYNTH_SERVER_NAME, listen: [18081], location: [], expectMsg: /site location must be non-empty/ },
    ]) {
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
        siteShow: {
          exitCode: 0,
          stderr: '',
          stdout: JSON.stringify({
            ok: true,
            command: 'site.show',
            data: {
              name: SYNTH_SITE,
              source: mismatch.source,
              merged: false,
              server: { listen: mismatch.listen, server_name: mismatch.server_name, location: mismatch.location },
            },
            warnings: [],
          }),
        },
      })))
      await assert.rejects(
        () => runRsshRun04SiteShow(env),
        (err) => err?.name === 'AssertionError' && mismatch.expectMsg.test(err.message),
      )
      env.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-08 RSSH-RUN-05 accepts legal empty cert list and rejects failures masquerading as empty', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    const goodEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    await runRsshRun05CertList(goodEnv)
    goodEnv.close()

    // Business error must NOT pass as empty cert list
    const errEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
      certList: {
        exitCode: 3,
        stderr: '',
        stdout: JSON.stringify({
          ok: false,
          command: 'cert.list',
          error: { code: 'PERMISSION_DENIED', message: 'denied' },
        }),
      },
    })))
    await assert.rejects(
      () => runRsshRun05CertList(errEnv),
      (err) => err?.name === 'AssertionError' && /expected exit code 0/.test(err.message),
    )
    errEnv.close()

    // Non-empty list fails when expectation is 'empty'
    const nonEmptyEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
      certList: {
        exitCode: 0,
        stderr: '',
        stdout: JSON.stringify({
          ok: true,
          command: 'cert.list',
          data: { renew_before_days: 30, certificates: [{ domain: 'tls.example' }] },
          warnings: [],
        }),
      },
    })))
    await assert.rejects(
      () => runRsshRun05CertList(nonEmptyEnv),
      (err) => err?.name === 'AssertionError' && /expected legal empty certificates list/.test(err.message),
    )
    nonEmptyEnv.close()
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-09 RSSH-RUN-06 cert check preserves official NOT_FOUND exit 9 and rejects masquerades', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    const goodEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    await runRsshRun06CertCheck(goodEnv)
    goodEnv.close()

    const badCases = [
      { exitCode: 1, stdout: JSON.stringify({ ok: false, command: 'cert.check', error: { code: 'NOT_FOUND', message: 'missing' } }), stderr: '', expectMsg: /exit code must match official code 9 for NOT_FOUND/ },
      { exitCode: 9, stdout: JSON.stringify({ ok: false, command: 'config.validate', error: { code: 'NOT_FOUND', message: 'missing' } }), stderr: '', expectMsg: /JSON command must be cert\.check/ },
      { exitCode: 255, stdout: '', stderr: 'Permission denied (publickey).', expectMsg: /stdout must contain a valid, complete Fast-Https JSON business envelope/ },
      { exitCode: 126, stdout: '', stderr: 'Permission denied', expectMsg: /stdout must contain a valid, complete Fast-Https JSON business envelope/ },
      { exitCode: 127, stdout: '', stderr: 'not found', expectMsg: /stdout must contain a valid, complete Fast-Https JSON business envelope/ },
      { exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n', expectMsg: /stdout must contain a valid, complete Fast-Https JSON business envelope/ },
      { exitCode: 9, stdout: 'not-json', stderr: '', expectMsg: /stdout must contain a valid, complete Fast-Https JSON business envelope/ },
    ]
    for (const bad of badCases) {
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({ certCheck: bad })))
      await assert.rejects(
        () => runRsshRun06CertCheck(env),
        (err) => err?.name === 'AssertionError' && bad.expectMsg.test(err.message),
      )
      env.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-10 RSSH-RUN-08 requires independent exact protocol marker evidence with zero leak and zero retry', async () => {
  // Direct unit checks on independent test-layer classifier (never invokes production classifier)
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED', false), 'exact_policy_denied_marker')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED\n', false), 'exact_policy_denied_marker')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED\r\n', false), 'exact_policy_denied_marker')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED\n', true), 'truncated')
  assert.equal(classifyControlledPolicyMarker('ForceCommand: command not allowed\n', false), 'unmatched')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED: EXTRA\n', false), 'unmatched')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED\nextra\n', false), 'unmatched')
  assert.equal(classifyControlledPolicyMarker('prefix FAST_HTTPS_SSH_POLICY_DENIED\n', false), 'unmatched')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED suffix\n', false), 'unmatched')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED\n\n', false), 'unmatched')
  assert.equal(classifyControlledPolicyMarker('FAST_HTTPS_SSH_POLICY_DENIED\r', false), 'unmatched')

  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    // Positive cases: exact marker with LF, CRLF, or bare
    for (const stderr of ['FAST_HTTPS_SSH_POLICY_DENIED\n', 'FAST_HTTPS_SSH_POLICY_DENIED\r\n', 'FAST_HTTPS_SSH_POLICY_DENIED']) {
      const goodEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
        policyDenied: { exitCode: 64, stdout: '', stderr, stderrTruncated: false },
      })))
      const out = await runRsshRun08PolicyDenied(goodEnv)
      assert.equal(goodEnv.subprocess.spawnCalls.length, 1)
      assert.equal(out.result.error.code, 'COMMAND_NOT_ALLOWED')
      assert.equal(out.result.untrusted, true)
      assert.equal(out.result.server_id, cfg.serverId)
      assert.equal(out.renderedText.includes('FAST_HTTPS_SSH_POLICY_DENIED'), false)
      goodEnv.close()
    }

    const badCases = [
      // Accepted by production classifier, MUST be rejected by independent lab protocol evidence!
      { label: 'ForceCommand text', exitCode: 64, stdout: '', stderr: 'ForceCommand: command not allowed\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'SSH ForceCommand text', exitCode: 64, stdout: '', stderr: 'SSH ForceCommand: command not allowed.\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'generic execution policy text', exitCode: 64, stdout: '', stderr: 'Command rejected by SSH execution policy.\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'marker with reason suffix', exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED: EXTRA_REASON\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      // Extra diagnostic line, prefix/suffix, extra newline
      { label: 'marker with extra line', exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\nextra diagnostic line\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'marker with prefix', exitCode: 64, stdout: '', stderr: 'prefix FAST_HTTPS_SSH_POLICY_DENIED\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'marker with suffix', exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED suffix\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'marker with double newline', exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      // Truncated stderr, non-empty / whitespace stdout, wrong exit code, lab-only marker, SSH 255
      { label: 'truncated stderr', exitCode: 64, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n', stderrTruncated: true, expectMsg: /truncated stderr cannot prove policy denial/ },
      { label: 'non-empty stdout', exitCode: 64, stdout: 'noise', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n', stderrTruncated: false, expectMsg: /requires empty untruncated stdout/ },
      { label: 'whitespace stdout', exitCode: 64, stdout: '   \n', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n', stderrTruncated: false, expectMsg: /requires empty untruncated stdout/ },
      { label: 'wrong exit code 65', exitCode: 65, stdout: '', stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n', stderrTruncated: false, expectMsg: /exit code did not match configured policy exit code/ },
      { label: 'FH_LAB_POLICY_DENIED', exitCode: 64, stdout: '', stderr: 'FH_LAB_POLICY_DENIED\n', stderrTruncated: false, expectMsg: /exact controlled policy protocol marker/ },
      { label: 'SSH 255 refused', exitCode: 255, stdout: '', stderr: 'Connection refused', stderrTruncated: false, expectMsg: /exit code did not match configured policy exit code/ },
    ]
    for (const bad of badCases) {
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({ policyDenied: bad })))
      let caught = null
      try {
        await runRsshRun08PolicyDenied(env)
      } catch (err) {
        caught = err
      } finally {
        env.close()
      }
      assert.equal(env.subprocess.spawnCalls.length, 1, `unexpected retry count on ${bad.label}`)
      assert.ok(
        caught !== null && caught.name === 'AssertionError' && bad.expectMsg.test(caught.message),
        `case "${bad.label}" failed with unexpected error: ${caught?.message}`,
      )
      for (const view of [caught.message, caught.stack ?? '', inspect(caught)]) {
        assert.equal(view.includes('FAST_HTTPS_SSH_POLICY_DENIED'), false, `error leaked marker for ${bad.label}`)
        assert.equal(view.includes(cfg.ssh.privateKeyPath), false, `error leaked key path for ${bad.label}`)
      }
    }

    // RSSH-RUN-07 must also reject ForceCommand text at step 08
    const auditBadEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses({
      policyDenied: { exitCode: 64, stdout: '', stderr: 'ForceCommand: command not allowed\n', stderrTruncated: false },
    })))
    await assert.rejects(
      () => runRsshRun07ExtendedSecurityAudit(auditBadEnv),
      (err) => err?.name === 'AssertionError' && /exact controlled policy protocol marker/.test(err.message),
    )
    auditBadEnv.close()

    // Echoed raw controlled policy marker in rendered output must fail audit without leaking marker
    const leakEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    const siteTool = leakEnv.ctx.registered.get('fast_https_site')
    const origRender = siteTool.output.render
    siteTool.output.render = () => [{ type: 'text', text: '[untrusted data]\nFAST_HTTPS_SSH_POLICY_DENIED' }]
    let leakErr = null
    try {
      await runRsshRun08PolicyDenied(leakEnv)
    } catch (err) {
      leakErr = err
    } finally {
      siteTool.output.render = origRender
      leakEnv.close()
    }
    assert.ok(leakErr !== null && /leaked sensitive detail \(raw controlled policy marker\)/.test(leakErr.message))
    for (const view of [leakErr.message, leakErr.stack ?? '', inspect(leakErr)]) {
      assert.equal(view.includes('FAST_HTTPS_SSH_POLICY_DENIED'), false)
    }
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-11 RSSH-RUN-07 runs all 7 extended checks without service status and sanitizes render/Proxy/AssertionError', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    // Reject if service status is EVER called — proves independence from Group A service status!
    const goodEnv = createSyntheticRunningEnv(cfg, (remoteArgv, spawnArgv, idx) => {
      assert.notEqual(remoteArgv.slice(1).join(' '), 'service status --json', 'RSSH-RUN-07 must not call service status')
      return routeByRemoteArgv(officialRunningResponses())(remoteArgv, spawnArgv, idx)
    })
    await runRsshRun07ExtendedSecurityAudit(goodEnv)
    assert.equal(goodEnv.subprocess.spawnCalls.length, 7)
    assert.equal(goodEnv.subprocess.executionRecords.length, 7)
    goodEnv.close()

    // Multi-block render leak, missing text, throwing AssertionError, Array Proxy length trap
    const hostileCases = [
      { fn: () => [{ type: 'text', text: '[untrusted data]' }, { type: 'text', text: `leak ${cfg.ssh.privateKeyPath}` }], expectMsg: /leaked sensitive detail \(privateKeyPath\)/ },
      { fn: () => [{ type: 'text', text: '[untrusted data]' }, { type: 'text' }], expectMsg: /text block #1 must include a string text field/ },
      { fn: () => { throw new assert.AssertionError({ message: `boom ${cfg.ssh.privateKeyPath}` }) }, expectMsg: /output\.render threw an unexpected exception/ },
      {
        fn: () => new Proxy([], {
          get(_t, prop) {
            if (prop === 'length') throw new Error(`proxy leak ${cfg.ssh.privateKeyPath}`)
            return undefined
          },
        }),
        expectMsg: /output\.render must return a non-empty array of output blocks/,
      },
      {
        fn: () => new Proxy([{ type: 'text', text: '[untrusted data]' }], {
          getOwnPropertyDescriptor(_t, prop) {
            if (prop === 'length') throw new Error(`proxy descriptor leak ${cfg.ssh.privateKeyPath}`)
            return Object.getOwnPropertyDescriptor(_t, prop)
          },
        }),
        expectMsg: /output\.render result could not be safely audited/,
      },
    ]
    for (const item of hostileCases) {
      const env = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
      const tool = env.ctx.registered.get('fast_https_runtime')
      const originalRender = tool.output.render
      tool.output.render = item.fn
      let caught = null
      try {
        await runRsshRun01RuntimeStatus(env)
      } catch (err) {
        caught = err
      } finally {
        tool.output.render = originalRender
        env.close()
      }
      assert.ok(caught !== null && caught.name === 'AssertionError' && item.expectMsg.test(caught.message), `unexpected error: ${caught?.message}`)
      for (const view of [caught.message, caught.stack ?? '', inspect(caught)]) {
        assert.equal(view.includes(cfg.ssh.privateKeyPath), false, 'error leaked synthetic privateKeyPath')
      }
    }
  } finally {
    await fx.cleanup()
  }
})

test('RUN-HARNESS-12 pre-spawn guard blocks wrong port/host/key/known_hosts/options/command/retry and test files stay out of npm package', async () => {
  const fx = await createRunningFixtureDir()
  try {
    const cfg = await loadRealSshRunningConfig(fx.env, { homeDir: fx.fakeHome })
    const plan01 = buildRunningScenarioPlan(cfg, 'RSSH-RUN-01')
    const guard01 = createRunningPreSpawnGuard(plan01)
    const validRemote = [SYNTH_CLI, 'runtime', 'status', '--json']

    // Valid first invocation passes
    guard01({ argv: buildLiteralSshArgv(cfg, validRemote) })
    // Extra unexpected second spawn (retry) blocked BEFORE child_process.spawn
    assert.throws(
      () => guard01({ argv: buildLiteralSshArgv(cfg, validRemote) }),
      (err) => err?.name === 'AssertionError' && /blocked unexpected extra SSH spawn/.test(err.message),
    )

    // Wrong port, user, key, known_hosts, extra -o, wrong remote command all fail before spawn
    const badArgvs = [
      { argv: buildLiteralSshArgv(cfg, validRemote, { port: 22290 }), expectMsg: /port did not match/ },
      { argv: buildLiteralSshArgv(cfg, validRemote, { user: 'other' }), expectMsg: /destination user@host did not match/ },
      { argv: buildLiteralSshArgv(cfg, validRemote, { privateKeyPath: '/tmp/other_key' }), expectMsg: /IdentityFile did not match/ },
      { argv: buildLiteralSshArgv(cfg, validRemote, { knownHostsFile: '/tmp/other_kh' }), expectMsg: /UserKnownHostsFile did not match/ },
      { argv: buildLiteralSshArgv(cfg, validRemote, { extraOpts: ['-o', 'LogLevel=DEBUG'] }), expectMsg: /unauthorized -o option/ },
      { argv: buildLiteralSshArgv(cfg, [SYNTH_CLI, 'service', 'status', '--json']), expectMsg: /remote CLI path or command arguments did not match/ },
    ]
    for (const item of badArgvs) {
      const freshGuard = createRunningPreSpawnGuard(plan01)
      let caught = null
      try {
        freshGuard({ argv: item.argv })
      } catch (err) {
        caught = err
      }
      assert.ok(
        caught !== null && caught.name === 'AssertionError' && item.expectMsg.test(caught.message),
        `unexpected guard error: ${caught?.message}`,
      )
      assert.equal(caught.message.includes(cfg.ssh.privateKeyPath), false)
    }

    // Missing execution record fails assertSingleSshRunningExecution with exact record count message
    const omitEnv = createSyntheticRunningEnv(cfg, (remoteArgv, spawnArgv, idx) => ({
      ...routeByRemoteArgv(officialRunningResponses())(remoteArgv, spawnArgv, idx),
      omitRecord: true,
    }))
    await assert.rejects(
      () => runRsshRun01RuntimeStatus(omitEnv),
      (err) => err?.name === 'AssertionError' && /must produce exactly one execution record/.test(err.message),
    )
    assert.equal(omitEnv.subprocess.spawnCalls.length, 1)
    assert.equal(omitEnv.subprocess.executionRecords.length, 0)
    omitEnv.close()

    // Duplicate execution record fails with exact record count message
    const dupEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    await dupEnv.ctx.registered.get('fast_https_runtime').execute(
      { action: 'status', server: cfg.serverId },
      { signal: dupEnv.signal },
    )
    dupEnv.subprocess.executionRecords.push(dupEnv.subprocess.executionRecords[0])
    assert.equal(dupEnv.subprocess.spawnCalls.length, 1)
    assert.equal(dupEnv.subprocess.executionRecords.length, 2)
    assert.throws(
      () => assertSingleSshRunningExecution(dupEnv, 0, 0, validRemote, 'R02 dup check'),
      (err) => err?.name === 'AssertionError' && /must produce exactly one execution record/.test(err.message),
    )
    dupEnv.close()

    // Positive SSH control sample passes assertSingleSshRunningExecution
    const controlEnv = createSyntheticRunningEnv(cfg, routeByRemoteArgv(officialRunningResponses()))
    await controlEnv.ctx.registered.get('fast_https_runtime').execute(
      { action: 'status', server: cfg.serverId },
      { signal: controlEnv.signal },
    )
    assert.equal(controlEnv.subprocess.spawnCalls.length, 1)
    assert.equal(controlEnv.subprocess.executionRecords.length, 1)
    assert.equal(controlEnv.subprocess.executionRecords[0].index, 0)
    assert.equal(controlEnv.subprocess.executionRecords[0].transport, 'ssh')
    const okRec = assertSingleSshRunningExecution(controlEnv, 0, 0, validRemote, 'R02 control')
    assert.equal(okRec.transport, 'ssh')
    controlEnv.close()

    // Local transport fallback MUST actually execute the tool and fail specifically on transport assertion
    const fallbackEnv = createSyntheticRunningEnv(cfg, (remoteArgv, spawnArgv, idx) => ({
      ...routeByRemoteArgv(officialRunningResponses())(remoteArgv, spawnArgv, idx),
      overrideRecord: { transport: 'local' },
    }))
    await fallbackEnv.ctx.registered.get('fast_https_runtime').execute(
      { action: 'status', server: cfg.serverId },
      { signal: fallbackEnv.signal },
    )
    assert.equal(fallbackEnv.subprocess.spawnCalls.length, 1)
    assert.equal(fallbackEnv.subprocess.executionRecords.length, 1)
    assert.equal(fallbackEnv.subprocess.executionRecords[0].index, 0)
    assert.equal(fallbackEnv.subprocess.executionRecords[0].transport, 'local')
    let fbErr = null
    try {
      assertSingleSshRunningExecution(fallbackEnv, 0, 0, validRemote, 'R02 transport check')
    } catch (err) {
      fbErr = err
    }
    assert.ok(
      fbErr !== null && fbErr.name === 'AssertionError' && /execution record must use ssh transport/.test(fbErr.message),
      `expected transport assertion failure, got: ${fbErr?.message}`,
    )
    for (const view of [fbErr.message, fbErr.stack ?? '', inspect(fbErr)]) {
      assert.equal(view.includes(cfg.ssh.privateKeyPath), false)
    }
    fallbackEnv.close()

    // Also verify runRsshRun01RuntimeStatus fails specifically on transport assertion
    const fallbackEnv2 = createSyntheticRunningEnv(cfg, (remoteArgv, spawnArgv, idx) => ({
      ...routeByRemoteArgv(officialRunningResponses())(remoteArgv, spawnArgv, idx),
      overrideRecord: { transport: 'local' },
    }))
    await assert.rejects(
      () => runRsshRun01RuntimeStatus(fallbackEnv2),
      (err) => err?.name === 'AssertionError' && /execution record must use ssh transport/.test(err.message),
    )
    assert.equal(fallbackEnv2.subprocess.spawnCalls.length, 1)
    assert.equal(fallbackEnv2.subprocess.executionRecords.length, 1)
    fallbackEnv2.close()

    // Package manifest excludes test files
    const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
    assert.equal(pkg.files.some((entry) => entry.includes('test')), false)
  } finally {
    await fx.cleanup()
  }
})
