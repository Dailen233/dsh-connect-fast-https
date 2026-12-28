/**
 * Offline regression tests for the real SSH failure-scenario integration test
 * harness (`test/real-ssh-failure-harness.js` and
 * `test/real-ssh-failure.integration.test.js`).
 *
 * Runs unconditionally in ordinary CI using temporary directories, placeholder
 * files, and synthetic subprocess stubs. Never connects to the network, never
 * launches ssh, never touches ~/.ssh, and never reads real private keys.
 */

import assert from 'node:assert/strict'
import { chmod, link, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { test } from 'node:test'
import { inspect } from 'node:util'
import { ErrorCodes } from '../lib/cli/errors.js'
import { toAbortError } from '../lib/cli/spawn.js'
import {
  assertCapturedSshInvocationArgv,
  assertNoFailureSensitiveLeak,
  buildConfiguredFailureAuditPlans,
  buildFailureLabServers,
  buildFailureScenarioPlan,
  createFailurePreSpawnGuard,
  deriveFailureTargetConfig,
  FAILURE_SCENARIO_IDS,
  getFailureScenarioSkipReason,
  isRealSshFailuresEnabled,
  loadRealSshFailureConfig,
  parseSelectedFailureScenarios,
  REAL_SSH_FAILURES_SKIP_REASON,
  runRsshErr01UnknownHostKey,
  runRsshErr02ChangedHostKey,
  runRsshErr03ConnectionRefused,
  runRsshErr04ConnectTimeout,
  runRsshErr05OverallTimeout,
  runRsshErr06RemoteCliMissing,
  runRsshErr07RemoteCliNotExecutable,
  runRsshErr08RemotePolicyDenied,
  runRsshErr09RemoteUnknownFailure,
  runRsshErr10BusinessError,
  runRsshErr11UserAbort,
  runRsshErr12SensitiveProtectionAudit,
} from './real-ssh-failure-harness.js'
import { RealSshConfigError } from './real-ssh-harness.js'
import {
  classifyHostKeyDiagnostic,
  createRealSubprocess,
  extractRemoteArgv,
  mountPluginForTest,
  summarizeSubprocessExecution,
} from './real-subprocess-helper.js'

/**
 * Create isolated synthetic fixture files and env vars for all failure scenarios.
 */
async function createFailureFixtureEnv() {
  const dir = await mkdtemp(join(tmpdir(), 'fh-ssh-fail-harness-'))
  const fakeHome = join(dir, 'home')
  const fakePersonalSsh = join(fakeHome, '.ssh')
  await mkdir(fakePersonalSsh, { recursive: true })

  const keyFile = join(dir, 'isolated_fail_key_placeholder')
  const trustedKh = join(dir, 'isolated_trusted_known_hosts')
  const unknownKh = join(dir, 'isolated_unknown_known_hosts')
  const changedKh = join(dir, 'isolated_changed_known_hosts')

  await writeFile(keyFile, 'PLACEHOLDER-NOT-A-REAL-KEY\n', { mode: 0o600 })
  await chmod(keyFile, 0o600)
  await writeFile(trustedKh, '[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITrustedPlaceholder\n', { mode: 0o644 })
  await writeFile(unknownKh, '[127.0.0.1]:2999 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherHostPlaceholder\n', { mode: 0o644 })
  await writeFile(changedKh, '[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMismatchedPlaceholder\n', { mode: 0o644 })

  const env = {
    FAST_HTTPS_REAL_SSH_FAILURES: '1',
    FAST_HTTPS_SSH_HOST: '127.0.0.1',
    FAST_HTTPS_SSH_PORT: '2222',
    FAST_HTTPS_SSH_USER: 'fhreader',
    FAST_HTTPS_SSH_IDENTITY_FILE: keyFile,
    FAST_HTTPS_SSH_KNOWN_HOSTS_FILE: trustedKh,
    FAST_HTTPS_SSH_CLI_PATH: '/usr/bin/fast-https',
    FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE: unknownKh,
    FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE: changedKh,
    FAST_HTTPS_SSH_FAILURE_REFUSED_PORT: '22291',
    FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT: '22292',
    FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_SECS: '1',
    FAST_HTTPS_SSH_FAILURE_SLOW_PORT: '22293',
    FAST_HTTPS_SSH_FAILURE_OVERALL_TIMEOUT_SECS: '1',
    FAST_HTTPS_SSH_FAILURE_MISSING_CLI_PATH: '/nonexistent/fast-https-missing',
    FAST_HTTPS_SSH_FAILURE_NONEXEC_CLI_PATH: '/opt/fh-lab/nonexec-fast-https',
    FAST_HTTPS_SSH_FAILURE_POLICY_PORT: '22294',
    FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_PORT: '22295',
    FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE: 'CONFIG_INVALID',
    FAST_HTTPS_SSH_FAILURE_ABORT_PORT: '22296',
    FAST_HTTPS_SSH_FAILURE_ABORT_AFTER_MS: '25',
  }

  return {
    dir,
    fakeHome,
    fakePersonalSsh,
    keyFile,
    trustedKh,
    unknownKh,
    changedKh,
    env,
    async cleanup() {
      await rm(dir, { recursive: true, force: true })
    },
  }
}

/**
 * Create a synthetic subprocess adapter mirroring `createRealSubprocess`'s
 * `executionRecords` contract so failure-harness runners can be tested offline
 * with both valid failure samples and intentionally deceptive wrong samples.
 */
function createSyntheticFailureEnv(targetCfg, responder, options = {}) {
  const resolveCalls = []
  const spawnCalls = []
  const executionRecords = []
  const terminateRequests = new Set()

  const subprocess = {
    resolveCalls,
    spawnCalls,
    executionRecords,
    terminateRequests,
    activeCount: 0,
    async resolveExecutable(command) {
      resolveCalls.push(command)
      return command.startsWith('/') ? command : `/usr/bin/${command}`
    },
    spawn({ argv, signal }) {
      const callIndex = spawnCalls.length
      spawnCalls.push([...argv])
      const isSshInvocation = basename(argv[0]) === 'ssh' && argv.includes('--')
      const remoteArgv = isSshInvocation ? extractRemoteArgv(argv) : [...argv]
      const spec = responder({ argv, remoteArgv, isSshInvocation, callIndex })

      if (spec.hang) {
        let terminated = false
        let settled = false
        let resolveDone = () => {}
        const done = new Promise((resolve) => { resolveDone = resolve })
        const settleHang = () => {
          if (settled) return
          settled = true
          if (!spec.omitRecordOnTerminate) {
            executionRecords.push(summarizeSubprocessExecution({
              index: callIndex,
              transport: isSshInvocation ? 'ssh' : 'local',
              remoteArgv,
              localExecutable: isSshInvocation ? null : argv[0],
              exitCode: null,
              signal: 'SIGTERM',
              spawnError: false,
              terminated,
              stdout: spec.stdout ?? '',
              stderr: spec.stderr ?? '',
              stdoutTruncated: Boolean(spec.stdoutTruncated),
              stderrTruncated: Boolean(spec.stderrTruncated),
            }))
          }
          resolveDone({ exitCode: null, signal: 'SIGTERM' })
        }
        const terminate = () => {
          terminated = true
          terminateRequests.add(callIndex)
          if (spec.ignoreTerminate) return
          setTimeout(settleHang, spec.terminateDelayMs ?? 10).unref?.()
        }
        signal?.addEventListener('abort', terminate, { once: true })
        return {
          done,
          terminate,
          collected: {
            stdout: { readFrom: () => ({ text: spec.stdout ?? '', nextOffset: 0, lossy: Boolean(spec.stdoutTruncated) }) },
            stderr: { readFrom: () => ({ text: spec.stderr ?? '', nextOffset: 0, lossy: Boolean(spec.stderrTruncated) }) },
          },
        }
      }

      const stdout = spec.stdout ?? ''
      const stderr = spec.stderr ?? ''
      const exitCode = spec.exitCode ?? 0
      const termSignal = spec.signal ?? null
      const stdoutTruncated = Boolean(spec.stdoutTruncated)
      const stderrTruncated = Boolean(spec.stderrTruncated)

      const record = summarizeSubprocessExecution({
        index: callIndex,
        transport: isSshInvocation ? 'ssh' : 'local',
        remoteArgv,
        localExecutable: isSshInvocation ? null : argv[0],
        exitCode,
        signal: termSignal,
        spawnError: Boolean(spec.spawnError),
        terminated: Boolean(spec.terminated),
        stdout,
        stderr,
        stdoutTruncated,
        stderrTruncated,
      })
      executionRecords.push(record)

      const done = spec.rejectWith
        ? Promise.reject(spec.rejectWith)
        : (spec.delayMs
          ? new Promise((resolve) => setTimeout(() => resolve({ exitCode, signal: termSignal }), spec.delayMs).unref?.())
          : Promise.resolve({ exitCode, signal: termSignal }))

      return {
        done,
        terminate() {},
        collected: {
          stdout: { readFrom: () => ({ text: stdout, nextOffset: stdout.length, lossy: stdoutTruncated }) },
          stderr: { readFrom: () => ({ text: stderr, nextOffset: stderr.length, lossy: stderrTruncated }) },
        },
      }
    },
    async cleanup() {},
  }

  const mountedCommandTimeoutSecs = options.commandTimeoutSecs ?? targetCfg.commandTimeoutSecs
  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: mountedCommandTimeoutSecs,
      servers: buildFailureLabServers(targetCfg),
    },
  })

  return {
    cfg: targetCfg,
    ctx,
    subprocess,
    mountedCommandTimeoutSecs,
    signal: new AbortController().signal,
    maxBoundedWaitMs: options.maxBoundedWaitMs,
    skipKnownHostsHash: options.skipKnownHostsHash ?? false,
    async close() {
      ctx.teardown()
      await subprocess.cleanup()
    },
  }
}

test('FAIL-HARNESS-01 independent gate stays closed unless FAST_HTTPS_REAL_SSH_FAILURES is strictly "1" and ignores FAST_HTTPS_REAL_SSH=1', async () => {
  for (const env of [
    {},
    { FAST_HTTPS_REAL_SSH: '1' },
    { FAST_HTTPS_REAL_SSH: '1', FAST_HTTPS_REAL_SSH_FAILURES: '' },
    { FAST_HTTPS_REAL_SSH: '1', FAST_HTTPS_REAL_SSH_FAILURES: '0' },
    { FAST_HTTPS_REAL_SSH: '1', FAST_HTTPS_REAL_SSH_FAILURES: 'true' },
    { FAST_HTTPS_REAL_SSH: '1', FAST_HTTPS_REAL_SSH_FAILURES: '1 ' },
  ]) {
    assert.equal(isRealSshFailuresEnabled(env), false)
    for (const id of FAILURE_SCENARIO_IDS) {
      assert.equal(getFailureScenarioSkipReason(id, env), REAL_SSH_FAILURES_SKIP_REASON)
    }
    await assert.rejects(
      () => loadRealSshFailureConfig(env),
      (error) => error instanceof RealSshConfigError && error.code === 'NOT_ENABLED',
    )
  }
  assert.equal(isRealSshFailuresEnabled({ FAST_HTTPS_REAL_SSH_FAILURES: '1' }), true)
})

test('FAIL-HARNESS-02 scenario selection supports ALL, strict subset, and rejects unknown IDs', () => {
  const all = parseSelectedFailureScenarios({ FAST_HTTPS_REAL_SSH_FAILURES: '1' })
  assert.equal(all.size, 12)

  const subsetEnv = {
    FAST_HTTPS_REAL_SSH_FAILURES: '1',
    FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-01, rssh-err-06',
  }
  const subset = parseSelectedFailureScenarios(subsetEnv)
  assert.deepEqual([...subset].sort(), ['RSSH-ERR-01', 'RSSH-ERR-06'])
  assert.equal(getFailureScenarioSkipReason('RSSH-ERR-01', subsetEnv), false)
  assert.equal(getFailureScenarioSkipReason('RSSH-ERR-06', subsetEnv), false)
  assert.match(String(getFailureScenarioSkipReason('RSSH-ERR-02', subsetEnv)), /not selected/)

  assert.throws(
    () => parseSelectedFailureScenarios({
      FAST_HTTPS_REAL_SSH_FAILURES: '1',
      FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-99',
    }),
    (error) => error instanceof RealSshConfigError && error.code === 'INVALID_SCENARIO_SELECTION',
  )
})

test('FAIL-HARNESS-03 illegal targets, duplicate ports, and forbidden env overrides fail safely without echoing values', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    // Non-loopback host rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig({ ...fx.env, FAST_HTTPS_SSH_HOST: '192.0.2.50' }, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-06' }),
      (error) => error instanceof RealSshConfigError && error.code === 'NON_LOOPBACK_HOST' && !error.message.includes('192.0.2.50'),
    )

    // Root user rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig({ ...fx.env, FAST_HTTPS_SSH_USER: 'root' }, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-06' }),
      (error) => error instanceof RealSshConfigError && error.code === 'ROOT_USER_FORBIDDEN',
    )

    // Refused port equal to base port rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig({ ...fx.env, FAST_HTTPS_SSH_FAILURE_REFUSED_PORT: '2222' }, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-03' }),
      (error) => error instanceof RealSshConfigError && error.code === 'INVALID_FAILURE_PORT',
    )

    // Connect timeout port equal to base port rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig({ ...fx.env, FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT: '2222' }, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-04' }),
      (error) => error instanceof RealSshConfigError && error.code === 'INVALID_FAILURE_PORT',
    )

    // Forbidden override env vars rejected.
    for (const key of ['FAST_HTTPS_SSH_PASSWORD', 'FAST_HTTPS_SSH_DISABLE_HOST_KEY_CHECK', 'FAST_HTTPS_SSH_EXTRA_ARGS']) {
      await assert.rejects(
        () => loadRealSshFailureConfig({ ...fx.env, [key]: 'bad-secret-value' }, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-06' }),
        (error) => error instanceof RealSshConfigError && error.code === 'FORBIDDEN_ENV_OVERRIDE' && !error.message.includes('bad-secret-value'),
      )
    }

    // Invalid business error code rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig({ ...fx.env, FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE: 'ANY_ERROR' }, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-10' }),
      (error) => error instanceof RealSshConfigError && error.code === 'INVALID_EXPECTATION',
    )
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-04 identity and known_hosts fixtures enforce permissions, non-empty regular files, distinct inodes, and ~/.ssh isolation', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    // Valid full config passes.
    const cfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    assert.equal(cfg.ssh.host, '127.0.0.1')
    assert.equal(cfg.scenarios.unknownHostKey.knownHostsFile, fx.unknownKh)
    assert.equal(cfg.scenarios.changedHostKey.knownHostsFile, fx.changedKh)

    // Overly permissive identity key rejected.
    await chmod(fx.keyFile, 0o644)
    await assert.rejects(
      () => loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-06' }),
      (error) => error instanceof RealSshConfigError && error.code === 'INVALID_KEY_PERMISSIONS' && !error.message.includes(fx.keyFile),
    )
    await chmod(fx.keyFile, 0o600)

    // Unknown known_hosts pointing to trusted known_hosts rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE: fx.trustedKh },
        { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-01' },
      ),
      (error) => error instanceof RealSshConfigError && error.code === 'SAME_KNOWN_HOSTS_FIXTURE' && !error.message.includes(fx.trustedKh),
    )

    // Hardlink to trusted known_hosts also rejected.
    const hardlinkedKh = join(fx.dir, 'hardlinked_trusted_kh')
    await link(fx.trustedKh, hardlinkedKh)
    await assert.rejects(
      () => loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE: hardlinkedKh },
        { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-02' },
      ),
      (error) => error instanceof RealSshConfigError && error.code === 'SAME_KNOWN_HOSTS_FIXTURE',
    )

    // Unknown and changed known_hosts pointing to same file rejected when both active.
    await assert.rejects(
      () => loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE: fx.unknownKh },
        { homeDir: fx.fakeHome },
      ),
      (error) => error instanceof RealSshConfigError && error.code === 'SAME_KNOWN_HOSTS_FIXTURE',
    )

    // Personal ~/.ssh dot-dot filename rejected.
    const dotDotKh = join(fx.fakePersonalSsh, '..known_hosts')
    await writeFile(dotDotKh, '[127.0.0.1]:2222 ssh-ed25519 AAAA\n')
    await assert.rejects(
      () => loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE: dotDotKh },
        { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-01' },
      ),
      (error) => error instanceof RealSshConfigError && error.code === 'PERSONAL_SSH_FORBIDDEN' && !error.message.includes(dotDotKh),
    )

    // Symlink fixture rejected.
    const symKh = join(fx.dir, 'sym_kh')
    await symlink(fx.unknownKh, symKh)
    await assert.rejects(
      () => loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE: symKh },
        { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-01' },
      ),
      (error) => error instanceof RealSshConfigError && error.code === 'SYMLINK_FORBIDDEN',
    )

    // /dev/null bypass rejected.
    await assert.rejects(
      () => loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE: '/dev/null' },
        { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-01' },
      ),
      (error) => error instanceof RealSshConfigError && error.code === 'INVALID_SSH_CONFIG',
    )
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-05 RSSH-ERR-01 and RSSH-ERR-02 verify strict host-key rejection, unchanged known_hosts, and reject mismatched causes', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })

    // Positive RSSH-ERR-01: unknown host key passes & leaves known_hosts untouched.
    const unknownCfg = deriveFailureTargetConfig(baseCfg, { knownHostsFile: baseCfg.scenarios.unknownHostKey.knownHostsFile })
    const env01Ok = createSyntheticFailureEnv(unknownCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'No ED25519 host key is known for [127.0.0.1]:2222 and you have requested strict checking.\nHost key verification failed.\n',
    }))
    try {
      await runRsshErr01UnknownHostKey(env01Ok)
      assert.equal(env01Ok.subprocess.spawnCalls.length, 1)
    } finally {
      await env01Ok.close()
    }

    // Deceptive RSSH-ERR-01: connection_refused (also CONNECTION_FAILED + exit 255) MUST FAIL!
    const env01Wrong = createSyntheticFailureEnv(unknownCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'ssh: connect to host 127.0.0.1 port 2222: Connection refused\n',
    }))
    try {
      await assert.rejects(() => runRsshErr01UnknownHostKey(env01Wrong), /host_key_verification_failed/)
    } finally {
      await env01Wrong.close()
    }

    // Positive RSSH-ERR-02: changed host key passes & leaves known_hosts untouched.
    const changedCfg = deriveFailureTargetConfig(baseCfg, { knownHostsFile: baseCfg.scenarios.changedHostKey.knownHostsFile })
    const env02Ok = createSyntheticFailureEnv(changedCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: `@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nOffending ED25519 key in ${changedCfg.ssh.knownHostsFile}:1\nHost key verification failed.\n`,
    }))
    try {
      await runRsshErr02ChangedHostKey(env02Ok)
      assert.equal(env02Ok.subprocess.spawnCalls.length, 1)
    } finally {
      await env02Ok.close()
    }

    // Deceptive RSSH-ERR-02: unknown host key masquerading as changed host key MUST FAIL!
    const env02Wrong = createSyntheticFailureEnv(changedCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'Host key verification failed.\n',
    }))
    try {
      await assert.rejects(() => runRsshErr02ChangedHostKey(env02Wrong), /host_key_changed/)
    } finally {
      await env02Wrong.close()
    }

    // Deceptive RSSH-ERR-02: if known_hosts is mutated during test, MUST FAIL!
    const mutableKh = join(fx.dir, 'mutable_changed_kh')
    await writeFile(mutableKh, '[127.0.0.1]:2222 ssh-ed25519 AAAAOriginal\n')
    const mutableCfg = deriveFailureTargetConfig(baseCfg, { knownHostsFile: mutableKh })
    const env02Mutated = createSyntheticFailureEnv(mutableCfg, () => {
      // Simulate unauthorized write to known_hosts during execution.
      writeFile(mutableKh, '[127.0.0.1]:2222 ssh-ed25519 AAAATampered\n')
      return {
        exitCode: 255,
        stdout: '',
        stderr: 'REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.\n',
        delayMs: 30,
      }
    })
    try {
      await assert.rejects(() => runRsshErr02ChangedHostKey(env02Mutated), /auto-update known_hosts/)
    } finally {
      await env02Mutated.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-06 RSSH-ERR-03 and RSSH-ERR-04 distinguish connection refused, SSH connect timeout, and overall timeout', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })

    // Positive RSSH-ERR-03: connection refused passes.
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })
    const env03Ok = createSyntheticFailureEnv(refusedCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'ssh: connect to host 127.0.0.1 port 22291: Connection refused\n',
    }))
    try {
      await runRsshErr03ConnectionRefused(env03Ok)
    } finally {
      await env03Ok.close()
    }

    // Deceptive RSSH-ERR-03: unexpected success MUST FAIL!
    const env03Success = createSyntheticFailureEnv(refusedCfg, () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'service.status',
        data: { status: 'stopped', observed_at: '2026-12-27T00:00:00Z', source: 'pid_file', ports: [] },
      }),
    }))
    try {
      await assert.rejects(() => runRsshErr03ConnectionRefused(env03Success), /must terminate|exit code 255|unexpected success/)
    } finally {
      await env03Success.close()
    }

    // Positive RSSH-ERR-04: SSH ConnectTimeout -> CONNECTION_FAILED (connect_timeout).
    const timeoutCfg = deriveFailureTargetConfig(baseCfg, {
      port: baseCfg.scenarios.connectTimeout.port,
      connectTimeoutSecs: baseCfg.scenarios.connectTimeout.connectTimeoutSecs,
      commandTimeoutSecs: baseCfg.scenarios.connectTimeout.commandTimeoutSecs,
    })
    const env04Ok = createSyntheticFailureEnv(timeoutCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'ssh: connect to host 127.0.0.1 port 22292: Connection timed out\n',
    }))
    try {
      const outcome = await runRsshErr04ConnectTimeout(env04Ok)
      assert.equal(outcome.observedClassification, ErrorCodes.CONNECTION_FAILED)
    } finally {
      await env04Ok.close()
    }

    // Deceptive RSSH-ERR-04: plugin OPERATION_TIMEOUT when CONNECTION_FAILED was expected MUST FAIL!
    const env04Wrong = createSyntheticFailureEnv(timeoutCfg, () => ({ hang: true }), { commandTimeoutSecs: 0.02 })
    try {
      await assert.rejects(() => runRsshErr04ConnectTimeout(env04Wrong), /CONNECTION_FAILED/)
    } finally {
      await env04Wrong.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-07 RSSH-ERR-05 verifies bounded OPERATION_TIMEOUT without claiming remote exit and rejects wrong failures', { timeout: 5000 }, async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const slowCfg = deriveFailureTargetConfig(baseCfg, {
      port: baseCfg.scenarios.overallTimeout.port,
      cliPath: baseCfg.scenarios.overallTimeout.cliPath,
      commandTimeoutSecs: 0.03,
    })

    // Positive RSSH-ERR-05: hanging command times out cleanly and boundedly.
    const env05Ok = createSyntheticFailureEnv(slowCfg, () => ({ hang: true, terminateDelayMs: 5 }), {
      commandTimeoutSecs: 0.03,
      maxBoundedWaitMs: 1500,
    })
    try {
      const out = await runRsshErr05OverallTimeout(env05Ok)
      assert.equal(out.result.error.code, ErrorCodes.OPERATION_TIMEOUT)
      assert.equal(out.record.terminated, true)
    } finally {
      await env05Ok.close()
    }

    // Deceptive RSSH-ERR-05: fast CONNECTION_FAILED MUST FAIL!
    const env05Wrong = createSyntheticFailureEnv(slowCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'ssh: connect to host 127.0.0.1 port 22293: Connection refused\n',
    }), { commandTimeoutSecs: 0.03, maxBoundedWaitMs: 1500 })
    try {
      await assert.rejects(() => runRsshErr05OverallTimeout(env05Wrong), /termination|OPERATION_TIMEOUT/)
    } finally {
      await env05Wrong.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-08 RSSH-ERR-06 and RSSH-ERR-07 enforce exact 127/126 exit evidence and block SSH 255 auth masquerade', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })

    // Positive RSSH-ERR-06: exit 127 -> CLI_NOT_FOUND.
    const cfg06 = deriveFailureTargetConfig(baseCfg, { cliPath: baseCfg.scenarios.remoteCliMissing.cliPath })
    const env06Ok = createSyntheticFailureEnv(cfg06, () => ({
      exitCode: 127,
      stdout: '',
      stderr: 'bash: /nonexistent/fast-https-missing: No such file or directory\n',
    }))
    try {
      await runRsshErr06RemoteCliMissing(env06Ok)
    } finally {
      await env06Ok.close()
    }

    // Positive RSSH-ERR-07: exit 126 -> PERMISSION_DENIED.
    const cfg07 = deriveFailureTargetConfig(baseCfg, { cliPath: baseCfg.scenarios.remoteCliNotExecutable.cliPath })
    const env07Ok = createSyntheticFailureEnv(cfg07, () => ({
      exitCode: 126,
      stdout: '',
      stderr: 'bash: /opt/fh-lab/nonexec-fast-https: Permission denied\n',
    }))
    try {
      await runRsshErr07RemoteCliNotExecutable(env07Ok)
    } finally {
      await env07Ok.close()
    }

    // Deceptive RSSH-ERR-07: SSH 255 publickey auth failure ALSO returns PERMISSION_DENIED — MUST FAIL!
    const env07AuthMasquerade = createSyntheticFailureEnv(cfg07, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'fhreader@127.0.0.1: Permission denied (publickey).\n',
    }))
    try {
      await assert.rejects(() => runRsshErr07RemoteCliNotExecutable(env07AuthMasquerade), /exit code 126/)
    } finally {
      await env07AuthMasquerade.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-09 RSSH-ERR-08 and RSSH-ERR-09 separate controlled policy denial from unclassified remote failures', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })

    // Positive RSSH-ERR-08: controlled protocol marker -> COMMAND_NOT_ALLOWED.
    const env08Ok = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 64,
      stdout: '',
      stderr: 'FAST_HTTPS_SSH_POLICY_DENIED: READONLY_WHITELIST\n',
    }))
    try {
      await runRsshErr08RemotePolicyDenied(env08Ok)
    } finally {
      await env08Ok.close()
    }

    // Deceptive RSSH-ERR-08: lab-only FH_LAB_POLICY_DENIED (maps to REMOTE_COMMAND_FAILED) MUST FAIL!
    const env08LabMarker = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 64,
      stdout: '',
      stderr: 'FH_LAB_POLICY_DENIED\n',
    }))
    try {
      await assert.rejects(() => runRsshErr08RemotePolicyDenied(env08LabMarker), /remote_policy_denied/)
    } finally {
      await env08LabMarker.close()
    }

    // Deceptive RSSH-ERR-08: truncated stderr MUST FAIL!
    const env08Trunc = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 64,
      stdout: '',
      stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
      stderrTruncated: true,
    }))
    try {
      await assert.rejects(() => runRsshErr08RemotePolicyDenied(env08Trunc), /truncated stderr/)
    } finally {
      await env08Trunc.close()
    }

    // Positive RSSH-ERR-09: unclassified non-zero blank stdout -> REMOTE_COMMAND_FAILED.
    const env09Ok = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 64,
      stdout: '',
      stderr: 'FH_LAB_POLICY_DENIED\n',
    }))
    try {
      await runRsshErr09RemoteUnknownFailure(env09Ok)
    } finally {
      await env09Ok.close()
    }

    // Deceptive RSSH-ERR-09: non-empty invalid JSON (INVALID_ARGUMENT) MUST FAIL!
    const env09InvalidJson = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 1,
      stdout: '{broken-json',
      stderr: '',
    }))
    try {
      await assert.rejects(() => runRsshErr09RemoteUnknownFailure(env09InvalidJson), /blank untruncated stdout/)
    } finally {
      await env09InvalidJson.close()
    }

    // Deceptive RSSH-ERR-09: controlled policy denial (COMMAND_NOT_ALLOWED) MUST FAIL!
    const env09Policy = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 64,
      stdout: '',
      stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
    }))
    try {
      await assert.rejects(() => runRsshErr09RemoteUnknownFailure(env09Policy), /sshFailureCategory=null/)
    } finally {
      await env09Policy.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-10 RSSH-ERR-10 requires genuine Fast-Https JSON business error + official exit code and blocks SSH/JSON masquerade', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    // Positive checks for CONFIG_INVALID (5), PERMISSION_DENIED (3), NOT_FOUND (9).
    for (const [code, exitCode] of [['CONFIG_INVALID', 5], ['PERMISSION_DENIED', 3], ['NOT_FOUND', 9]]) {
      const cfg = await loadRealSshFailureConfig(
        { ...fx.env, FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE: code },
        { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-10' },
      )
      const envOk = createSyntheticFailureEnv(cfg, () => ({
        exitCode,
        stdout: JSON.stringify({
          ok: false,
          command: 'config.validate',
          request_id: null,
          error: { code, message: `synthetic official ${code}`, details: [] },
        }),
        stderr: '',
      }))
      try {
        await runRsshErr10BusinessError(envOk)
      } finally {
        await envOk.close()
      }
    }

    // Deceptive cases for PERMISSION_DENIED: SSH 255 auth failure, exit 126, invalid JSON, wrong command, wrong exit code MUST ALL FAIL!
    const permCfg = await loadRealSshFailureConfig(
      { ...fx.env, FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE: 'PERMISSION_DENIED' },
      { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-10' },
    )
    const deceptiveCases = [
      { label: 'SSH 255 auth failure', spec: { exitCode: 255, stdout: '', stderr: 'Permission denied (publickey).\n' } },
      { label: 'Remote CLI 126', spec: { exitCode: 126, stdout: '', stderr: 'bash: /usr/bin/fast-https: Permission denied\n' } },
      { label: 'Wrong exit code 1', spec: { exitCode: 1, stdout: JSON.stringify({ ok: false, command: 'config.validate', error: { code: 'PERMISSION_DENIED', message: 'denied' } }) } },
      { label: 'Wrong command id', spec: { exitCode: 3, stdout: JSON.stringify({ ok: false, command: 'service.status', error: { code: 'PERMISSION_DENIED', message: 'denied' } }) } },
      { label: 'Unexpected valid=true', spec: { exitCode: 0, stdout: JSON.stringify({ ok: true, command: 'config.validate', data: { valid: true, file: '/etc/fast-https/fast-https.json' } }) } },
    ]
    for (const item of deceptiveCases) {
      const envBad = createSyntheticFailureEnv(permCfg, () => item.spec)
      try {
        await assert.rejects(() => runRsshErr10BusinessError(envBad), `RSSH-ERR-10 must reject ${item.label}`)
      } finally {
        await envBad.close()
      }
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-11 RSSH-ERR-11 verifies bounded in-flight AbortError with zero signal.reason leak and rejects unexpected completion', { timeout: 5000 }, async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const cfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-11' })

    // Positive: hanging subprocess aborted in-flight.
    const envOk = createSyntheticFailureEnv(cfg, () => ({ hang: true, terminateDelayMs: 5 }), { maxBoundedWaitMs: 1500 })
    try {
      const outcome = await runRsshErr11UserAbort(envOk)
      assert.equal(outcome.caught.name, 'AbortError')
      assert.equal(outcome.caught.terminationState, 'local-exited')
      assert.equal(outcome.dshMsg.includes('SYNTH-ABORT-REASON-SECRET-91011'), false)
    } finally {
      await envOk.close()
    }

    // Deceptive: fast completion instead of abort MUST FAIL!
    const envCompleted = createSyntheticFailureEnv(cfg, () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'service.status',
        data: { status: 'stopped', observed_at: '2026-12-27T00:00:00Z', source: 'pid_file', ports: [] },
      }),
    }), { maxBoundedWaitMs: 1500 })
    try {
      await assert.rejects(() => runRsshErr11UserAbort(envCompleted), /must throw AbortError/)
    } finally {
      await envCompleted.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-12 RSSH-ERR-12 rejects vacuous audits, confirms multi-scenario non-leak + zero fallback, and keeps failure reports sanitized', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })

    // 1. Vacuous empty check list MUST FAIL.
    await assert.rejects(() => runRsshErr12SensitiveProtectionAudit([]), /vacuous pass rejected/)

    // 2. Multi-scenario audit passes when all configured scenarios meet contract with zero leak and zero fallback.
    const audit = await runRsshErr12SensitiveProtectionAudit([
      {
        name: 'RSSH-ERR-03',
        run: async () => {
          const env = createSyntheticFailureEnv(baseCfg, () => ({
            exitCode: 255,
            stdout: '',
            stderr: `ssh: connect to host 127.0.0.1 port 2222: Connection refused (${fx.keyFile})\n`,
          }))
          try {
            await runRsshErr03ConnectionRefused(env, 'RSSH-ERR-12/03')
          } finally {
            await env.close()
          }
        },
      },
      {
        name: 'RSSH-ERR-08',
        run: async () => {
          const env = createSyntheticFailureEnv(baseCfg, () => ({
            exitCode: 64,
            stdout: '',
            stderr: `FAST_HTTPS_SSH_POLICY_DENIED\n${fx.trustedKh}\n`,
          }))
          try {
            await runRsshErr08RemotePolicyDenied(env, 'RSSH-ERR-12/08')
          } finally {
            await env.close()
          }
        },
      },
      {
        name: 'RSSH-ERR-09',
        run: async () => {
          const env = createSyntheticFailureEnv(baseCfg, () => ({
            exitCode: 64,
            stdout: '',
            stderr: `FH_LAB_POLICY_DENIED ${fx.keyFile} ssh-denied\n`,
          }))
          try {
            await runRsshErr09RemoteUnknownFailure(env, 'RSSH-ERR-12/09')
          } finally {
            await env.close()
          }
        },
      },
    ])
    assert.equal(audit.auditedCount, 3)

    // 3. Failure assertion reports MUST NEVER echo sensitive values from a leaky business error message.
    const synthMarker = ['SYNTH', 'FAIL', 'MARKER', 'LEAK', '445566'].join('-')
    const envLeaky = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 5,
      stdout: JSON.stringify({
        ok: false,
        command: 'config.validate',
        error: {
          code: 'CONFIG_INVALID',
          message: `bad config near ${baseCfg.ssh.privateKeyPath} and ${synthMarker}`,
        },
      }),
    }))
    try {
      let caught = null
      try {
        await runRsshErr10BusinessError(envLeaky)
      } catch (error) {
        caught = error
      }
      assert.ok(caught instanceof Error, 'RSSH-ERR-10 must fail when error message leaks privateKeyPath')
      const reportText = `${caught.message}\n${inspect(caught)}`
      assert.equal(reportText.includes(baseCfg.ssh.privateKeyPath), false, 'AssertionError must not leak privateKeyPath')
      assert.equal(reportText.includes(synthMarker), false, 'AssertionError must not leak synthetic secret marker')
    } finally {
      await envLeaky.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-13 harness rejects incomplete/duplicate execution evidence and local fallback, and excludes new files from npm package', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })

    // 1. Missing execution record (0 records for 1 spawn) MUST FAIL.
    const envMissingRec = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 127,
      stdout: '',
      stderr: 'bash: fast-https: command not found\n',
    }))
    const origSpawn = envMissingRec.subprocess.spawn.bind(envMissingRec.subprocess)
    envMissingRec.subprocess.spawn = (opts) => {
      const handle = origSpawn(opts)
      envMissingRec.subprocess.executionRecords.length = 0
      return handle
    }
    try {
      await assert.rejects(() => runRsshErr06RemoteCliMissing(envMissingRec), /exactly one sanitized execution record/)
    } finally {
      await envMissingRec.close()
    }

    // 2. Duplicate execution record (2 records for 1 spawn) MUST FAIL.
    const envDupRec = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 127,
      stdout: '',
      stderr: 'bash: fast-https: command not found\n',
    }))
    const origSpawnDup = envDupRec.subprocess.spawn.bind(envDupRec.subprocess)
    envDupRec.subprocess.spawn = (opts) => {
      const handle = origSpawnDup(opts)
      envDupRec.subprocess.executionRecords.push(envDupRec.subprocess.executionRecords[0])
      return handle
    }
    try {
      await assert.rejects(() => runRsshErr06RemoteCliMissing(envDupRec), /exactly one sanitized execution record/)
    } finally {
      await envDupRec.close()
    }

    // 3. Transport downgraded to local fallback MUST FAIL.
    const envLocalFallback = createSyntheticFailureEnv(baseCfg, () => ({
      exitCode: 127,
      stdout: '',
      stderr: 'bash: fast-https: command not found\n',
    }))
    const origSpawnLocal = envLocalFallback.subprocess.spawn.bind(envLocalFallback.subprocess)
    envLocalFallback.subprocess.spawn = (opts) => {
      const handle = origSpawnLocal(opts)
      const rec = envLocalFallback.subprocess.executionRecords[0]
      envLocalFallback.subprocess.executionRecords[0] = Object.freeze({ ...rec, transport: 'local' })
      return handle
    }
    try {
      await assert.rejects(() => runRsshErr06RemoteCliMissing(envLocalFallback), /must use ssh transport/)
    } finally {
      await envLocalFallback.close()
    }
  } finally {
    await fx.cleanup()
  }

  // 4. New failure-harness and integration test files remain excluded from npm distribution payload.
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  assert.ok(Array.isArray(pkg.files))
  for (const entry of pkg.files) {
    assert.equal(String(entry).includes('test/'), false, 'package.json files must not include test/')
    assert.equal(String(entry).includes('real-ssh-failure'), false, 'package.json files must not include failure harness')
  }
})

test('FAIL-HARNESS-14 R01 RSSH-ERR-11 requires complete execution evidence for local-exited, checks remote CLI argv, and supports host-error/grace-timeout', { timeout: 5000 }, async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const cfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-11' })

    // Repro 1: local-exited with omitRecordOnTerminate=true (0 execution records) MUST FAIL.
    const envMissingRec = createSyntheticFailureEnv(cfg, () => ({
      hang: true,
      terminateDelayMs: 5,
      omitRecordOnTerminate: true,
    }), { maxBoundedWaitMs: 1500 })
    try {
      await assert.rejects(
        () => runRsshErr11UserAbort(envMissingRec),
        /execution record/i,
        'local-exited without an execution record must fail',
      )
    } finally {
      await envMissingRec.close()
    }

    // Repro 2: local-exited where actual remote CLI argv was tampered to wrong command MUST FAIL.
    const envWrongCmd = createSyntheticFailureEnv(cfg, () => ({
      hang: true,
      terminateDelayMs: 5,
    }), { maxBoundedWaitMs: 1500 })
    const origSpawnWrongCmd = envWrongCmd.subprocess.spawn.bind(envWrongCmd.subprocess)
    envWrongCmd.subprocess.spawn = (opts) => {
      const sep = opts.argv.indexOf('--')
      const tampered = [...opts.argv.slice(0, sep + 2), `'${cfg.cliPath}'`, `'site'`, `'list'`, `'--json'`]
      return origSpawnWrongCmd({ ...opts, argv: tampered })
    }
    try {
      await assert.rejects(
        () => runRsshErr11UserAbort(envWrongCmd),
        /remote CLI|argv|command/i,
        'wrong remote CLI argv in abort scenario must fail',
      )
    } finally {
      await envWrongCmd.close()
    }

    // Positive host-error abort (host rejects handle.done on abort without emitting a final close record) MUST PASS.
    const envHostError = createSyntheticFailureEnv(cfg, () => ({ hang: true }), { maxBoundedWaitMs: 1500 })
    const origSpawnHostErr = envHostError.subprocess.spawn.bind(envHostError.subprocess)
    envHostError.subprocess.spawn = (opts) => {
      const callIndex = envHostError.subprocess.spawnCalls.length
      envHostError.subprocess.spawnCalls.push([...opts.argv])
      envHostError.subprocess.terminateRequests ??= new Set()
      let rejectDone = () => {}
      const done = new Promise((_, reject) => { rejectDone = reject })
      const terminate = () => {
        envHostError.subprocess.terminateRequests.add(callIndex)
        setTimeout(() => rejectDone(new Error('host IPC error /secret/path')), 5).unref?.()
      }
      opts.signal?.addEventListener('abort', terminate, { once: true })
      return {
        done,
        terminate,
        collected: {
          stdout: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
          stderr: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
        },
      }
    }
    try {
      const outcome = await runRsshErr11UserAbort(envHostError)
      assert.equal(outcome.caught.terminationState, 'host-error')
      assert.equal(outcome.caught.hostResponded, true)
    } finally {
      await envHostError.close()
    }
    void origSpawnHostErr

    // Positive grace-timeout abort (termination requested, 0 fabricated exit records, hostResponded=false) MUST PASS.
    const buildGraceEnv = ({ markTerminated, fabricateRecord }) => {
      const env = createSyntheticFailureEnv(cfg, () => ({ hang: true, ignoreTerminate: true }), { maxBoundedWaitMs: 1500 })
      const tool = env.ctx.registered.get('fast_https_service')
      tool.execute = async (_args, { signal }) => {
        const expectedArgv = [
          '/usr/bin/ssh', '-F', 'none',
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
          '-o', `UserKnownHostsFile=${cfg.ssh.knownHostsFile}`,
          '-o', 'IdentitiesOnly=yes',
          '-o', 'IdentityAgent=none',
          '-o', 'CertificateFile=none',
          '-o', `IdentityFile=${cfg.ssh.privateKeyPath}`,
          '-p', String(cfg.ssh.port),
          '--', `${cfg.ssh.user}@${cfg.ssh.host}`,
          `'${cfg.cliPath}'`, `'service'`, `'status'`, `'--json'`,
        ]
        const callIndex = env.subprocess.spawnCalls.length
        env.subprocess.spawnCalls.push(expectedArgv)
        await new Promise((resolve) => {
          if (signal.aborted) return resolve()
          signal.addEventListener('abort', resolve, { once: true })
        })
        if (markTerminated) env.subprocess.terminateRequests.add(callIndex)
        if (fabricateRecord) {
          env.subprocess.executionRecords.push(summarizeSubprocessExecution({
            index: callIndex,
            transport: 'ssh',
            remoteArgv: [cfg.cliPath, 'service', 'status', '--json'],
            exitCode: null,
            signal: 'SIGKILL',
            spawnError: false,
            terminated: true,
            stdout: '',
            stderr: '',
            stdoutTruncated: false,
            stderrTruncated: false,
          }))
        }
        throw toAbortError(signal, { hostResponded: false, remoteTransport: true, terminationState: 'grace-timeout' })
      }
      return env
    }

    const envGraceOk = buildGraceEnv({ markTerminated: true, fabricateRecord: false })
    try {
      const outcome = await runRsshErr11UserAbort(envGraceOk)
      assert.equal(outcome.caught.terminationState, 'grace-timeout')
      assert.equal(outcome.caught.hostResponded, false)
    } finally {
      await envGraceOk.close()
    }

    // Negative grace-timeout without termination request MUST FAIL.
    const envGraceNoTerm = buildGraceEnv({ markTerminated: false, fabricateRecord: false })
    try {
      await assert.rejects(() => runRsshErr11UserAbort(envGraceNoTerm), /termination was requested/i)
    } finally {
      await envGraceNoTerm.close()
    }

    // Negative grace-timeout with fabricated final exit record MUST FAIL.
    const envGraceFabricated = buildGraceEnv({ markTerminated: true, fabricateRecord: true })
    try {
      await assert.rejects(() => runRsshErr11UserAbort(envGraceFabricated), /must not fabricate/i)
    } finally {
      await envGraceFabricated.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-15 R02 verifies actual captured SSH argv (port, destination, key, known_hosts, security flags, remote CLI) without leaking secrets', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })

    const runWithMutatedArgv = async (mutate, desc) => {
      const env = createSyntheticFailureEnv(refusedCfg, () => ({
        exitCode: 255,
        stdout: '',
        stderr: 'ssh: connect to host 127.0.0.1 port 22291: Connection refused\n',
      }))
      const origSpawn = env.subprocess.spawn.bind(env.subprocess)
      env.subprocess.spawn = (opts) => origSpawn({ ...opts, argv: mutate([...opts.argv]) })
      try {
        let caught = null
        try {
          await runRsshErr03ConnectionRefused(env)
        } catch (error) {
          caught = error
        }
        assert.ok(caught instanceof Error, `expected RSSH-ERR-03 to reject ${desc}`)
        const report = `${caught.message}\n${inspect(caught)}`
        assert.equal(report.includes(refusedCfg.ssh.privateKeyPath), false, `report must not leak privateKeyPath for ${desc}`)
        assert.equal(report.includes(refusedCfg.ssh.knownHostsFile), false, `report must not leak knownHostsFile for ${desc}`)
        assert.equal(report.includes(`${refusedCfg.ssh.user}@${refusedCfg.ssh.host}`), false, `report must not leak destination for ${desc}`)
        assert.equal(report.includes('22290'), false, `report must not leak tampered port for ${desc}`)
      } finally {
        await env.close()
      }
    }

    // Repro 3 (independent review): wrong port 22290 instead of 22291 MUST FAIL.
    await runWithMutatedArgv((argv) => {
      const idx = argv.indexOf('-p')
      argv[idx + 1] = '22290'
      return argv
    }, 'wrong port 22290')

    // Wrong destination user/host MUST FAIL.
    await runWithMutatedArgv((argv) => {
      const sep = argv.indexOf('--')
      argv[sep + 1] = 'wronguser@127.0.0.1'
      return argv
    }, 'wrong destination user')

    await runWithMutatedArgv((argv) => {
      const sep = argv.indexOf('--')
      argv[sep + 1] = 'fhreader@127.0.0.2'
      return argv
    }, 'wrong destination host')

    // Wrong known_hosts fixture MUST FAIL.
    await runWithMutatedArgv((argv) => argv.map((tok) => (
      tok.startsWith('UserKnownHostsFile=') ? `UserKnownHostsFile=${fx.unknownKh}` : tok
    )), 'wrong known_hosts fixture')

    // Wrong identity file MUST FAIL.
    await runWithMutatedArgv((argv) => argv.map((tok) => (
      tok.startsWith('IdentityFile=') ? `IdentityFile=${join(fx.dir, 'other_key')}` : tok
    )), 'wrong identity file')

    // Wrong remote CLI command MUST FAIL.
    await runWithMutatedArgv((argv) => {
      const sep = argv.indexOf('--')
      return [...argv.slice(0, sep + 2), `'${refusedCfg.cliPath}'`, `'site'`, `'list'`, `'--json'`]
    }, 'wrong remote CLI operation')

    // Weakened SSH security option MUST FAIL.
    await runWithMutatedArgv((argv) => argv.map((tok) => (
      tok === 'StrictHostKeyChecking=yes' ? 'StrictHostKeyChecking=no' : tok
    )), 'weakened StrictHostKeyChecking')

    // Non-SSH executable MUST FAIL.
    await runWithMutatedArgv((argv) => {
      argv[0] = '/usr/bin/fast-https'
      return argv
    }, 'non-ssh executable')

    // Normal unmutated call still PASSES.
    const envOk = createSyntheticFailureEnv(refusedCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'ssh: connect to host 127.0.0.1 port 22291: Connection refused\n',
    }))
    try {
      await runRsshErr03ConnectionRefused(envOk)
    } finally {
      await envOk.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-16 R03 audits all render blocks, nested fields, unexpected structures, and filters untrusted executionRecord fields', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })

    const testRenderBlocks = async (extraBlocks, expectedShouldPass, forbiddenNeedle = null) => {
      const env = createSyntheticFailureEnv(refusedCfg, () => ({
        exitCode: 255,
        stdout: '',
        stderr: 'ssh: connect to host 127.0.0.1 port 22291: Connection refused\n',
      }))
      const serviceTool = env.ctx.registered.get('fast_https_service')
      const origRender = serviceTool.output.render.bind(serviceTool.output)
      serviceTool.output.render = (input, res) => [...origRender(input, res), ...extraBlocks]
      try {
        if (expectedShouldPass) {
          await runRsshErr03ConnectionRefused(env)
        } else {
          let caught = null
          try {
            await runRsshErr03ConnectionRefused(env)
          } catch (error) {
            caught = error
          }
          assert.ok(caught instanceof Error, 'leaky or malformed extra render block must fail audit')
          const report = `${caught.message}\n${inspect(caught)}`
          assert.equal(report.includes(refusedCfg.ssh.privateKeyPath), false, 'failure report must not echo privateKeyPath')
          assert.equal(report.includes(refusedCfg.ssh.knownHostsFile), false, 'failure report must not echo knownHostsFile')
          if (forbiddenNeedle) {
            assert.equal(report.includes(forbiddenNeedle), false, 'failure report must not echo synthetic sensitive marker')
          }
        }
      } finally {
        await env.close()
      }
    }

    // Repro 4 (independent review): 2nd render block leaks privateKeyPath -> MUST FAIL.
    await testRenderBlocks([{ type: 'text', text: `secondary detail: ${refusedCfg.ssh.privateKeyPath}` }], false)

    // Last render block leaks known_hosts path -> MUST FAIL.
    await testRenderBlocks([
      { type: 'text', text: 'clean extra note' },
      { type: 'text', text: `tail note: ${refusedCfg.ssh.knownHostsFile}` },
    ], false)

    // Nested model-visible metadata field leaks privateKeyPath -> MUST FAIL.
    await testRenderBlocks([
      { type: 'json', payload: { nested: [{ ref: refusedCfg.ssh.privateKeyPath }] } },
    ], false)

    // Unexpected primitive block cannot silently bypass audit -> MUST FAIL.
    await testRenderBlocks([null], false)

    // Multiple clean normal text blocks -> MUST PASS.
    await testRenderBlocks([
      { type: 'text', text: 'additional sanitized diagnostic summary' },
      { type: 'text', text: 'no secrets here' },
    ], true)

    // Untrusted CLI JSON command / error.code containing sensitive paths must NOT persist raw text in executionRecords.
    const rawSecretCmd = `/etc/secret/${basename(refusedCfg.ssh.privateKeyPath)}/cmd`
    const rawSecretCode = `LEAK_${refusedCfg.ssh.privateKeyPath}`
    const rec = summarizeSubprocessExecution({
      index: 0,
      transport: 'ssh',
      remoteArgv: ['/usr/bin/fast-https', 'config', 'validate', '--json'],
      exitCode: 5,
      signal: null,
      spawnError: false,
      stdout: JSON.stringify({
        ok: false,
        command: rawSecretCmd,
        error: { code: rawSecretCode, message: 'invalid' },
      }),
      stderr: '',
      stdoutTruncated: false,
      stderrTruncated: false,
    })
    const recJson = JSON.stringify(rec)
    assert.equal(recJson.includes(refusedCfg.ssh.privateKeyPath), false, 'executionRecord must filter sensitive command/errorCode strings')
    assert.equal(rec.envelope.command, null)
    assert.equal(rec.envelope.errorCode, null)
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-17 R04-A RSSH-ERR-01 rejects generic "Host key verification failed." and requires explicit unknown-host-key evidence', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const unknownCfg = deriveFailureTargetConfig(baseCfg, { knownHostsFile: baseCfg.scenarios.unknownHostKey.knownHostsFile })

    // Repro 5 (independent review): bare "Host key verification failed." MUST FAIL RSSH-ERR-01!
    const envGeneric = createSyntheticFailureEnv(unknownCfg, () => ({
      exitCode: 255,
      stdout: '',
      stderr: 'Host key verification failed.\n',
    }))
    try {
      await assert.rejects(
        () => runRsshErr01UnknownHostKey(envGeneric),
        /unknown_host_key/i,
        'generic Host key verification failed. must not satisfy unknown host key scenario',
      )
    } finally {
      await envGeneric.close()
    }

    // Genuine unknown-host-key stderr ("The authenticity of host..." or "No ED25519 host key is known...") PASSES without storing raw stderr.
    for (const genuineStderr of [
      'No ED25519 host key is known for [127.0.0.1]:2222 and you have requested strict checking.\nHost key verification failed.\n',
      "The authenticity of host '[127.0.0.1]:2222 ([127.0.0.1]:2222)' can't be established.\nHost key verification failed.\n",
    ]) {
      const envOk = createSyntheticFailureEnv(unknownCfg, () => ({
        exitCode: 255,
        stdout: '',
        stderr: genuineStderr,
      }))
      try {
        const out = await runRsshErr01UnknownHostKey(envOk)
        assert.equal(out.record.hostKeyDiagnostic, 'unknown_host_key')
        const recText = JSON.stringify(out.record)
        assert.equal(recText.includes('Host key verification failed'), false, 'execution record must not retain raw stderr')
      } finally {
        await envOk.close()
      }
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-18 R04-B RSSH-ERR-05 enforces effective timeout parity, monotonic lower bound, and active unbounded guard', { timeout: 5000 }, async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const slowCfg = deriveFailureTargetConfig(baseCfg, {
      port: baseCfg.scenarios.overallTimeout.port,
      cliPath: baseCfg.scenarios.overallTimeout.cliPath,
      commandTimeoutSecs: 0.25,
    })

    // Repro 6 (independent review): shorter mounted timeout (0.015s) than cfg.commandTimeoutSecs (0.25s) -> premature timeout MUST FAIL!
    const envPremature = createSyntheticFailureEnv(slowCfg, () => ({ hang: true, terminateDelayMs: 5 }), {
      commandTimeoutSecs: 0.015,
      maxBoundedWaitMs: 1500,
    })
    try {
      await assert.rejects(
        () => runRsshErr05OverallTimeout(envPremature),
        /timeout|premature|lower bound|mismatch/i,
        'premature timeout much shorter than configured commandTimeoutSecs must fail',
      )
    } finally {
      await envPremature.close()
    }

    // Repro 6b: even when mounted timeout metadata matches cfg.commandTimeoutSecs (0.25s), an artificially early OPERATION_TIMEOUT (<20ms) MUST FAIL lower bound!
    const envEarlyFake = createSyntheticFailureEnv(slowCfg, () => ({ hang: true, terminateDelayMs: 5 }), {
      commandTimeoutSecs: 0.015,
      maxBoundedWaitMs: 1500,
    })
    envEarlyFake.mountedCommandTimeoutSecs = slowCfg.commandTimeoutSecs
    try {
      await assert.rejects(
        () => runRsshErr05OverallTimeout(envEarlyFake),
        /premature timeout.*lower bound/i,
        'monotonic lower bound must reject early timeout even without mounted timeout mismatch',
      )
    } finally {
      await envEarlyFake.close()
    }

    // Active unbounded wait guard: hanging child that ignores terminate with tight maxBoundedWaitMs MUST fail promptly.
    const tightCfg = deriveFailureTargetConfig(baseCfg, {
      port: baseCfg.scenarios.overallTimeout.port,
      cliPath: baseCfg.scenarios.overallTimeout.cliPath,
      commandTimeoutSecs: 0.05,
    })
    const envUnbounded = createSyntheticFailureEnv(tightCfg, () => ({ hang: true, ignoreTerminate: true }), {
      commandTimeoutSecs: 0.05,
      maxBoundedWaitMs: 180,
    })
    try {
      const started = performance.now()
      await assert.rejects(
        () => runRsshErr05OverallTimeout(envUnbounded),
        /bounded|ceiling|watchdog/i,
      )
      assert.ok(performance.now() - started < 2000, 'active unbounded watchdog must abort promptly without waiting for 5s grace period')
    } finally {
      await envUnbounded.close()
    }

    // Genuine timeout matching cfg.commandTimeoutSecs=0.12s -> PASSES.
    const okCfg = deriveFailureTargetConfig(baseCfg, {
      port: baseCfg.scenarios.overallTimeout.port,
      cliPath: baseCfg.scenarios.overallTimeout.cliPath,
      commandTimeoutSecs: 0.12,
    })
    const envOk = createSyntheticFailureEnv(okCfg, () => ({ hang: true, terminateDelayMs: 5 }), {
      commandTimeoutSecs: 0.12,
      maxBoundedWaitMs: 1500,
    })
    try {
      const out = await runRsshErr05OverallTimeout(envOk)
      assert.equal(out.result.error.code, ErrorCodes.OPERATION_TIMEOUT)
      assert.ok(out.elapsedMs >= 90, 'elapsed monotonic duration must honor lower bound')
    } finally {
      await envOk.close()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-19 R05 enforces multi-scenario joint validation across selected scenarios even when loaded by scenarioId', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    // Repro 7 (independent review): selecting RSSH-ERR-01,RSSH-ERR-02 with same known_hosts fixture MUST FAIL for both scenarioIds!
    const sharedFixtureEnv = {
      ...fx.env,
      FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-01,RSSH-ERR-02',
      FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE: fx.unknownKh,
    }
    for (const scenarioId of ['RSSH-ERR-01', 'RSSH-ERR-02']) {
      await assert.rejects(
        () => loadRealSshFailureConfig(sharedFixtureEnv, { homeDir: fx.fakeHome, scenarioId }),
        (error) => error instanceof RealSshConfigError && error.code === 'SAME_KNOWN_HOSTS_FIXTURE',
        `joint validation must reject identical 01/02 fixtures when loading ${scenarioId}`,
      )
    }

    // Hardlink between unknown and changed known_hosts fixtures MUST also FAIL for both scenarioIds!
    const hardlinkChanged = join(fx.dir, 'hardlink_unknown_kh')
    await link(fx.unknownKh, hardlinkChanged)
    const hardlinkEnv = {
      ...fx.env,
      FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-01,RSSH-ERR-02',
      FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE: hardlinkChanged,
    }
    for (const scenarioId of ['RSSH-ERR-01', 'RSSH-ERR-02']) {
      await assert.rejects(
        () => loadRealSshFailureConfig(hardlinkEnv, { homeDir: fx.fakeHome, scenarioId }),
        (error) => error instanceof RealSshConfigError && error.code === 'SAME_KNOWN_HOSTS_FIXTURE',
      )
    }

    // Selecting ONLY RSSH-ERR-01 does NOT require RSSH-ERR-02 fixture!
    const only01Env = { ...fx.env, FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-01' }
    delete only01Env.FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE
    const cfg01 = await loadRealSshFailureConfig(only01Env, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-01' })
    assert.equal(cfg01.scenarios.unknownHostKey.knownHostsFile, fx.unknownKh)
    assert.equal(cfg01.scenarios.changedHostKey, undefined)

    // Selecting ONLY RSSH-ERR-02 does NOT require RSSH-ERR-01 fixture!
    const only02Env = { ...fx.env, FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-02' }
    delete only02Env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE
    const cfg02 = await loadRealSshFailureConfig(only02Env, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-02' })
    assert.equal(cfg02.scenarios.changedHostKey.knownHostsFile, fx.changedKh)
    assert.equal(cfg02.scenarios.unknownHostKey, undefined)

    // Selecting RSSH-ERR-03,RSSH-ERR-04 with identical refused & connect-timeout ports MUST FAIL!
    const collidingPortsEnv = {
      ...fx.env,
      FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-03,RSSH-ERR-04',
      FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT: fx.env.FAST_HTTPS_SSH_FAILURE_REFUSED_PORT,
    }
    await assert.rejects(
      () => loadRealSshFailureConfig(collidingPortsEnv, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-03' }),
      (error) => error instanceof RealSshConfigError && error.code === 'INVALID_FAILURE_PORT',
    )

    // RSSH-ERR-12 with both 01 & 02 fixtures pointing to same file MUST FAIL!
    const err12Env = {
      ...fx.env,
      FAST_HTTPS_SSH_FAILURE_SCENARIOS: 'RSSH-ERR-12',
      FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE: fx.unknownKh,
    }
    await assert.rejects(
      () => loadRealSshFailureConfig(err12Env, { homeDir: fx.fakeHome, scenarioId: 'RSSH-ERR-12' }),
      (error) => error instanceof RealSshConfigError && error.code === 'SAME_KNOWN_HOSTS_FIXTURE',
    )
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-20 R06 unknown host key diagnostic rejects algorithm negotiation failure, generic/changed/mixed/truncated diagnostics', async () => {
  // 1. Direct classifyHostKeyDiagnostic positive & negative cases.
  assert.equal(
    classifyHostKeyDiagnostic('No ED25519 host key is known for [127.0.0.1]:2222 and you have requested strict checking.\nHost key verification failed.\n', false),
    'unknown_host_key',
  )
  assert.equal(
    classifyHostKeyDiagnostic("The authenticity of host '[127.0.0.1]:2222 ([127.0.0.1]:2222)' can't be established.\nHost key verification failed.\n", false),
    'unknown_host_key',
  )

  // Algorithm negotiation failure MUST NOT classify as unknown_host_key.
  const algoMismatchStderr = 'Unable to negotiate with 127.0.0.1 port 2222: no matching host key type found. Their offer: ssh-rsa\n'
  assert.notEqual(classifyHostKeyDiagnostic(algoMismatchStderr, false), 'unknown_host_key')

  // Generic host key failure, changed key, connection refused, truncated stderr, and mixed diagnostics MUST NOT classify as unknown_host_key.
  assert.equal(classifyHostKeyDiagnostic('Host key verification failed.\n', false), 'host_key_generic_failure')
  assert.equal(classifyHostKeyDiagnostic('REMOTE HOST IDENTIFICATION HAS CHANGED!\nNo ED25519 host key is known for [127.0.0.1]:2222\n', false), 'host_key_changed')
  assert.notEqual(
    classifyHostKeyDiagnostic('Unable to negotiate with 127.0.0.1 port 2222: no matching host key type found.\nNo ED25519 host key is known for [127.0.0.1]:2222\n', false),
    'unknown_host_key',
  )
  assert.notEqual(
    classifyHostKeyDiagnostic('No ED25519 host key is known for [127.0.0.1]:2222\nPermission denied (publickey).\n', false),
    'unknown_host_key',
  )
  assert.equal(
    classifyHostKeyDiagnostic('No ED25519 host key is known for [127.0.0.1]:2222\n', true),
    null,
  )
  assert.equal(
    classifyHostKeyDiagnostic('ssh: connect to host 127.0.0.1 port 2222: Connection refused\n', false),
    null,
  )

  // 2. End-to-end RSSH-ERR-01 MUST reject algorithm negotiation failure, mixed diagnostics, and truncated stderr.
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const unknownCfg = deriveFailureTargetConfig(baseCfg, { knownHostsFile: baseCfg.scenarios.unknownHostKey.knownHostsFile })

    for (const [desc, spec] of [
      ['host key algorithm negotiation failure', { exitCode: 255, stdout: '', stderr: algoMismatchStderr }],
      ['mixed algorithm mismatch + unknown line', { exitCode: 255, stdout: '', stderr: `${algoMismatchStderr}No ED25519 host key is known for [127.0.0.1]:2222\n` }],
      ['truncated unknown host key stderr', { exitCode: 255, stdout: '', stderr: 'No ED25519 host key is known for [127.0.0.1]:2222\n', stderrTruncated: true }],
    ]) {
      const env = createSyntheticFailureEnv(unknownCfg, () => spec)
      try {
        await assert.rejects(
          () => runRsshErr01UnknownHostKey(env),
          /unknown_host_key/i,
          `RSSH-ERR-01 must reject ${desc}`,
        )
      } finally {
        await env.close()
      }
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-21 R07 enforces closed SSH option whitelist, rejects extra/duplicate/override -o options, handles spaces/case, and blocks bad argv pre-spawn', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })
    const expectedRemote = [refusedCfg.cliPath, 'service', 'status', '--json']

    const buildValidArgv = (cfg, extraOpts = []) => [
      '/usr/bin/ssh', '-F', 'none',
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
      '-o', `UserKnownHostsFile=${cfg.ssh.knownHostsFile.includes(' ') ? `"${cfg.ssh.knownHostsFile}"` : cfg.ssh.knownHostsFile}`,
      '-o', 'IdentitiesOnly=yes',
      '-o', 'IdentityAgent=none',
      '-o', 'CertificateFile=none',
      '-o', `IdentityFile=${cfg.ssh.privateKeyPath.includes(' ') ? `"${cfg.ssh.privateKeyPath}"` : cfg.ssh.privateKeyPath}`,
      ...extraOpts,
      '-p', String(cfg.ssh.port),
      '--', `${cfg.ssh.user}@${cfg.ssh.host}`,
      ...expectedRemote.map((arg) => `'${arg}'`),
    ]

    // 1. Valid baseline argv (and case-insensitive option keys + paths with spaces) PASSES.
    assertCapturedSshInvocationArgv(buildValidArgv(refusedCfg), refusedCfg, expectedRemote, 'R07 baseline')
    const spacedDir = join(fx.dir, 'dir with spaces')
    await mkdir(spacedDir, { recursive: true })
    const spacedKey = join(spacedDir, 'key file')
    const spacedKh = join(spacedDir, 'known hosts file')
    await writeFile(spacedKey, 'PLACEHOLDER\n', { mode: 0o600 })
    await chmod(spacedKey, 0o600)
    await writeFile(spacedKh, '[127.0.0.1]:22291 ssh-ed25519 AAAA\n')
    const spacedCfg = Object.freeze({
      ...refusedCfg,
      ssh: Object.freeze({ ...refusedCfg.ssh, privateKeyPath: spacedKey, knownHostsFile: spacedKh }),
    })
    assertCapturedSshInvocationArgv(buildValidArgv(spacedCfg), spacedCfg, expectedRemote, 'R07 spaced paths')

    // 2. Unauthorized extra -o options (HostName override, Port override, User override, ProxyCommand, ProxyJump, duplicate option) MUST FAIL!
    const forbiddenExtraOpts = [
      ['extra HostName override', ['-o', 'HostName=198.51.100.99']],
      ['extra Port override', ['-o', 'Port=22290']],
      ['extra User override', ['-o', 'User=root']],
      ['extra ProxyCommand', ['-o', 'ProxyCommand=/bin/false']],
      ['extra ProxyJump', ['-o', 'ProxyJump=bastion.example']],
      ['extra LocalCommand', ['-o', 'LocalCommand=id']],
      ['duplicate StrictHostKeyChecking', ['-o', 'StrictHostKeyChecking=yes']],
      ['duplicate IdentityFile', ['-o', `IdentityFile=${refusedCfg.ssh.privateKeyPath}`]],
      ['malformed option with spaces around key', ['-o', 'StrictHostKeyChecking =yes']],
    ]
    for (const [desc, extra] of forbiddenExtraOpts) {
      let caught = null
      try {
        assertCapturedSshInvocationArgv(buildValidArgv(refusedCfg, extra), refusedCfg, expectedRemote, `R07 ${desc}`)
      } catch (error) {
        caught = error
      }
      assert.ok(caught instanceof Error, `closed whitelist must reject ${desc}`)
      const report = `${caught.message}\n${inspect(caught)}`
      assert.equal(report.includes('198.51.100.99'), false, `report must not leak override host for ${desc}`)
      assert.equal(report.includes(refusedCfg.ssh.privateKeyPath), false, `report must not leak key path for ${desc}`)
    }

    // 3. Pre-spawn guard in createRealSubprocess blocks unauthorized argv BEFORE child_process.spawn executes!
    let preSpawnChecked = false
    const guardedSub = createRealSubprocess({
      allowedBareCommands: ['ssh'],
      beforeSpawn({ argv }) {
        preSpawnChecked = true
        assertCapturedSshInvocationArgv(argv, refusedCfg, expectedRemote, 'R07 pre-spawn')
      },
    })
    try {
      assert.throws(
        () => guardedSub.spawn({
          argv: buildValidArgv(refusedCfg, ['-o', 'HostName=198.51.100.99']),
          cwd: process.cwd(),
          stdio: { stdin: 'ignore', stdout: { maxBytes: 1024 }, stderr: { maxBytes: 1024 } },
        }),
        /unauthorized -o option/i,
      )
      assert.equal(preSpawnChecked, true)
      assert.equal(guardedSub.spawnCalls.length, 0, 'blocked argv must not record or launch a real child process')
      assert.equal(guardedSub.activeCount, 0)
    } finally {
      await guardedSub.cleanup()
    }
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-22 R08 validates all text render blocks, avoids invoking untrusted getters, and sanitizes audit/render exceptions', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })
    const secretMarker = ['SYNTH', 'GETTER', 'SECRET', 'MARKER', '80808'].join('-')

    const assertSanitizedFailure = (fn, desc) => {
      let caught = null
      try {
        fn()
      } catch (error) {
        caught = error
      }
      assert.ok(caught instanceof Error, `expected failure for ${desc}`)
      const report = `${caught.message}\n${caught.stack ?? ''}\n${inspect(caught)}`
      assert.equal(report.includes(refusedCfg.ssh.privateKeyPath), false, `report leaked privateKeyPath for ${desc}`)
      assert.equal(report.includes(refusedCfg.ssh.knownHostsFile), false, `report leaked knownHostsFile for ${desc}`)
      assert.equal(report.includes(secretMarker), false, `report leaked secret marker for ${desc}`)
      assert.equal('cause' in caught && caught.cause !== undefined, false, `sanitized error must not retain raw cause for ${desc}`)
    }

    const runWithCustomRender = async (renderOverride, shouldPass, desc) => {
      const env = createSyntheticFailureEnv(refusedCfg, () => ({
        exitCode: 255,
        stdout: '',
        stderr: 'ssh: connect to host 127.0.0.1 port 22291: Connection refused\n',
      }))
      const serviceTool = env.ctx.registered.get('fast_https_service')
      const origRender = serviceTool.output.render.bind(serviceTool.output)
      serviceTool.output.render = (input, res) => renderOverride(origRender(input, res))
      try {
        if (shouldPass) {
          await runRsshErr03ConnectionRefused(env)
        } else {
          let caught = null
          try {
            await runRsshErr03ConnectionRefused(env)
          } catch (error) {
            caught = error
          }
          assert.ok(caught instanceof Error, `expected failure for ${desc}`)
          const report = `${caught.message}\n${caught.stack ?? ''}\n${inspect(caught)}`
          assert.equal(report.includes(refusedCfg.ssh.privateKeyPath), false, `report leaked privateKeyPath for ${desc}`)
          assert.equal(report.includes(refusedCfg.ssh.knownHostsFile), false, `report leaked knownHostsFile for ${desc}`)
          assert.equal(report.includes(secretMarker), false, `report leaked secret marker for ${desc}`)
          assert.equal('cause' in caught && caught.cause !== undefined, false, `sanitized error must not retain raw cause for ${desc}`)
        }
      } finally {
        await env.close()
      }
    }

    // 1. Subsequent render block { type: 'text' } missing text MUST FAIL!
    await runWithCustomRender(
      (blocks) => [...blocks, { type: 'text' }],
      false,
      'subsequent text block missing text',
    )

    // 2. Subsequent render block with wrong text type (number/null) MUST FAIL!
    await runWithCustomRender(
      (blocks) => [...blocks, { type: 'text', text: 12345 }],
      false,
      'subsequent text block with numeric text',
    )

    // 3. Throwing getter carrying privateKeyPath MUST FAIL without invoking getter and without leaking path!
    let getterInvoked = false
    const getterBlock = { type: 'text' }
    Object.defineProperty(getterBlock, 'text', {
      enumerable: true,
      get() {
        getterInvoked = true
        throw new Error(`getter boom ${refusedCfg.ssh.privateKeyPath} ${secretMarker}`)
      },
    })
    assertSanitizedFailure(
      () => assertNoFailureSensitiveLeak(getterBlock, refusedCfg, 'R08 getter object'),
      'direct throwing getter object',
    )
    assert.equal(getterInvoked, false, 'descriptor-first audit must reject accessor properties without invoking untrusted getters')

    await runWithCustomRender(
      (blocks) => [...blocks, getterBlock],
      false,
      'render block with throwing getter',
    )
    assert.equal(getterInvoked, false, 'render audit must not invoke untrusted getter')

    // 4. Render function itself throwing unsanitized Error with privateKeyPath MUST convert to sanitized error!
    await runWithCustomRender(
      () => {
        const err = new Error(`render crashed near ${refusedCfg.ssh.privateKeyPath} ${secretMarker}`)
        err.cause = new Error(`inner cause ${refusedCfg.ssh.knownHostsFile}`)
        throw err
      },
      false,
      'render function throwing sensitive error',
    )

    // 5. Proxy whose ownKeys trap throws sensitive Error MUST convert to sanitized error!
    const hostileProxy = new Proxy({}, {
      ownKeys() {
        throw new Error(`proxy trap leak ${refusedCfg.ssh.privateKeyPath} ${secretMarker}`)
      },
    })
    assertSanitizedFailure(
      () => assertNoFailureSensitiveLeak(hostileProxy, refusedCfg, 'R08 hostile proxy'),
      'hostile proxy throwing in ownKeys',
    )

    // 6. Valid objects, arrays, Error, Map, Set, circular references, and multi-block renders STILL PASS!
    const circular = { ok: true, list: ['a', 'b'], map: new Map([['k', 'v']]), set: new Set(['x']), err: new Error('safe error') }
    circular.self = circular
    assertNoFailureSensitiveLeak(circular, refusedCfg, 'R08 valid complex structures')

    await runWithCustomRender(
      (blocks) => [
        ...blocks,
        { type: 'text', text: 'second clean text block' },
        { type: 'text', text: 'third clean text block' },
      ],
      true,
      'valid multi-block text render',
    )
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-23 R07-B forbids loose null expectedRemoteArgv and enforces identical pre-spawn remote command guard across standalone and RSSH-ERR-12', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })

    const wrongServiceVersionArgv = [
      '/usr/bin/ssh', '-F', 'none',
      '-o', `ConnectTimeout=${refusedCfg.ssh.connectTimeoutSecs}`,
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
      '-o', `UserKnownHostsFile=${refusedCfg.ssh.knownHostsFile}`,
      '-o', 'IdentitiesOnly=yes',
      '-o', 'IdentityAgent=none',
      '-o', 'CertificateFile=none',
      '-o', `IdentityFile=${refusedCfg.ssh.privateKeyPath}`,
      '-p', String(refusedCfg.ssh.port),
      '--', `${refusedCfg.ssh.user}@${refusedCfg.ssh.host}`,
      `'${refusedCfg.cliPath}'`, `'service'`, `'version'`, `'--json'`,
    ]

    // 1. Passing null/undefined expectedRemoteArgv MUST FAIL instead of degrading to loose cliPath-only check!
    for (const badExpected of [null, undefined, []]) {
      assert.throws(
        () => assertCapturedSshInvocationArgv(wrongServiceVersionArgv, refusedCfg, badExpected, 'R07-B null expectedRemoteArgv'),
        /expectedRemoteArgv|expected remote/i,
        'assertCapturedSshInvocationArgv must never silently accept null/empty expectedRemoteArgv',
      )
    }

    // 2. Unified scenario plan builder produces identical targetCfg & expectedRemoteArgv for standalone and RSSH-ERR-12!
    const standalone03 = buildFailureScenarioPlan(baseCfg, 'RSSH-ERR-03')
    const auditPlans = buildConfiguredFailureAuditPlans(baseCfg)
    const summary03 = auditPlans.find((p) => p.scenarioId === 'RSSH-ERR-03')
    assert.ok(summary03, 'RSSH-ERR-12 audit plans must include configured RSSH-ERR-03')
    assert.deepEqual(standalone03.expectedRemoteArgv, [refusedCfg.cliPath, 'service', 'status', '--json'])
    assert.deepEqual(summary03.expectedRemoteArgv, standalone03.expectedRemoteArgv)
    assert.equal(summary03.targetCfg.ssh.port, standalone03.targetCfg.ssh.port)

    // Verify all 11 configured plans have explicit non-empty expectedRemoteArgv matching standalone plans.
    assert.equal(auditPlans.length, 11)
    for (const auditPlan of auditPlans) {
      const standalonePlan = buildFailureScenarioPlan(baseCfg, auditPlan.scenarioId)
      assert.deepEqual(auditPlan.expectedRemoteArgv, standalonePlan.expectedRemoteArgv)
      assert.equal(auditPlan.targetCfg.ssh.port, standalonePlan.targetCfg.ssh.port)
      assert.equal(auditPlan.targetCfg.ssh.knownHostsFile, standalonePlan.targetCfg.ssh.knownHostsFile)
    }

    // 3. Exact external repro: expected service status, actual service version -> BOTH standalone RSSH-ERR-03 AND RSSH-ERR-12/03 reject BEFORE spawning!
    for (const [desc, plan] of [['standalone RSSH-ERR-03', standalone03], ['summary RSSH-ERR-12/03', summary03]]) {
      const guardedSub = createRealSubprocess({
        allowedBareCommands: ['ssh'],
        beforeSpawn: createFailurePreSpawnGuard(plan),
      })
      try {
        assert.throws(
          () => guardedSub.spawn({
            argv: wrongServiceVersionArgv,
            cwd: process.cwd(),
            stdio: { stdin: 'ignore', stdout: { maxBytes: 1024 }, stderr: { maxBytes: 1024 } },
          }),
          /did not match expected operation/i,
          `${desc} pre-spawn guard must reject wrong remote command (service version vs service status)`,
        )
        assert.equal(guardedSub.spawnCalls.length, 0, `${desc} must launch zero child processes on wrong remote command`)
        assert.equal(guardedSub.activeCount, 0)
      } finally {
        await guardedSub.cleanup()
      }
    }

    // Matching service status argv passes both standalone and summary pre-spawn guards.
    const matchingServiceStatusArgv = [...wrongServiceVersionArgv.slice(0, -2), `'status'`, `'--json'`]
    createFailurePreSpawnGuard(standalone03)({ argv: matchingServiceStatusArgv })
    createFailurePreSpawnGuard(summary03)({ argv: matchingServiceStatusArgv })

    // 4. Real failure integration entry must never allow expectedRemoteArgv to default to null.
    const integrationSrc = await readFile(new URL('./real-ssh-failure.integration.test.js', import.meta.url), 'utf8')
    assert.equal(
      integrationSrc.includes('expectedRemoteArgv = null'),
      false,
      'real-ssh-failure.integration.test.js must not allow expectedRemoteArgv to default to null',
    )
  } finally {
    await fx.cleanup()
  }
})

test('FAIL-HARNESS-24 R08-B sanitizes external AssertionError from render, Array Proxy length trap, and custom Error getters without invoking them', async () => {
  const fx = await createFailureFixtureEnv()
  try {
    const baseCfg = await loadRealSshFailureConfig(fx.env, { homeDir: fx.fakeHome })
    const refusedCfg = deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port })
    const secretMarker = ['SYNTH', 'R08B', 'SECRET', 'MARKER', '77665'].join('-')

    const assertNoLeakInError = (caught, desc) => {
      assert.ok(caught instanceof Error, `expected sanitized failure for ${desc}`)
      const report = `${caught.message}\n${caught.stack ?? ''}\n${inspect(caught)}`
      assert.equal(report.includes(refusedCfg.ssh.privateKeyPath), false, `report leaked privateKeyPath for ${desc}`)
      assert.equal(report.includes(refusedCfg.ssh.knownHostsFile), false, `report leaked knownHostsFile for ${desc}`)
      assert.equal(report.includes(secretMarker), false, `report leaked secret marker for ${desc}`)
      assert.equal('cause' in caught && caught.cause !== undefined, false, `sanitized error must not retain cause for ${desc}`)
    }

    const runCustomRenderAndExpectSanitizedFailure = async (renderOverride, desc) => {
      const env = createSyntheticFailureEnv(refusedCfg, () => ({
        exitCode: 255,
        stdout: '',
        stderr: 'ssh: connect to host 127.0.0.1 port 22291: Connection refused\n',
      }))
      const serviceTool = env.ctx.registered.get('fast_https_service')
      serviceTool.output.render = renderOverride
      try {
        let caught = null
        try {
          await runRsshErr03ConnectionRefused(env)
        } catch (error) {
          caught = error
        }
        assertNoLeakInError(caught, desc)
      } finally {
        await env.close()
      }
    }

    // Repro 1: output.render throws native AssertionError with actual:false, expected:true and privateKeyPath in message!
    await runCustomRenderAndExpectSanitizedFailure(() => {
      throw new assert.AssertionError({
        message: `external render assertion leaked ${refusedCfg.ssh.privateKeyPath} ${secretMarker}`,
        actual: false,
        expected: true,
        operator: '===',
      })
    }, 'external AssertionError thrown by output.render')

    // Repro 2: output.render returns an Array Proxy whose `length` trap throws sensitive Error!
    await runCustomRenderAndExpectSanitizedFailure(() => new Proxy([], {
      get(target, prop, receiver) {
        if (prop === 'length') {
          throw new Error(`proxy length trap leaked ${refusedCfg.ssh.privateKeyPath} ${secretMarker}`)
        }
        return Reflect.get(target, prop, receiver)
      },
    }), 'Array Proxy throwing in length getter')

    // Repro 3: Error objects with custom own `message`, `name`, or `stack` getters MUST be rejected WITHOUT invoking them!
    for (const propName of ['message', 'name', 'stack']) {
      let customGetterInvoked = false
      const hostileErr = new Error('benign initial message')
      Object.defineProperty(hostileErr, propName, {
        configurable: true,
        enumerable: false,
        get() {
          customGetterInvoked = true
          throw new Error(`custom Error.${propName} getter leaked ${refusedCfg.ssh.privateKeyPath} ${secretMarker}`)
        },
      })
      let caught = null
      try {
        assertNoFailureSensitiveLeak(hostileErr, refusedCfg, `R08-B Error.${propName} getter`)
      } catch (error) {
        caught = error
      }
      assertNoLeakInError(caught, `Error with custom ${propName} getter`)
      assert.equal(customGetterInvoked, false, `custom Error.${propName} getter must never be invoked during audit`)
    }

    // Positive compatibility: normal Error, TypeError, and DOMException (from toAbortError) still pass cleanly.
    assertNoFailureSensitiveLeak(new Error('safe standard error'), refusedCfg, 'R08-B standard Error')
    assertNoFailureSensitiveLeak(new TypeError('safe type error'), refusedCfg, 'R08-B standard TypeError')
    assertNoFailureSensitiveLeak(
      toAbortError(new AbortController().signal, { hostResponded: true, remoteTransport: true, terminationState: 'local-exited' }),
      refusedCfg,
      'R08-B DOMException AbortError',
    )
  } finally {
    await fx.cleanup()
  }
})
