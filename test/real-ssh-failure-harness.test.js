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
import {
  buildFailureLabServers,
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

  const subprocess = {
    resolveCalls,
    spawnCalls,
    executionRecords,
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

  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: options.commandTimeoutSecs ?? targetCfg.commandTimeoutSecs,
      servers: buildFailureLabServers(targetCfg),
    },
  })

  return {
    cfg: targetCfg,
    ctx,
    subprocess,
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
