/**
 * Gated real SSH failure-scenario integration tests (RSSH-ERR-01 .. RSSH-ERR-12).
 *
 * Independently gated behind `FAST_HTTPS_REAL_SSH_FAILURES=1`.
 * Setting only `FAST_HTTPS_REAL_SSH=1` NEVER activates these failure tests.
 *
 * When disabled (default in ordinary CI / `pnpm run verify`):
 * - Zero network connections
 * - Zero SSH subprocesses
 * - Zero reads of test identity files or personal ~/.ssh config
 * - Zero Docker commands or target lookups
 * - Every scenario (RSSH-ERR-01 .. RSSH-ERR-12) is explicitly reported as skipped
 *
 * When enabled (`FAST_HTTPS_REAL_SSH_FAILURES=1`):
 * - Strictly validates isolated loopback (`127.0.0.1`) failure-lab config
 *   before spawning any subprocess; missing or unsafe config fails explicitly.
 * - Scenarios may be run individually or as a subset via
 *   `FAST_HTTPS_SSH_FAILURE_SCENARIOS=RSSH-ERR-01,RSSH-ERR-06` (default `ALL`).
 */

import { test } from 'node:test'
import {
  buildFailureLabServers,
  deriveFailureTargetConfig,
  getFailureScenarioSkipReason,
  loadRealSshFailureConfig,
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
import { safeAssert } from './real-ssh-harness.js'
import { createRealSubprocess, mountPluginForTest } from './real-subprocess-helper.js'

/**
 * Mount a real-subprocess plugin instance for a single isolated failure target.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} targetCfg
 */
function createFailureEnv(targetCfg) {
  const subprocess = createRealSubprocess({ allowedBareCommands: ['ssh'] })
  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: targetCfg.commandTimeoutSecs,
      servers: buildFailureLabServers(targetCfg),
    },
  })

  return {
    cfg: targetCfg,
    ctx,
    subprocess,
    mountedCommandTimeoutSecs: targetCfg.commandTimeoutSecs,
    signal: AbortSignal.timeout(Math.max(15000, targetCfg.commandTimeoutSecs * 1000 + 8000)),
    async close() {
      ctx.teardown()
      await subprocess.cleanup()
      safeAssert(subprocess.activeCount === 0, 'no active child processes may remain after failure test')
    },
  }
}

/**
 * Run one scenario using an already jointly-validated target configuration.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} targetCfg
 * @param {(env: ReturnType<typeof createFailureEnv>) => Promise<unknown>} runner
 */
async function runWithDerivedFailureEnv(targetCfg, runner) {
  const env = createFailureEnv(targetCfg)
  try {
    await runner(env)
  } finally {
    await env.close()
  }
}

/**
 * Run one scenario cleanly with joint selected-scenario validation and cleanup.
 *
 * @param {string} scenarioId
 * @param {(baseCfg: Awaited<ReturnType<typeof loadRealSshFailureConfig>>) => Awaited<ReturnType<typeof loadRealSshFailureConfig>>} deriveCfg
 * @param {(env: ReturnType<typeof createFailureEnv>) => Promise<unknown>} runner
 */
async function executeFailureScenario(scenarioId, deriveCfg, runner) {
  const baseCfg = await loadRealSshFailureConfig(process.env, { scenarioId })
  const targetCfg = deriveCfg(baseCfg)
  await runWithDerivedFailureEnv(targetCfg, runner)
}

test('RSSH-ERR-01 unknown SSH host key is rejected strictly without modifying known_hosts', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-01', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-01',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.unknownHostKey.port,
      knownHostsFile: cfg.scenarios.unknownHostKey.knownHostsFile,
    }),
    (env) => runRsshErr01UnknownHostKey(env),
  )
})

test('RSSH-ERR-02 changed SSH host key is rejected strictly without updating known_hosts', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-02', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-02',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.changedHostKey.port,
      knownHostsFile: cfg.scenarios.changedHostKey.knownHostsFile,
    }),
    (env) => runRsshErr02ChangedHostKey(env),
  )
})

test('RSSH-ERR-03 isolated target connection refused returns CONNECTION_FAILED without fallback', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-03', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-03',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.connectionRefused.port,
    }),
    (env) => runRsshErr03ConnectionRefused(env),
  )
})

test('RSSH-ERR-04 SSH connect-phase timeout distinguishes connection failure from overall timeout', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-04', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-04',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.connectTimeout.port,
      connectTimeoutSecs: cfg.scenarios.connectTimeout.connectTimeoutSecs,
      commandTimeoutSecs: cfg.scenarios.connectTimeout.commandTimeoutSecs,
    }),
    (env) => runRsshErr04ConnectTimeout(env),
  )
})

test('RSSH-ERR-05 plugin overall command timeout returns OPERATION_TIMEOUT with bounded wait and unknown remote exit', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-05', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-05',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.overallTimeout.port,
      cliPath: cfg.scenarios.overallTimeout.cliPath,
      connectTimeoutSecs: cfg.scenarios.overallTimeout.connectTimeoutSecs,
      commandTimeoutSecs: cfg.scenarios.overallTimeout.commandTimeoutSecs,
    }),
    (env) => runRsshErr05OverallTimeout(env),
  )
})

test('RSSH-ERR-06 missing remote CLI (exit 127) returns CLI_NOT_FOUND', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-06', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-06',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.remoteCliMissing.port,
      cliPath: cfg.scenarios.remoteCliMissing.cliPath,
    }),
    (env) => runRsshErr06RemoteCliMissing(env),
  )
})

test('RSSH-ERR-07 non-executable remote CLI (exit 126) returns PERMISSION_DENIED distinct from SSH auth failure', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-07', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-07',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.remoteCliNotExecutable.port,
      cliPath: cfg.scenarios.remoteCliNotExecutable.cliPath,
    }),
    (env) => runRsshErr07RemoteCliNotExecutable(env),
  )
})

test('RSSH-ERR-08 controlled remote execution policy denial returns COMMAND_NOT_ALLOWED with no retry', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-08', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-08',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.remotePolicyDenied.port,
    }),
    (env) => runRsshErr08RemotePolicyDenied(env),
  )
})

test('RSSH-ERR-09 unclassified non-zero empty-stdout remote execution failure returns REMOTE_COMMAND_FAILED', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-09', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-09',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.remoteUnknownFailure.port,
    }),
    (env) => runRsshErr09RemoteUnknownFailure(env),
  )
})

test('RSSH-ERR-10 valid Fast-Https CLI business error preserves official code and rejects SSH/JSON masquerade', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-10', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-10',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.businessError.port,
      cliPath: cfg.scenarios.businessError.cliPath,
    }),
    (env) => runRsshErr10BusinessError(env),
  )
})

test('RSSH-ERR-11 in-flight user abort preserves sanitized AbortError and real termination state', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-11', process.env),
}, async () => {
  await executeFailureScenario(
    'RSSH-ERR-11',
    (cfg) => deriveFailureTargetConfig(cfg, {
      port: cfg.scenarios.userAbort.port,
      cliPath: cfg.scenarios.userAbort.cliPath,
    }),
    (env) => runRsshErr11UserAbort(env),
  )
})

test('RSSH-ERR-12 all configured failure paths protect sensitive SSH details and prevent target fallback', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-12', process.env),
}, async () => {
  const baseCfg = await loadRealSshFailureConfig(process.env, { scenarioId: 'RSSH-ERR-12' })
  /** @type {{ name: string, run: () => Promise<unknown> }[]} */
  const checks = []

  if (baseCfg.scenarios.unknownHostKey) {
    checks.push({
      name: 'RSSH-ERR-01',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.unknownHostKey.port,
          knownHostsFile: baseCfg.scenarios.unknownHostKey.knownHostsFile,
        }),
        (env) => runRsshErr01UnknownHostKey(env, 'RSSH-ERR-12/01 unknown host key'),
      ),
    })
  }
  if (baseCfg.scenarios.changedHostKey) {
    checks.push({
      name: 'RSSH-ERR-02',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.changedHostKey.port,
          knownHostsFile: baseCfg.scenarios.changedHostKey.knownHostsFile,
        }),
        (env) => runRsshErr02ChangedHostKey(env, 'RSSH-ERR-12/02 changed host key'),
      ),
    })
  }
  if (baseCfg.scenarios.connectionRefused) {
    checks.push({
      name: 'RSSH-ERR-03',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.connectionRefused.port }),
        (env) => runRsshErr03ConnectionRefused(env, 'RSSH-ERR-12/03 connection refused'),
      ),
    })
  }
  if (baseCfg.scenarios.connectTimeout) {
    checks.push({
      name: 'RSSH-ERR-04',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.connectTimeout.port,
          connectTimeoutSecs: baseCfg.scenarios.connectTimeout.connectTimeoutSecs,
          commandTimeoutSecs: baseCfg.scenarios.connectTimeout.commandTimeoutSecs,
        }),
        (env) => runRsshErr04ConnectTimeout(env, 'RSSH-ERR-12/04 connect timeout'),
      ),
    })
  }
  if (baseCfg.scenarios.overallTimeout) {
    checks.push({
      name: 'RSSH-ERR-05',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.overallTimeout.port,
          cliPath: baseCfg.scenarios.overallTimeout.cliPath,
          connectTimeoutSecs: baseCfg.scenarios.overallTimeout.connectTimeoutSecs,
          commandTimeoutSecs: baseCfg.scenarios.overallTimeout.commandTimeoutSecs,
        }),
        (env) => runRsshErr05OverallTimeout(env, 'RSSH-ERR-12/05 overall timeout'),
      ),
    })
  }
  if (baseCfg.scenarios.remoteCliMissing) {
    checks.push({
      name: 'RSSH-ERR-06',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.remoteCliMissing.port,
          cliPath: baseCfg.scenarios.remoteCliMissing.cliPath,
        }),
        (env) => runRsshErr06RemoteCliMissing(env, 'RSSH-ERR-12/06 remote CLI missing'),
      ),
    })
  }
  if (baseCfg.scenarios.remoteCliNotExecutable) {
    checks.push({
      name: 'RSSH-ERR-07',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.remoteCliNotExecutable.port,
          cliPath: baseCfg.scenarios.remoteCliNotExecutable.cliPath,
        }),
        (env) => runRsshErr07RemoteCliNotExecutable(env, 'RSSH-ERR-12/07 remote CLI not executable'),
      ),
    })
  }
  if (baseCfg.scenarios.remotePolicyDenied) {
    checks.push({
      name: 'RSSH-ERR-08',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.remotePolicyDenied.port }),
        (env) => runRsshErr08RemotePolicyDenied(env, 'RSSH-ERR-12/08 remote policy denied'),
      ),
    })
  }
  if (baseCfg.scenarios.remoteUnknownFailure) {
    checks.push({
      name: 'RSSH-ERR-09',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, { port: baseCfg.scenarios.remoteUnknownFailure.port }),
        (env) => runRsshErr09RemoteUnknownFailure(env, 'RSSH-ERR-12/09 remote unknown failure'),
      ),
    })
  }
  if (baseCfg.scenarios.businessError) {
    checks.push({
      name: 'RSSH-ERR-10',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.businessError.port,
          cliPath: baseCfg.scenarios.businessError.cliPath,
        }),
        (env) => runRsshErr10BusinessError(env, 'RSSH-ERR-12/10 business error'),
      ),
    })
  }
  if (baseCfg.scenarios.userAbort) {
    checks.push({
      name: 'RSSH-ERR-11',
      run: () => runWithDerivedFailureEnv(
        deriveFailureTargetConfig(baseCfg, {
          port: baseCfg.scenarios.userAbort.port,
          cliPath: baseCfg.scenarios.userAbort.cliPath,
        }),
        (env) => runRsshErr11UserAbort(env, 'RSSH-ERR-12/11 user abort'),
      ),
    })
  }

  await runRsshErr12SensitiveProtectionAudit(checks)
})
