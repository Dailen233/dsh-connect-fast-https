/**
 * Gated real SSH read-only logs integration tests (SSH-LOG-01 .. SSH-LOG-12).
 *
 * Independently gated behind `FAST_HTTPS_REAL_SSH_LOGS=1`.
 * Setting only `FAST_HTTPS_REAL_SSH=1`, `FAST_HTTPS_REAL_SSH_FAILURES=1`,
 * `FAST_HTTPS_REAL_SSH_RUNNING=1`, or `FAST_HTTPS_REAL_CLI=1` NEVER activates
 * these tests.
 *
 * When disabled (default in ordinary CI / `pnpm run verify`):
 * - Zero network connections
 * - Zero SSH subprocesses
 * - Zero reads of test identity files or personal ~/.ssh config
 * - Zero Docker commands
 * - Every test is explicitly reported as skipped (never counted as passing)
 *
 * When enabled (`FAST_HTTPS_REAL_SSH_LOGS=1`):
 * - Strictly validates isolated loopback (`127.0.0.1`) configuration and 5
 *   distinct dedicated non-root SSH accounts before spawning any subprocess.
 * - Enforces sequential pre-spawn closed-whitelist SSH argv, target user/port,
 *   and exact remote command verification on every scenario.
 */

import { test } from 'node:test'
import { safeAssert } from './real-ssh-harness.js'
import {
  buildLogsLabServers,
  buildLogsScenarioPlan,
  createLogsPreSpawnGuard,
  getLogScenarioSkipReason,
  loadRealSshLogsConfig,
} from './real-ssh-logs-harness.js'
import { createRealSubprocess, mountPluginForTest } from './real-subprocess-helper.js'

/**
 * Execute one unified SSH logs scenario plan with strict pre-spawn guarding
 * and guaranteed process cleanup.
 *
 * @param {string} scenarioId
 */
async function executeLogScenario(scenarioId) {
  const cfg = await loadRealSshLogsConfig(process.env, { scenarioId })
  const plan = buildLogsScenarioPlan(cfg, scenarioId)
  const subprocess = createRealSubprocess({
    allowedBareCommands: ['ssh'],
    beforeSpawn: createLogsPreSpawnGuard(plan),
  })
  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: cfg.commandTimeoutSecs,
      servers: buildLogsLabServers(cfg),
    },
  })
  const env = {
    cfg,
    ctx,
    subprocess,
    signal: AbortSignal.timeout(Math.max(15000, cfg.commandTimeoutSecs * 1000 + 5000)),
  }
  try {
    await plan.run(env)
  } finally {
    ctx.teardown()
    await subprocess.cleanup()
    safeAssert(subprocess.activeCount === 0, 'no active child processes may remain after SSH logs test')
  }
}

const LOG_SCENARIO_TITLES = Object.freeze([
  ['SSH-LOG-01', 'confirms authorized targets and official CLI version over SSH'],
  ['SSH-LOG-02', 'executes normal access log query and validates synthetic fields'],
  ['SSH-LOG-03', 'executes normal error log query over SSH'],
  ['SSH-LOG-04', 'supports combined since, domain, status, and limit+1 filters over SSH'],
  ['SSH-LOG-05', 'allows authorized cross-UID non-root identity to read access and error logs'],
  ['SSH-LOG-06', 'maps unauthorized cross-UID read to PERMISSION_DENIED instead of empty logs'],
  ['SSH-LOG-07', 'maps ForceCommand policy denial to COMMAND_NOT_ALLOWED with zero retries'],
  ['SSH-LOG-08', 'distinguishes missing log file from existing non-empty file with zero matches'],
  ['SSH-LOG-09', 'preserves LOG_SOURCE_UNAVAILABLE and scrubs remote paths'],
  ['SSH-LOG-10', 'passes full SSH privacy audit across structured output, warnings, and render'],
  ['SSH-LOG-11', 'enforces 32 KiB UTF-8 budget and accurate truncation on CJK/Emoji bulk logs'],
  ['SSH-LOG-12', 'coexists cleanly with existing read-only tools without extra calls'],
])

for (const [scenarioId, title] of LOG_SCENARIO_TITLES) {
  test(`${scenarioId} ${title}`, {
    skip: getLogScenarioSkipReason(scenarioId, process.env),
  }, async () => {
    await executeLogScenario(scenarioId)
  })
}
