/**
 * Gated extended real SSH running-state integration tests
 * (RSSH-RUN-01 .. RSSH-RUN-08).
 *
 * Independently gated behind `FAST_HTTPS_REAL_SSH_RUNNING=1`.
 * Setting only `FAST_HTTPS_REAL_SSH=1` or `FAST_HTTPS_REAL_SSH_FAILURES=1`
 * NEVER activates these extended running-state tests.
 *
 * When disabled (default in ordinary CI / `pnpm run verify`):
 * - Zero network connections
 * - Zero SSH subprocesses
 * - Zero reads of test identity files or personal ~/.ssh config
 * - Zero Docker commands
 * - Every test is explicitly reported as skipped (never counted as passing)
 *
 * When enabled (`FAST_HTTPS_REAL_SSH_RUNNING=1`):
 * - Strictly validates isolated loopback (`127.0.0.1`) configuration before
 *   spawning any subprocess.
 * - Enforces sequential pre-spawn closed-whitelist SSH argv and exact remote
 *   command verification on every scenario.
 * - Does NOT depend on `service status` so extended running-state commands
 *   can be independently verified on both official `V1.7.1` and experimental
 *   fixed builds.
 */

import { test } from 'node:test'
import {
  buildRunningLabServers,
  buildRunningScenarioPlan,
  createRunningPreSpawnGuard,
  getRunningScenarioSkipReason,
  loadRealSshRunningConfig,
} from './real-ssh-running-harness.js'
import { safeAssert } from './real-ssh-harness.js'
import { createRealSubprocess, mountPluginForTest } from './real-subprocess-helper.js'

/**
 * Execute one unified running-state scenario plan with strict pre-spawn
 * guarding and guaranteed process cleanup.
 *
 * @param {string} scenarioId
 */
async function executeRunningScenario(scenarioId) {
  const cfg = await loadRealSshRunningConfig(process.env, { scenarioId })
  const plan = buildRunningScenarioPlan(cfg, scenarioId)
  const subprocess = createRealSubprocess({
    allowedBareCommands: ['ssh'],
    beforeSpawn: createRunningPreSpawnGuard(plan),
  })
  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: cfg.commandTimeoutSecs,
      servers: buildRunningLabServers(cfg),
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
    safeAssert(subprocess.activeCount === 0, 'no active child processes may remain after running-state test')
  }
}

const RUNNING_SCENARIO_TITLES = Object.freeze([
  ['RSSH-RUN-01', 'runtime status over real SSH returns running state and dynamic metrics'],
  ['RSSH-RUN-02', 'config show over real SSH preserves structure and redacts sensitive output'],
  ['RSSH-RUN-03', 'site list over real SSH exposes enabled target site metadata'],
  ['RSSH-RUN-04', 'site show over real SSH matches site list metadata and exact argv'],
  ['RSSH-RUN-05', 'cert list over real SSH treats legal empty list as query success'],
  ['RSSH-RUN-06', 'cert check over real SSH preserves official business error code and exit code'],
  ['RSSH-RUN-07', 'extended running-state tool chain passes full multi-block render audit without service status'],
  ['RSSH-RUN-08', 'controlled ForceCommand policy denial returns COMMAND_NOT_ALLOWED with no retry or marker leak'],
])

for (const [scenarioId, title] of RUNNING_SCENARIO_TITLES) {
  test(`${scenarioId} ${title}`, {
    skip: getRunningScenarioSkipReason(scenarioId, process.env),
  }, async () => {
    await executeRunningScenario(scenarioId)
  })
}
