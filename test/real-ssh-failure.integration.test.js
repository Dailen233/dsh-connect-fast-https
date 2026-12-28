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
 *   jointly across all selected scenarios before spawning any subprocess.
 * - Both standalone `RSSH-ERR-01..11` entries and `RSSH-ERR-12` summary audits
 *   share the exact same scenario plan builder and mandatory pre-spawn SSH
 *   argv + remote command guard (no loose `null` fallback).
 */

import { test } from 'node:test'
import {
  buildConfiguredFailureAuditPlans,
  buildFailureLabServers,
  buildFailureScenarioPlan,
  createFailurePreSpawnGuard,
  getFailureScenarioSkipReason,
  loadRealSshFailureConfig,
  runRsshErr12SensitiveProtectionAudit,
} from './real-ssh-failure-harness.js'
import { safeAssert } from './real-ssh-harness.js'
import { createRealSubprocess, mountPluginForTest } from './real-subprocess-helper.js'

/**
 * Mount a real-subprocess plugin instance for a unified failure scenario plan,
 * enforcing the mandatory pre-spawn SSH argv + remote command guard before any
 * child process starts.
 *
 * @param {ReturnType<typeof buildFailureScenarioPlan>} plan
 */
function createFailureEnv(plan) {
  const subprocess = createRealSubprocess({
    allowedBareCommands: ['ssh'],
    beforeSpawn: createFailurePreSpawnGuard(plan),
  })
  const ctx = mountPluginForTest({
    subprocess,
    config: {
      defaultServer: '',
      commandTimeoutSecs: plan.targetCfg.commandTimeoutSecs,
      servers: buildFailureLabServers(plan.targetCfg),
    },
  })

  return {
    cfg: plan.targetCfg,
    ctx,
    subprocess,
    mountedCommandTimeoutSecs: plan.targetCfg.commandTimeoutSecs,
    signal: AbortSignal.timeout(Math.max(15000, plan.targetCfg.commandTimeoutSecs * 1000 + 8000)),
    async close() {
      ctx.teardown()
      await subprocess.cleanup()
      safeAssert(subprocess.activeCount === 0, 'no active child processes may remain after failure test')
    },
  }
}

/**
 * Execute one unified failure scenario plan with pre-spawn guarding,
 * post-execution evidence verification, and guaranteed cleanup.
 *
 * @param {ReturnType<typeof buildFailureScenarioPlan>} plan
 */
async function runFailurePlan(plan) {
  const env = createFailureEnv(plan)
  try {
    await plan.run(env)
  } finally {
    await env.close()
  }
}

/**
 * Load jointly validated failure config and execute one standalone scenario.
 *
 * @param {string} scenarioId
 */
async function executeStandaloneFailureScenario(scenarioId) {
  const baseCfg = await loadRealSshFailureConfig(process.env, { scenarioId })
  const plan = buildFailureScenarioPlan(baseCfg, scenarioId)
  await runFailurePlan(plan)
}

const STANDALONE_SCENARIO_TITLES = Object.freeze([
  ['RSSH-ERR-01', 'unknown SSH host key is rejected strictly without modifying known_hosts'],
  ['RSSH-ERR-02', 'changed SSH host key is rejected strictly without updating known_hosts'],
  ['RSSH-ERR-03', 'isolated target connection refused returns CONNECTION_FAILED without fallback'],
  ['RSSH-ERR-04', 'SSH connect-phase timeout distinguishes connection failure from overall timeout'],
  ['RSSH-ERR-05', 'plugin overall command timeout returns OPERATION_TIMEOUT with bounded wait and unknown remote exit'],
  ['RSSH-ERR-06', 'missing remote CLI (exit 127) returns CLI_NOT_FOUND'],
  ['RSSH-ERR-07', 'non-executable remote CLI (exit 126) returns PERMISSION_DENIED distinct from SSH auth failure'],
  ['RSSH-ERR-08', 'controlled remote execution policy denial returns COMMAND_NOT_ALLOWED with no retry'],
  ['RSSH-ERR-09', 'unclassified non-zero empty-stdout remote execution failure returns REMOTE_COMMAND_FAILED'],
  ['RSSH-ERR-10', 'valid Fast-Https CLI business error preserves official code and rejects SSH/JSON masquerade'],
  ['RSSH-ERR-11', 'in-flight user abort preserves sanitized AbortError and real termination state'],
])

for (const [scenarioId, title] of STANDALONE_SCENARIO_TITLES) {
  test(`${scenarioId} ${title}`, {
    skip: getFailureScenarioSkipReason(scenarioId, process.env),
  }, async () => {
    await executeStandaloneFailureScenario(scenarioId)
  })
}

test('RSSH-ERR-12 all configured failure paths protect sensitive SSH details and prevent target fallback', {
  skip: getFailureScenarioSkipReason('RSSH-ERR-12', process.env),
}, async () => {
  const baseCfg = await loadRealSshFailureConfig(process.env, { scenarioId: 'RSSH-ERR-12' })
  const plans = buildConfiguredFailureAuditPlans(baseCfg)
  const checks = plans.map((plan) => ({
    name: plan.scenarioId,
    run: () => runFailurePlan(plan),
  }))
  await runRsshErr12SensitiveProtectionAudit(checks)
})
