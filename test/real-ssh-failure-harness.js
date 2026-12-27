/**
 * Isolated real SSH failure-scenario integration test harness
 * (RSSH-ERR-01 .. RSSH-ERR-12).
 *
 * Reuses core SSH isolation, path/permission/inode validation, leak checks,
 * and sanitized assertion helpers from `test/real-ssh-harness.js` and
 * `test/real-subprocess-helper.js`.
 *
 * Security invariants:
 * - Independently gated behind `FAST_HTTPS_REAL_SSH_FAILURES=1`; setting only
 *   `FAST_HTTPS_REAL_SSH=1` never activates failure-scenario tests.
 * - Loopback target (`127.0.0.1`) and explicit isolated lab ports only.
 * - Reuses production `validateSshConfig` and `sshArgv` (strict host key
 *   checking, `-F none`, `IdentitiesOnly=yes`, `IdentityAgent=none`, no
 *   passwords, no custom SSH commands or extra args).
 * - Never reads private key contents; dedicated `known_hosts` fixtures for
 *   unknown/changed host key tests are distinct from both the private key and
 *   the trusted `known_hosts` file, and their digests are verified unchanged
 *   before and after execution.
 * - Every scenario enforces strict, multi-signal anti-false-positive evidence
 *   (never passes merely on `success === false`) and uses `safeAssert` so
 *   failure reports never leak raw secrets, paths, credentials, or SSH argv.
 *
 * Test-only helper: never included in the npm distribution payload.
 */

import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { basename, isAbsolute } from 'node:path'
import { toolErrorMessage } from '@deepseek-ai/dsh-tools/pipeline'
import { buildCliArgv } from '../lib/cli/argv.js'
import { ErrorCodes } from '../lib/cli/errors.js'
import { sshArgv, validateSshConfig } from '../lib/ssh-target.js'
import {
  ALLOWED_CONFIG_TEST_ERROR_CODES,
  ALLOWED_LOOPBACK_HOST,
  assertNoForbiddenSshEnvOverrides,
  buildPairedLocalServerEntry,
  buildRealSshServerEntry,
  DEFAULT_LOCAL_SERVER_ID,
  DEFAULT_SSH_CLI_PATH,
  DEFAULT_SSH_COMMAND_TIMEOUT_SECS,
  DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
  DEFAULT_SSH_SERVER_ID,
  isSameUnderlyingFile,
  OFFICIAL_CONFIG_TEST_EXIT_CODES,
  parseStrictIntEnv,
  RealSshConfigError,
  resolvePersonalSshDirs,
  safeAssert,
  validateDedicatedRegularFile,
} from './real-ssh-harness.js'

export const REAL_SSH_FAILURES_SKIP_REASON =
  'Set FAST_HTTPS_REAL_SSH_FAILURES=1 with isolated loopback SSH failure-lab env vars to run real SSH failure integration tests'

export const FAILURE_SCENARIO_IDS = Object.freeze([
  'RSSH-ERR-01',
  'RSSH-ERR-02',
  'RSSH-ERR-03',
  'RSSH-ERR-04',
  'RSSH-ERR-05',
  'RSSH-ERR-06',
  'RSSH-ERR-07',
  'RSSH-ERR-08',
  'RSSH-ERR-09',
  'RSSH-ERR-10',
  'RSSH-ERR-11',
  'RSSH-ERR-12',
])

const CONTROL_OR_LINE_BREAK = /[\u0000-\u001f\u007f-\u009f\r\n\u2028\u2029]/
const ANY_WHITESPACE = /\s/
const GATE_LABEL = 'FAST_HTTPS_REAL_SSH_FAILURES=1'

const DEFAULT_MISSING_CLI_PATH = '/nonexistent/fast-https-missing-cli'
const DEFAULT_CONNECT_TIMEOUT_SECS = 2
const DEFAULT_OVERALL_TIMEOUT_SECS = 2
const DEFAULT_ABORT_AFTER_MS = 150
const DEFAULT_BOUNDED_GRACE_BUFFER_MS = 7000

const ALLOWED_POLICY_ACTIONS = Object.freeze({
  runtime_status: Object.freeze({ tool: 'fast_https_runtime', input: Object.freeze({ action: 'status' }), cliArgs: Object.freeze(['runtime', 'status', '--json']) }),
  config_show: Object.freeze({ tool: 'fast_https_config', input: Object.freeze({ action: 'show' }), cliArgs: Object.freeze(['config', 'show', '--json']) }),
  site_list: Object.freeze({ tool: 'fast_https_site', input: Object.freeze({ action: 'list' }), cliArgs: Object.freeze(['site', 'list', '--json']) }),
  cert_list: Object.freeze({ tool: 'fast_https_cert', input: Object.freeze({ action: 'list' }), cliArgs: Object.freeze(['cert', 'list', '--json']) }),
})

const ALLOWED_SLOW_ACTIONS = Object.freeze({
  probe: Object.freeze({ tool: 'fast_https_server', input: Object.freeze({ action: 'probe' }), cliArgs: Object.freeze(['service', 'version', '--json']) }),
  service_status: Object.freeze({ tool: 'fast_https_service', input: Object.freeze({ action: 'status' }), cliArgs: Object.freeze(['service', 'status', '--json']) }),
  config_test: Object.freeze({ tool: 'fast_https_config', input: Object.freeze({ action: 'test' }), cliArgs: Object.freeze(['config', 'validate', '--json']) }),
  runtime_status: Object.freeze({ tool: 'fast_https_runtime', input: Object.freeze({ action: 'status' }), cliArgs: Object.freeze(['runtime', 'status', '--json']) }),
})

const VALID_INFLIGHT_ABORT_STATES = Object.freeze(['local-exited', 'host-error', 'grace-timeout'])

/**
 * Independent gate for real SSH failure integration tests.
 * Setting only `FAST_HTTPS_REAL_SSH=1` MUST NOT enable failure tests.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {boolean}
 */
export function isRealSshFailuresEnabled(env = process.env) {
  return env?.FAST_HTTPS_REAL_SSH_FAILURES === '1'
}

/**
 * Parse `FAST_HTTPS_SSH_FAILURE_SCENARIOS` into a strict Set of scenario IDs.
 * Empty or `"ALL"` selects all 12 failure scenarios.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {ReadonlySet<string>}
 */
export function parseSelectedFailureScenarios(env = process.env) {
  const raw = env?.FAST_HTTPS_SSH_FAILURE_SCENARIOS
  if (raw === undefined || raw === '' || raw.trim().toUpperCase() === 'ALL') {
    return new Set(FAILURE_SCENARIO_IDS)
  }
  if (CONTROL_OR_LINE_BREAK.test(raw)) {
    throw new RealSshConfigError(
      'INVALID_SCENARIO_SELECTION',
      'FAST_HTTPS_SSH_FAILURE_SCENARIOS contains invalid control characters',
    )
  }
  const items = raw.split(',').map((item) => item.trim().toUpperCase()).filter(Boolean)
  if (items.length === 0) {
    throw new RealSshConfigError(
      'INVALID_SCENARIO_SELECTION',
      'FAST_HTTPS_SSH_FAILURE_SCENARIOS must list one or more RSSH-ERR-* IDs or ALL',
    )
  }
  const selected = new Set()
  for (const id of items) {
    if (!FAILURE_SCENARIO_IDS.includes(id)) {
      throw new RealSshConfigError(
        'INVALID_SCENARIO_SELECTION',
        `Unknown failure scenario in FAST_HTTPS_SSH_FAILURE_SCENARIOS (allowed: ${FAILURE_SCENARIO_IDS.join(', ')})`,
      )
    }
    selected.add(id)
  }
  return selected
}

/**
 * Determine the `node:test` skip value for one `RSSH-ERR-*` scenario.
 * Returns `false` only when the independent gate is enabled AND the scenario
 * is selected (never throws during test registration if selection is invalid;
 * invalid selection is surfaced inside the test body via `loadRealSshFailureConfig`).
 *
 * @param {string} scenarioId
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {false | string}
 */
export function getFailureScenarioSkipReason(scenarioId, env = process.env) {
  if (!isRealSshFailuresEnabled(env)) {
    return REAL_SSH_FAILURES_SKIP_REASON
  }
  try {
    const selected = parseSelectedFailureScenarios(env)
    if (!selected.has(scenarioId)) {
      return `${scenarioId} not selected in FAST_HTTPS_SSH_FAILURE_SCENARIOS`
    }
    return false
  } catch {
    // Let the test execute and fail explicitly with RealSshConfigError.
    return false
  }
}

/**
 * Validate an absolute remote CLI path without whitespace or control chars.
 *
 * @param {string} value
 * @param {string} envName
 * @returns {string}
 */
function validateAbsoluteCliPath(value, envName) {
  if (
    typeof value !== 'string'
    || value.length === 0
    || !isAbsolute(value)
    || CONTROL_OR_LINE_BREAK.test(value)
    || ANY_WHITESPACE.test(value)
  ) {
    throw new RealSshConfigError(
      'INVALID_CLI_PATH',
      `${envName} must be an explicit absolute path without whitespace or control characters`,
    )
  }
  return value
}

/**
 * Validate a dedicated `known_hosts` fixture file (non-empty regular file,
 * not a symlink, not under `~/.ssh`, distinct from both the identity file and
 * any other known_hosts fixtures).
 *
 * @param {string | undefined} raw
 * @param {string} envName
 * @param {readonly string[]} restrictedDirs
 * @param {{ resolvedPath: string, realPath: string, stats: import('node:fs').Stats }} identityFile
 * @param {{ resolvedPath: string, realPath: string, stats: import('node:fs').Stats } | null} trustedKnownHosts
 */
async function validateDedicatedKnownHostsFixture(raw, envName, restrictedDirs, identityFile, trustedKnownHosts) {
  const inspected = await validateDedicatedRegularFile(raw, envName, restrictedDirs, GATE_LABEL)
  if (inspected.stats.size === 0) {
    throw new RealSshConfigError(
      'EMPTY_KNOWN_HOSTS',
      `${envName} must be a non-empty regular known_hosts fixture file`,
    )
  }
  if (isSameUnderlyingFile(identityFile, inspected)) {
    throw new RealSshConfigError(
      'SAME_IDENTITY_AND_KNOWN_HOSTS',
      `${envName} must refer to a different file than FAST_HTTPS_SSH_IDENTITY_FILE`,
    )
  }
  if (trustedKnownHosts && isSameUnderlyingFile(trustedKnownHosts, inspected)) {
    throw new RealSshConfigError(
      'SAME_KNOWN_HOSTS_FIXTURE',
      `${envName} must be an isolated fixture distinct from FAST_HTTPS_SSH_KNOWN_HOSTS_FILE so trusted records are never reused or altered`,
    )
  }
  return inspected
}

/**
 * Compute SHA-256 hex digest of a non-secret `known_hosts` fixture file so
 * tests can prove OpenSSH never wrote or updated host key entries.
 * Never call this on private keys.
 *
 * @param {string} filePath
 * @returns {Promise<string>}
 */
async function hashKnownHostsFile(filePath) {
  const bytes = await readFile(filePath)
  return createHash('sha256').update(bytes).digest('hex')
}

/**
 * Load and validate isolated configuration for the real SSH failure-scenario
 * harness. Validates base loopback + identity + known_hosts invariants first,
 * then validates scenario-specific parameters for the requested scenario(s).
 *
 * Never reads private key contents and never echoes secret values or paths in
 * thrown errors.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @param {{ homeDir?: string, scenarioId?: string }} [options]
 */
export async function loadRealSshFailureConfig(env = process.env, options = {}) {
  if (!isRealSshFailuresEnabled(env)) {
    throw new RealSshConfigError(
      'NOT_ENABLED',
      'Real SSH failure integration tests are disabled; set FAST_HTTPS_REAL_SSH_FAILURES=1 to enable',
    )
  }

  assertNoForbiddenSshEnvOverrides(env)
  const selectedScenarios = parseSelectedFailureScenarios(env)
  const activeScenarios = options.scenarioId ? new Set([options.scenarioId]) : selectedScenarios

  const restrictedDirs = await resolvePersonalSshDirs(options.homeDir)

  const host = env.FAST_HTTPS_SSH_HOST
  if (typeof host !== 'string' || host.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_HOST is required when ${GATE_LABEL}`)
  }
  if (host !== ALLOWED_LOOPBACK_HOST) {
    throw new RealSshConfigError(
      'NON_LOOPBACK_HOST',
      `FAST_HTTPS_SSH_HOST must be "${ALLOWED_LOOPBACK_HOST}" (isolated loopback failure-lab target only)`,
    )
  }

  const port = parseStrictIntEnv(env.FAST_HTTPS_SSH_PORT, 'FAST_HTTPS_SSH_PORT', 1, 65535, GATE_LABEL)

  const user = env.FAST_HTTPS_SSH_USER
  if (typeof user !== 'string' || user.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_USER is required when ${GATE_LABEL}`)
  }
  if (user.normalize('NFKC').toLowerCase() === 'root') {
    throw new RealSshConfigError('ROOT_USER_FORBIDDEN', 'FAST_HTTPS_SSH_USER must be a dedicated non-root test account')
  }

  const connectTimeoutSecs = env.FAST_HTTPS_SSH_CONNECT_TIMEOUT_SECS !== undefined && env.FAST_HTTPS_SSH_CONNECT_TIMEOUT_SECS !== ''
    ? parseStrictIntEnv(env.FAST_HTTPS_SSH_CONNECT_TIMEOUT_SECS, 'FAST_HTTPS_SSH_CONNECT_TIMEOUT_SECS', 1, 300, GATE_LABEL)
    : DEFAULT_SSH_CONNECT_TIMEOUT_SECS

  const commandTimeoutSecs = env.FAST_HTTPS_SSH_COMMAND_TIMEOUT_SECS !== undefined && env.FAST_HTTPS_SSH_COMMAND_TIMEOUT_SECS !== ''
    ? parseStrictIntEnv(env.FAST_HTTPS_SSH_COMMAND_TIMEOUT_SECS, 'FAST_HTTPS_SSH_COMMAND_TIMEOUT_SECS', 1, 300, GATE_LABEL)
    : DEFAULT_SSH_COMMAND_TIMEOUT_SECS

  const cliPath = validateAbsoluteCliPath(
    env.FAST_HTTPS_SSH_CLI_PATH || DEFAULT_SSH_CLI_PATH,
    'FAST_HTTPS_SSH_CLI_PATH',
  )
  const localCliPath = validateAbsoluteCliPath(
    env.FAST_HTTPS_SSH_LOCAL_CLI_PATH
      || (env.FAST_HTTPS_CLI_PATH && isAbsolute(env.FAST_HTTPS_CLI_PATH) ? env.FAST_HTTPS_CLI_PATH : DEFAULT_SSH_CLI_PATH),
    'FAST_HTTPS_SSH_LOCAL_CLI_PATH',
  )

  const identityRaw = env.FAST_HTTPS_SSH_IDENTITY_FILE
  if (typeof identityRaw !== 'string' || identityRaw.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_IDENTITY_FILE is required when ${GATE_LABEL}`)
  }
  const knownHostsRaw = env.FAST_HTTPS_SSH_KNOWN_HOSTS_FILE
  if (typeof knownHostsRaw !== 'string' || knownHostsRaw.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_KNOWN_HOSTS_FILE is required when ${GATE_LABEL}`)
  }

  const baseSsh = {
    host,
    port,
    user,
    connectTimeoutSecs,
    knownHostsFile: knownHostsRaw,
    privateKeyPath: identityRaw,
    passwordEnv: '',
    passphraseEnv: '',
    extraArgs: [],
  }

  let validatedSsh
  try {
    validatedSsh = validateSshConfig(baseSsh, DEFAULT_SSH_SERVER_ID)
    sshArgv(baseSsh, buildCliArgv(cliPath, 'version', []), DEFAULT_SSH_SERVER_ID)
  } catch (error) {
    throw new RealSshConfigError(
      'INVALID_SSH_CONFIG',
      error instanceof Error ? error.message : 'Invalid SSH configuration',
    )
  }

  const identity = await validateDedicatedRegularFile(
    validatedSsh.privateKeyPath,
    'FAST_HTTPS_SSH_IDENTITY_FILE',
    restrictedDirs,
    GATE_LABEL,
  )
  const modeBits = identity.stats.mode & 0o777
  const ownerReadable = (modeBits & 0o400) !== 0
  const hasGroupOrOtherOrExec = (modeBits & 0o177) !== 0
  if (!ownerReadable || hasGroupOrOtherOrExec) {
    throw new RealSshConfigError(
      'INVALID_KEY_PERMISSIONS',
      'FAST_HTTPS_SSH_IDENTITY_FILE permissions must be restricted to owner read/write or read-only (0600 or 0400)',
    )
  }
  if (identity.stats.size === 0) {
    throw new RealSshConfigError(
      'EMPTY_IDENTITY_FILE',
      'FAST_HTTPS_SSH_IDENTITY_FILE must be a non-empty regular file',
    )
  }

  const trustedKnownHosts = await validateDedicatedKnownHostsFixture(
    validatedSsh.knownHostsFile,
    'FAST_HTTPS_SSH_KNOWN_HOSTS_FILE',
    restrictedDirs,
    identity,
    null,
  )

  /** @type {Record<string, unknown>} */
  const scenarios = {}
  const need = (id) => activeScenarios.has(id)

  /** @type {{ resolvedPath: string, realPath: string, stats: import('node:fs').Stats } | null} */
  let unknownKhInspected = null
  // RSSH-ERR-01: Unknown host key fixture
  if (need('RSSH-ERR-01') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE)) {
    const unknownKhRaw = env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE
    if (unknownKhRaw) {
      try {
        validateSshConfig({ ...baseSsh, knownHostsFile: unknownKhRaw }, DEFAULT_SSH_SERVER_ID)
      } catch (error) {
        throw new RealSshConfigError('INVALID_SSH_CONFIG', error instanceof Error ? error.message : 'Invalid unknown known_hosts')
      }
    }
    const unknownKh = await validateDedicatedKnownHostsFixture(
      unknownKhRaw,
      'FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE',
      restrictedDirs,
      identity,
      trustedKnownHosts,
    )
    unknownKhInspected = unknownKh
    scenarios.unknownHostKey = Object.freeze({
      knownHostsFile: unknownKh.path,
      port,
    })
  }

  // RSSH-ERR-02: Changed host key fixture
  if (need('RSSH-ERR-02') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE)) {
    const changedKhRaw = env.FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE
    if (changedKhRaw) {
      try {
        validateSshConfig({ ...baseSsh, knownHostsFile: changedKhRaw }, DEFAULT_SSH_SERVER_ID)
      } catch (error) {
        throw new RealSshConfigError('INVALID_SSH_CONFIG', error instanceof Error ? error.message : 'Invalid changed known_hosts')
      }
    }
    const changedKh = await validateDedicatedKnownHostsFixture(
      changedKhRaw,
      'FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE',
      restrictedDirs,
      identity,
      trustedKnownHosts,
    )
    if (unknownKhInspected && isSameUnderlyingFile(unknownKhInspected, changedKh)) {
      throw new RealSshConfigError(
        'SAME_KNOWN_HOSTS_FIXTURE',
        'FAST_HTTPS_SSH_FAILURE_UNKNOWN_KNOWN_HOSTS_FILE and FAST_HTTPS_SSH_FAILURE_CHANGED_KNOWN_HOSTS_FILE must refer to distinct files',
      )
    }
    scenarios.changedHostKey = Object.freeze({
      knownHostsFile: changedKh.path,
      port,
    })
  }

  // RSSH-ERR-03: Connection refused port (distinct from active SSH lab port)
  if (need('RSSH-ERR-03') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_REFUSED_PORT)) {
    const refusedPort = parseStrictIntEnv(
      env.FAST_HTTPS_SSH_FAILURE_REFUSED_PORT,
      'FAST_HTTPS_SSH_FAILURE_REFUSED_PORT',
      1,
      65535,
      GATE_LABEL,
    )
    if (refusedPort === port) {
      throw new RealSshConfigError(
        'INVALID_FAILURE_PORT',
        'FAST_HTTPS_SSH_FAILURE_REFUSED_PORT must be distinct from FAST_HTTPS_SSH_PORT',
      )
    }
    scenarios.connectionRefused = Object.freeze({ port: refusedPort })
  }

  // RSSH-ERR-04: SSH connect timeout target
  if (need('RSSH-ERR-04') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT)) {
    const timeoutPort = parseStrictIntEnv(
      env.FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT,
      'FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT',
      1,
      65535,
      GATE_LABEL,
    )
    if (timeoutPort === port) {
      throw new RealSshConfigError(
        'INVALID_FAILURE_PORT',
        'FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_PORT must be distinct from FAST_HTTPS_SSH_PORT',
      )
    }
    const sshConnectTimeoutSecs = env.FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_SECS
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_SECS, 'FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_SECS', 1, 30, GATE_LABEL)
      : DEFAULT_CONNECT_TIMEOUT_SECS
    const expectCode = env.FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_EXPECT || ErrorCodes.CONNECTION_FAILED
    if (expectCode !== ErrorCodes.CONNECTION_FAILED && expectCode !== ErrorCodes.OPERATION_TIMEOUT) {
      throw new RealSshConfigError(
        'INVALID_EXPECTATION',
        'FAST_HTTPS_SSH_FAILURE_CONNECT_TIMEOUT_EXPECT must be CONNECTION_FAILED or OPERATION_TIMEOUT',
      )
    }
    scenarios.connectTimeout = Object.freeze({
      port: timeoutPort,
      connectTimeoutSecs: expectCode === ErrorCodes.OPERATION_TIMEOUT
        ? Math.max(connectTimeoutSecs, sshConnectTimeoutSecs + 5)
        : sshConnectTimeoutSecs,
      commandTimeoutSecs: expectCode === ErrorCodes.OPERATION_TIMEOUT
        ? sshConnectTimeoutSecs
        : Math.max(commandTimeoutSecs, sshConnectTimeoutSecs + 5),
      expectedCode: expectCode,
    })
  }

  // RSSH-ERR-05: Plugin overall command timeout
  if (need('RSSH-ERR-05') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_SLOW_PORT)) {
    const slowPort = env.FAST_HTTPS_SSH_FAILURE_SLOW_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_SLOW_PORT, 'FAST_HTTPS_SSH_FAILURE_SLOW_PORT', 1, 65535, GATE_LABEL)
      : port
    const slowCliPath = validateAbsoluteCliPath(
      env.FAST_HTTPS_SSH_FAILURE_SLOW_CLI_PATH || cliPath,
      'FAST_HTTPS_SSH_FAILURE_SLOW_CLI_PATH',
    )
    const slowActionKey = env.FAST_HTTPS_SSH_FAILURE_SLOW_ACTION || 'service_status'
    if (!Object.hasOwn(ALLOWED_SLOW_ACTIONS, slowActionKey)) {
      throw new RealSshConfigError(
        'INVALID_EXPECTATION',
        `FAST_HTTPS_SSH_FAILURE_SLOW_ACTION must be one of: ${Object.keys(ALLOWED_SLOW_ACTIONS).join(', ')}`,
      )
    }
    const overallTimeoutSecs = env.FAST_HTTPS_SSH_FAILURE_OVERALL_TIMEOUT_SECS
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_OVERALL_TIMEOUT_SECS, 'FAST_HTTPS_SSH_FAILURE_OVERALL_TIMEOUT_SECS', 1, 30, GATE_LABEL)
      : DEFAULT_OVERALL_TIMEOUT_SECS
    scenarios.overallTimeout = Object.freeze({
      port: slowPort,
      cliPath: slowCliPath,
      actionKey: slowActionKey,
      actionSpec: ALLOWED_SLOW_ACTIONS[slowActionKey],
      commandTimeoutSecs: overallTimeoutSecs,
      connectTimeoutSecs: Math.max(connectTimeoutSecs, overallTimeoutSecs + 3),
    })
  }

  // RSSH-ERR-06: Remote CLI missing (exit 127)
  if (need('RSSH-ERR-06') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_MISSING_CLI_PATH)) {
    const cliPort = env.FAST_HTTPS_SSH_FAILURE_CLI_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_CLI_PORT, 'FAST_HTTPS_SSH_FAILURE_CLI_PORT', 1, 65535, GATE_LABEL)
      : port
    const missingCliPath = validateAbsoluteCliPath(
      env.FAST_HTTPS_SSH_FAILURE_MISSING_CLI_PATH || DEFAULT_MISSING_CLI_PATH,
      'FAST_HTTPS_SSH_FAILURE_MISSING_CLI_PATH',
    )
    scenarios.remoteCliMissing = Object.freeze({
      port: cliPort,
      cliPath: missingCliPath,
    })
  }

  // RSSH-ERR-07: Remote CLI not executable (exit 126)
  if (need('RSSH-ERR-07') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_NONEXEC_CLI_PATH)) {
    const cliPort = env.FAST_HTTPS_SSH_FAILURE_CLI_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_CLI_PORT, 'FAST_HTTPS_SSH_FAILURE_CLI_PORT', 1, 65535, GATE_LABEL)
      : port
    const rawNonExec = env.FAST_HTTPS_SSH_FAILURE_NONEXEC_CLI_PATH
    if (typeof rawNonExec !== 'string' || rawNonExec.length === 0) {
      throw new RealSshConfigError(
        'MISSING_REQUIRED',
        `FAST_HTTPS_SSH_FAILURE_NONEXEC_CLI_PATH is required for RSSH-ERR-07 when ${GATE_LABEL}`,
      )
    }
    const nonExecCliPath = validateAbsoluteCliPath(rawNonExec, 'FAST_HTTPS_SSH_FAILURE_NONEXEC_CLI_PATH')
    scenarios.remoteCliNotExecutable = Object.freeze({
      port: cliPort,
      cliPath: nonExecCliPath,
    })
  }

  // RSSH-ERR-08: Controlled remote policy denial (COMMAND_NOT_ALLOWED)
  if (need('RSSH-ERR-08') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_POLICY_PORT)) {
    const policyPort = env.FAST_HTTPS_SSH_FAILURE_POLICY_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_POLICY_PORT, 'FAST_HTTPS_SSH_FAILURE_POLICY_PORT', 1, 65535, GATE_LABEL)
      : port
    const policyActionKey = env.FAST_HTTPS_SSH_FAILURE_POLICY_ACTION || 'runtime_status'
    if (!Object.hasOwn(ALLOWED_POLICY_ACTIONS, policyActionKey)) {
      throw new RealSshConfigError(
        'INVALID_EXPECTATION',
        `FAST_HTTPS_SSH_FAILURE_POLICY_ACTION must be one of: ${Object.keys(ALLOWED_POLICY_ACTIONS).join(', ')}`,
      )
    }
    scenarios.remotePolicyDenied = Object.freeze({
      port: policyPort,
      actionKey: policyActionKey,
      actionSpec: ALLOWED_POLICY_ACTIONS[policyActionKey],
    })
  }

  // RSSH-ERR-09: Unknown remote execution failure (REMOTE_COMMAND_FAILED)
  if (need('RSSH-ERR-09') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_PORT)) {
    const unknownExecPort = env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_PORT, 'FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_PORT', 1, 65535, GATE_LABEL)
      : port
    const unknownExecActionKey = env.FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_ACTION || 'config_show'
    if (!Object.hasOwn(ALLOWED_POLICY_ACTIONS, unknownExecActionKey)) {
      throw new RealSshConfigError(
        'INVALID_EXPECTATION',
        `FAST_HTTPS_SSH_FAILURE_UNKNOWN_EXEC_ACTION must be one of: ${Object.keys(ALLOWED_POLICY_ACTIONS).join(', ')}`,
      )
    }
    scenarios.remoteUnknownFailure = Object.freeze({
      port: unknownExecPort,
      actionKey: unknownExecActionKey,
      actionSpec: ALLOWED_POLICY_ACTIONS[unknownExecActionKey],
    })
  }

  // RSSH-ERR-10: Valid Fast-Https CLI business error
  if (need('RSSH-ERR-10') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE)) {
    const bizPort = env.FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_PORT, 'FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_PORT', 1, 65535, GATE_LABEL)
      : port
    const bizCliPath = validateAbsoluteCliPath(
      env.FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CLI_PATH || cliPath,
      'FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CLI_PATH',
    )
    const bizCode = env.FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE
    if (typeof bizCode !== 'string' || bizCode.length === 0) {
      throw new RealSshConfigError(
        'MISSING_REQUIRED',
        `FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE is required for RSSH-ERR-10 when ${GATE_LABEL}`,
      )
    }
    if (!ALLOWED_CONFIG_TEST_ERROR_CODES.includes(bizCode)) {
      throw new RealSshConfigError(
        'INVALID_EXPECTATION',
        `FAST_HTTPS_SSH_FAILURE_BUSINESS_ERROR_CODE must be one of: ${ALLOWED_CONFIG_TEST_ERROR_CODES.join(', ')}`,
      )
    }
    scenarios.businessError = Object.freeze({
      port: bizPort,
      cliPath: bizCliPath,
      expectedCode: bizCode,
      expectedExitCode: OFFICIAL_CONFIG_TEST_EXIT_CODES[bizCode],
    })
  }

  // RSSH-ERR-11: In-flight user abort
  if (need('RSSH-ERR-11') || (need('RSSH-ERR-12') && env.FAST_HTTPS_SSH_FAILURE_ABORT_PORT)) {
    const abortPort = env.FAST_HTTPS_SSH_FAILURE_ABORT_PORT
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_ABORT_PORT, 'FAST_HTTPS_SSH_FAILURE_ABORT_PORT', 1, 65535, GATE_LABEL)
      : (env.FAST_HTTPS_SSH_FAILURE_SLOW_PORT
        ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_SLOW_PORT, 'FAST_HTTPS_SSH_FAILURE_SLOW_PORT', 1, 65535, GATE_LABEL)
        : port)
    const abortCliPath = validateAbsoluteCliPath(
      env.FAST_HTTPS_SSH_FAILURE_ABORT_CLI_PATH || env.FAST_HTTPS_SSH_FAILURE_SLOW_CLI_PATH || cliPath,
      'FAST_HTTPS_SSH_FAILURE_ABORT_CLI_PATH',
    )
    const abortAfterMs = env.FAST_HTTPS_SSH_FAILURE_ABORT_AFTER_MS
      ? parseStrictIntEnv(env.FAST_HTTPS_SSH_FAILURE_ABORT_AFTER_MS, 'FAST_HTTPS_SSH_FAILURE_ABORT_AFTER_MS', 20, 5000, GATE_LABEL)
      : DEFAULT_ABORT_AFTER_MS
    scenarios.userAbort = Object.freeze({
      port: abortPort,
      cliPath: abortCliPath,
      abortAfterMs,
    })
  }

  return Object.freeze({
    serverId: DEFAULT_SSH_SERVER_ID,
    localServerId: DEFAULT_LOCAL_SERVER_ID,
    deniedServerId: 'ssh-denied',
    cliPath,
    localCliPath,
    commandTimeoutSecs,
    selectedScenarios,
    ssh: Object.freeze({
      ...validatedSsh,
      passwordEnv: '',
      passphraseEnv: '',
      extraArgs: Object.freeze([]),
    }),
    scenarios: Object.freeze(scenarios),
  })
}

/**
 * Build a derived `cfg` view targeting a specific isolated failure port,
 * `known_hosts` fixture, `cliPath`, or timeout override while preserving all
 * security invariants.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} baseCfg
 * @param {{
 *   port?: number,
 *   knownHostsFile?: string,
 *   cliPath?: string,
 *   connectTimeoutSecs?: number,
 *   commandTimeoutSecs?: number,
 * }} overrides
 */
export function deriveFailureTargetConfig(baseCfg, overrides = {}) {
  return Object.freeze({
    ...baseCfg,
    cliPath: overrides.cliPath ?? baseCfg.cliPath,
    commandTimeoutSecs: overrides.commandTimeoutSecs ?? baseCfg.commandTimeoutSecs,
    ssh: Object.freeze({
      ...baseCfg.ssh,
      port: overrides.port ?? baseCfg.ssh.port,
      knownHostsFile: overrides.knownHostsFile ?? baseCfg.ssh.knownHostsFile,
      connectTimeoutSecs: overrides.connectTimeoutSecs ?? baseCfg.ssh.connectTimeoutSecs,
    }),
  })
}

/**
 * Build the isolated multi-target server list for failure-path verification:
 * paired local target + target SSH failure server + read-denied SSH server.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} targetCfg
 */
export function buildFailureLabServers(targetCfg) {
  return [
    buildPairedLocalServerEntry(targetCfg),
    buildRealSshServerEntry(targetCfg, {
      id: targetCfg.serverId,
      label: 'Isolated SSH Failure Target',
      allowRead: true,
    }),
    buildRealSshServerEntry(targetCfg, {
      id: targetCfg.deniedServerId ?? 'ssh-denied',
      label: 'Read-Denied SSH Target',
      allowRead: false,
    }),
  ]
}

/**
 * Compare two string arrays for exact equality without echoing values on fail.
 *
 * @param {readonly string[] | undefined} actual
 * @param {readonly string[]} expected
 * @returns {boolean}
 */
function stringListEquals(actual, expected) {
  return Array.isArray(actual)
    && actual.length === expected.length
    && actual.every((item, index) => item === expected[index])
}

/**
 * Check that model-visible failure outputs, rendered text, AbortError messages,
 * and execution records do not leak SSH identity files, known_hosts paths,
 * connection strings, OpenSSH flags, PEM headers, raw OpenSSH diagnostics,
 * unauthorized server IDs, or raw policy markers.
 *
 * Allows the plugin's own fixed sanitized host-key error summaries while
 * strictly forbidding raw OpenSSH stderr banners/lines (such as
 * `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED`, `Offending ... key in`,
 * `No ... host key is known for`, `The authenticity of host`, or
 * `ssh: connect to host`).
 *
 * @param {unknown} payload
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} cfg
 * @param {string} label
 * @param {readonly [string, string][]} [extraForbidden=[]]
 */
export function assertNoFailureSensitiveLeak(payload, cfg, label, extraForbidden = []) {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload)
  const forbiddenExact = [
    ['privateKeyPath', cfg.ssh.privateKeyPath],
    ['knownHostsFile', cfg.ssh.knownHostsFile],
    ['user@host', `${cfg.ssh.user}@${cfg.ssh.host}`],
    ['host:port', `${cfg.ssh.host}:${cfg.ssh.port}`],
    ['ssh port flag', `-p ${cfg.ssh.port}`],
    ['IdentityFile option', 'IdentityFile='],
    ['UserKnownHostsFile option', 'UserKnownHostsFile='],
    ['IdentitiesOnly option', 'IdentitiesOnly='],
    ['StrictHostKeyChecking option', 'StrictHostKeyChecking='],
    ['IdentityAgent option', 'IdentityAgent='],
    ['isolated config flag', '-F none'],
    ['passwordEnv field', 'passwordEnv'],
    ['passphraseEnv field', 'passphraseEnv'],
    ['unauthorized server id', cfg.deniedServerId ?? 'ssh-denied'],
    ['lab-only policy marker', 'FH_LAB_POLICY_DENIED'],
    ['raw controlled policy marker', 'FAST_HTTPS_SSH_POLICY_DENIED'],
    ...extraForbidden,
  ]

  const keyBase = basename(cfg.ssh.privateKeyPath)
  if (keyBase.length >= 6) {
    forbiddenExact.push(['privateKey basename', keyBase])
  }
  if (cfg.scenarios?.unknownHostKey?.knownHostsFile) {
    forbiddenExact.push(['unknown known_hosts fixture path', cfg.scenarios.unknownHostKey.knownHostsFile])
  }
  if (cfg.scenarios?.changedHostKey?.knownHostsFile) {
    forbiddenExact.push(['changed known_hosts fixture path', cfg.scenarios.changedHostKey.knownHostsFile])
  }

  for (const [desc, needle] of forbiddenExact) {
    if (needle && serialized.includes(needle)) {
      safeAssert(false, `${label} leaked sensitive detail (${desc})`)
    }
  }

  const forbiddenPatterns = [
    ['PEM private key block', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
    ['raw OpenSSH auth failure', /Permission denied \([^)]*publickey[^)]*\)/i],
    ['raw OpenSSH host key banner', /WARNING:\s*REMOTE HOST IDENTIFICATION HAS CHANGED|Offending (?:\S+ )?key in|No [a-z0-9-]+ host key is known for|The authenticity of host|Add correct host key in/i],
    ['raw OpenSSH transport error', /kex_exchange_identification|ssh: connect to host/i],
  ]

  for (const [desc, pattern] of forbiddenPatterns) {
    if (pattern.test(serialized)) {
      safeAssert(false, `${label} leaked sensitive SSH detail (${desc})`)
    }
  }
}

/**
 * Render tool output and check both structured result and rendered text for
 * sensitive leaks BEFORE any business assertions run.
 *
 * @param {object} tool
 * @param {Record<string, unknown>} args
 * @param {Record<string, unknown>} result
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} cfg
 * @param {string} label
 * @param {readonly [string, string][]} [extraForbidden=[]]
 * @returns {string}
 */
function renderAndAuditFailureOutput(tool, args, result, cfg, label, extraForbidden = []) {
  assertNoFailureSensitiveLeak(result, cfg, `${label} result`, extraForbidden)
  const rendered = tool.output.render(args, result)
  safeAssert(
    Array.isArray(rendered) && rendered.length > 0 && typeof rendered[0]?.text === 'string',
    `${label} output.render must return a non-empty text block`,
  )
  const renderedText = rendered[0].text
  assertNoFailureSensitiveLeak(renderedText, cfg, `${label} render`, extraForbidden)
  return renderedText
}

/**
 * Verify common single-call, zero-retry, zero-fallback SSH failure invariants.
 *
 * @param {object} env
 * @param {number} startSpawn
 * @param {number} startRecord
 * @param {readonly string[]} expectedRemoteArgv
 * @param {string} label
 */
function assertSingleSshFailureExecution(env, startSpawn, startRecord, expectedRemoteArgv, label) {
  safeAssert(env.ctx.fsRequests === 0 && env.ctx.credentialRequests === 0, `${label} must not access fs or credentials`)
  const spawns = env.subprocess.spawnCalls.slice(startSpawn)
  const records = env.subprocess.executionRecords.slice(startRecord)
  safeAssert(spawns.length === 1, `${label} must spawn exactly one SSH subprocess with zero internal retries or target fallbacks`)
  safeAssert(records.length === 1, `${label} must produce exactly one sanitized execution record`)
  const record = records[0]
  assertNoFailureSensitiveLeak(record, env.cfg, `${label} execution record`)
  safeAssert(record.transport === 'ssh', `${label} execution record must use ssh transport (no local fallback)`)
  safeAssert(
    stringListEquals(record.remoteArgv, expectedRemoteArgv),
    `${label} executed an unexpected remote CLI argv`,
  )
  return record
}

/**
 * Assert common tool-boundary failure contract (untrusted, exact server_id,
 * expected error code, rendered untrusted banner).
 *
 * @param {Record<string, unknown>} result
 * @param {string} renderedText
 * @param {Awaited<ReturnType<typeof loadRealSshFailureConfig>>} cfg
 * @param {string} expectedErrorCode
 * @param {string} label
 */
function assertFailureToolContract(result, renderedText, cfg, expectedErrorCode, label) {
  safeAssert(result.success === false, `${label} must fail (unexpected success rejected)`)
  safeAssert(result.server_id === cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)
  safeAssert(result.data === undefined || result.data === null, `${label} failed result must not carry business data`)
  safeAssert(
    result.error?.code === expectedErrorCode,
    `${label} plugin error code did not match expected ${expectedErrorCode}`,
  )
  safeAssert(
    typeof result.error?.message === 'string' && result.error.message.trim().length > 0,
    `${label} error message must be non-empty`,
  )
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`${cfg.serverId}: ${expectedErrorCode}`), `${label} render must include server_id and expected error code`)
}

/**
 * RSSH-ERR-01: Unknown SSH host key.
 * Verifies strict host key rejection, `exitCode=255`, `host_key_verification_failed`,
 * zero retry/fallback, and unchanged `known_hosts` fixture (never auto-written).
 */
export async function runRsshErr01UnknownHostKey(env, label = 'RSSH-ERR-01 unknown host key') {
  const fixturePath = env.cfg.ssh.knownHostsFile
  const beforeHash = env.skipKnownHostsHash ? null : await hashKnownHostsFile(fixturePath)
  const serverTool = env.ctx.registered.get('fast_https_server')
  const args = { action: 'info', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await serverTool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(serverTool, args, result, env.cfg, label)

  // `server.info` normally runs version + config path; unknown host key must stop after first command!
  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'version', '--json'],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must terminate normally from OpenSSH`)
  safeAssert(record.exitCode === 255, `${label} requires OpenSSH transport exit code 255`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  safeAssert(
    record.sshFailureCategory === 'host_key_verification_failed',
    `${label} insufficient or mismatched evidence: expected host_key_verification_failed`,
  )
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.CONNECTION_FAILED, label)
  safeAssert(/host key verification failed|unknown or not trusted/i.test(result.error.message), `${label} message must describe host key verification failure`)

  if (beforeHash !== null) {
    const afterHash = await hashKnownHostsFile(fixturePath)
    safeAssert(afterHash === beforeHash, `${label} must not modify or append to known_hosts fixture`)
  }
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-02: Changed SSH host key.
 * Verifies strict mismatch rejection, `exitCode=255`, `host_key_changed`,
 * stops subsequent commands in `server.info`, and leaves `known_hosts` unchanged.
 */
export async function runRsshErr02ChangedHostKey(env, label = 'RSSH-ERR-02 changed host key') {
  const fixturePath = env.cfg.ssh.knownHostsFile
  const beforeHash = env.skipKnownHostsHash ? null : await hashKnownHostsFile(fixturePath)
  const serverTool = env.ctx.registered.get('fast_https_server')
  const args = { action: 'info', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await serverTool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(serverTool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'version', '--json'],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must terminate normally from OpenSSH`)
  safeAssert(record.exitCode === 255, `${label} requires OpenSSH transport exit code 255`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  safeAssert(
    record.sshFailureCategory === 'host_key_changed',
    `${label} insufficient or mismatched evidence: expected host_key_changed`,
  )
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.CONNECTION_FAILED, label)
  safeAssert(/host key mismatch|identification has changed/i.test(result.error.message), `${label} message must describe host key change`)

  if (beforeHash !== null) {
    const afterHash = await hashKnownHostsFile(fixturePath)
    safeAssert(afterHash === beforeHash, `${label} must not auto-update known_hosts fixture`)
  }
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-03: Isolated target connection refused.
 * Verifies `exitCode=255`, `connection_refused`, `CONNECTION_FAILED`, zero
 * retry, and zero fallback to paired local target.
 */
export async function runRsshErr03ConnectionRefused(env, label = 'RSSH-ERR-03 connection refused') {
  const serviceTool = env.ctx.registered.get('fast_https_service')
  const args = { action: 'status', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await serviceTool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(serviceTool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'status', '--json'],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must terminate normally from OpenSSH`)
  safeAssert(record.exitCode === 255, `${label} requires OpenSSH transport exit code 255`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  safeAssert(
    record.sshFailureCategory === 'connection_refused',
    `${label} insufficient or mismatched evidence: expected connection_refused`,
  )
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.CONNECTION_FAILED, label)
  safeAssert(/connection refused/i.test(result.error.message), `${label} message must identify connection refused`)
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-04: SSH connect-phase timeout.
 * Distinguishes SSH `ConnectTimeout` (`CONNECTION_FAILED`, `exitCode=255`,
 * `connect_timeout`) from plugin overall command timeout (`OPERATION_TIMEOUT`),
 * failing if observed classification contradicts configured expectation or
 * lacks distinguishing evidence.
 */
export async function runRsshErr04ConnectTimeout(env, label = 'RSSH-ERR-04 SSH connect timeout') {
  const serviceTool = env.ctx.registered.get('fast_https_service')
  const args = { action: 'status', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const expectedCode = env.cfg.scenarios?.connectTimeout?.expectedCode ?? ErrorCodes.CONNECTION_FAILED

  const startedAt = Date.now()
  const result = await serviceTool.execute(args, { signal: env.signal })
  const elapsedMs = Date.now() - startedAt
  const renderedText = renderAndAuditFailureOutput(serviceTool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'status', '--json'],
    label,
  )
  safeAssert(record.spawnError === false, `${label} must not fail with local spawn error`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  assertFailureToolContract(result, renderedText, env.cfg, expectedCode, label)

  if (expectedCode === ErrorCodes.CONNECTION_FAILED) {
    safeAssert(record.exitCode === 255 && record.signal === null, `${label} SSH connect timeout must exit with OpenSSH code 255`)
    safeAssert(
      record.sshFailureCategory === 'connect_timeout',
      `${label} insufficient or mismatched evidence: expected sshFailureCategory=connect_timeout`,
    )
    safeAssert(/timed out while connecting/i.test(result.error.message), `${label} message must identify SSH connect timeout`)
  } else {
    safeAssert(record.terminated === true, `${label} OPERATION_TIMEOUT must show subprocess termination was requested`)
    safeAssert(/remote command exit is unknown|exit states are unknown/i.test(result.error.message), `${label} timeout message must not claim remote command exited`)
  }
  return { result, renderedText, record, elapsedMs, observedClassification: result.error.code }
}

/**
 * RSSH-ERR-05: Plugin overall command timeout.
 * Verifies `OPERATION_TIMEOUT`, bounded elapsed wait, `terminated=true`,
 * never claims remote command exited, and zero retries.
 */
export async function runRsshErr05OverallTimeout(env, label = 'RSSH-ERR-05 overall command timeout') {
  const actionSpec = env.cfg.scenarios?.overallTimeout?.actionSpec ?? ALLOWED_SLOW_ACTIONS.service_status
  const tool = env.ctx.registered.get(actionSpec.tool)
  const args = { ...actionSpec.input, server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const maxBoundedMs = env.maxBoundedWaitMs ?? ((env.cfg.commandTimeoutSecs * 1000) + DEFAULT_BOUNDED_GRACE_BUFFER_MS)

  const startedAt = Date.now()
  const result = await tool.execute(args, { signal: env.signal })
  const elapsedMs = Date.now() - startedAt
  const renderedText = renderAndAuditFailureOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, ...actionSpec.cliArgs],
    label,
  )
  safeAssert(elapsedMs <= maxBoundedMs, `${label} wait exceeded bounded timeout + grace ceiling`)
  safeAssert(record.spawnError === false, `${label} must not fail with local spawn error`)
  safeAssert(record.terminated === true, `${label} must request local subprocess termination on timeout`)
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.OPERATION_TIMEOUT, label)
  safeAssert(/timed out and was not retried/i.test(result.error.message), `${label} message must report non-retried timeout`)
  safeAssert(/remote command exit is unknown|remote command exit states are unknown/i.test(result.error.message), `${label} must not assert that remote process exited`)
  safeAssert(!/remote command exited\b/i.test(result.error.message), `${label} must never claim remote process exited`)
  return { result, renderedText, record, elapsedMs }
}

/**
 * RSSH-ERR-06: Remote CLI missing (exit code 127).
 */
export async function runRsshErr06RemoteCliMissing(env, label = 'RSSH-ERR-06 remote CLI missing (127)') {
  const serverTool = env.ctx.registered.get('fast_https_server')
  const args = { action: 'probe', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await serverTool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(serverTool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'version', '--json'],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must exit normally without spawn error or signal`)
  safeAssert(record.exitCode === 127, `${label} requires POSIX command-not-found exit code 127`)
  safeAssert(record.sshFailureCategory === 'remote_cli_not_found', `${label} expected remote_cli_not_found category`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  assertFailureToolContract(result, renderedText, env.cfg, 'CLI_NOT_FOUND', label)
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-07: Remote CLI not executable (exit code 126).
 * Strictly distinguishes exit 126 from SSH 255 publickey auth failure (which
 * also surfaces `PERMISSION_DENIED`).
 */
export async function runRsshErr07RemoteCliNotExecutable(env, label = 'RSSH-ERR-07 remote CLI not executable (126)') {
  const serverTool = env.ctx.registered.get('fast_https_server')
  const args = { action: 'probe', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await serverTool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(serverTool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'version', '--json'],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must exit normally without spawn error or signal`)
  safeAssert(record.exitCode === 126, `${label} requires POSIX cannot-execute exit code 126 (rejects SSH 255 auth masquerade)`)
  safeAssert(record.sshFailureCategory === 'remote_cli_permission_denied', `${label} expected remote_cli_permission_denied category`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.PERMISSION_DENIED, label)
  safeAssert(/not executable|permission was denied on the target host/i.test(result.error.message), `${label} message must identify remote CLI permission error`)
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-08: Explicit controlled remote execution policy denial.
 * Requires positive non-255/127/126 exit code, blank stdout, untruncated
 * stderr matching controlled policy protocol (`remote_policy_denied`),
 * `COMMAND_NOT_ALLOWED`, fixed sanitized guidance, and zero retry.
 */
export async function runRsshErr08RemotePolicyDenied(env, label = 'RSSH-ERR-08 remote policy denied') {
  const actionSpec = env.cfg.scenarios?.remotePolicyDenied?.actionSpec ?? ALLOWED_POLICY_ACTIONS.runtime_status
  const tool = env.ctx.registered.get(actionSpec.tool)
  const args = { ...actionSpec.input, server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, ...actionSpec.cliArgs],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must terminate normally`)
  safeAssert(
    typeof record.exitCode === 'number' && record.exitCode > 0 && ![126, 127, 255].includes(record.exitCode),
    `${label} requires positive non-255/127/126 exit code`,
  )
  safeAssert(record.stdoutBlank === true && record.stdoutTruncated === false, `${label} requires blank untruncated stdout`)
  safeAssert(record.stderrTruncated === false, `${label} truncated stderr cannot be trusted as policy denial evidence`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  safeAssert(
    record.sshFailureCategory === 'remote_policy_denied',
    `${label} insufficient or mismatched evidence: expected remote_policy_denied`,
  )
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.COMMAND_NOT_ALLOWED, label)
  safeAssert(/execution policy does not allow/i.test(result.error.message), `${label} must include safe policy denial notice`)
  safeAssert(/do not retry/i.test(result.error.message), `${label} must include no-retry guidance`)
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-09: Unclassified non-zero empty-stdout remote execution failure.
 * Requires non-zero non-255/127/126 exit code, blank stdout, no more specific
 * SSH failure category, and conservative `REMOTE_COMMAND_FAILED` classification.
 */
export async function runRsshErr09RemoteUnknownFailure(env, label = 'RSSH-ERR-09 remote unknown execution failure') {
  const actionSpec = env.cfg.scenarios?.remoteUnknownFailure?.actionSpec ?? ALLOWED_POLICY_ACTIONS.config_show
  const tool = env.ctx.registered.get(actionSpec.tool)
  const args = { ...actionSpec.input, server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, ...actionSpec.cliArgs],
    label,
  )
  safeAssert(record.spawnError === false, `${label} must not fail with local spawn error`)
  safeAssert(
    typeof record.exitCode === 'number' && record.exitCode !== 0 && ![126, 127, 255].includes(record.exitCode),
    `${label} requires non-zero non-255/127/126 exit code`,
  )
  safeAssert(record.stdoutBlank === true && record.stdoutTruncated === false, `${label} requires blank untruncated stdout`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain valid business JSON`)
  safeAssert(
    record.sshFailureCategory === null,
    `${label} expected unclassified remote failure (sshFailureCategory=null)`,
  )
  assertFailureToolContract(result, renderedText, env.cfg, ErrorCodes.REMOTE_COMMAND_FAILED, label)
  safeAssert(/without returning a valid business response/i.test(result.error.message), `${label} must report missing valid business response`)
  safeAssert(!/valid JSON/i.test(result.error.message), `${label} must not misreport as JSON parse error`)
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-10: Valid Fast-Https CLI business error over SSH.
 * Strictly requires valid `config.validate` JSON error envelope and matching
 * official exit code (`PERMISSION_DENIED=3`, `CONFIG_INVALID=5`, `NOT_FOUND=9`),
 * preventing SSH 255/126/127, invalid JSON, or `REMOTE_COMMAND_FAILED` from
 * masquerading as a business error.
 */
export async function runRsshErr10BusinessError(env, label = 'RSSH-ERR-10 valid CLI business error') {
  const expectedCode = env.cfg.scenarios?.businessError?.expectedCode
  const expectedExitCode = env.cfg.scenarios?.businessError?.expectedExitCode
  safeAssert(
    typeof expectedCode === 'string' && typeof expectedExitCode === 'number',
    `${label} requires configured expected official business error code`,
  )

  const configTool = env.ctx.registered.get('fast_https_config')
  const args = { action: 'test', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await configTool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditFailureOutput(configTool, args, result, env.cfg, label)

  const record = assertSingleSshFailureExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'config', 'validate', '--json'],
    label,
  )
  safeAssert(record.spawnError === false && record.signal === null, `${label} must terminate cleanly without spawn error or signal`)
  safeAssert(record.stdoutTruncated === false, `${label} stdout must not be truncated`)
  safeAssert(
    record.exitCode === expectedExitCode,
    `${label} exit code must match official Fast-Https exit code for ${expectedCode} (expected ${expectedExitCode})`,
  )
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false && record.envelope.ok === false,
    `${label} requires a valid, complete Fast-Https JSON business error envelope`,
  )
  safeAssert(record.envelope.command === 'config.validate', `${label} JSON command must be config.validate`)
  safeAssert(record.envelope.errorCode === expectedCode, `${label} raw CLI business error code mismatch`)
  assertFailureToolContract(result, renderedText, env.cfg, expectedCode, label)
  return { result, renderedText, record }
}

/**
 * RSSH-ERR-11: In-flight user cancellation via AbortSignal.
 * Verifies sanitized `AbortError`, valid `terminationState`, bounded completion,
 * no leaked `signal.reason` or `cause`, and never claims remote exit.
 */
export async function runRsshErr11UserAbort(env, label = 'RSSH-ERR-11 user abort') {
  const abortAfterMs = env.cfg.scenarios?.userAbort?.abortAfterMs ?? DEFAULT_ABORT_AFTER_MS
  const secretReasonMarker = ['SYNTH', 'ABORT', 'REASON', 'SECRET', '91011'].join('-')
  const controller = new AbortController()
  const serviceTool = env.ctx.registered.get('fast_https_service')
  const args = { action: 'status', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const maxBoundedMs = env.maxBoundedWaitMs ?? (abortAfterMs + DEFAULT_BOUNDED_GRACE_BUFFER_MS)

  const abortTimer = setTimeout(() => {
    controller.abort(`operator cancelled with ${secretReasonMarker} and ${env.cfg.ssh.privateKeyPath}`)
  }, abortAfterMs)
  abortTimer.unref?.()

  const startedAt = Date.now()
  let caught = null
  let unexpectedResult = null
  try {
    unexpectedResult = await serviceTool.execute(args, { signal: controller.signal })
  } catch (error) {
    caught = error
  } finally {
    clearTimeout(abortTimer)
  }
  const elapsedMs = Date.now() - startedAt

  if (unexpectedResult !== null) {
    assertNoFailureSensitiveLeak(unexpectedResult, env.cfg, `${label} unexpected result`, [['abort reason', secretReasonMarker]])
  }
  safeAssert(caught !== null, `${label} must throw AbortError (unexpected completion rejected)`)
  safeAssert(caught instanceof Error && caught.name === 'AbortError', `${label} must throw Error with name AbortError`)
  safeAssert(!('cause' in caught && caught.cause !== undefined), `${label} AbortError must not attach raw cause`)

  const dshMsg = toolErrorMessage(caught)
  assertNoFailureSensitiveLeak(caught.message, env.cfg, `${label} AbortError message`, [['abort reason', secretReasonMarker]])
  assertNoFailureSensitiveLeak(dshMsg, env.cfg, `${label} DSH toolErrorMessage`, [['abort reason', secretReasonMarker]])

  safeAssert(
    VALID_INFLIGHT_ABORT_STATES.includes(caught.terminationState),
    `${label} AbortError must carry a valid in-flight terminationState`,
  )
  safeAssert(elapsedMs <= maxBoundedMs, `${label} abort cleanup exceeded bounded grace ceiling`)
  safeAssert(/remote command exit is unknown|remote command exit states are unknown/i.test(dshMsg), `${label} must not claim remote command exited`)

  const spawns = env.subprocess.spawnCalls.slice(startSpawn)
  safeAssert(spawns.length === 1, `${label} must spawn exactly one SSH subprocess without retries`)
  const records = env.subprocess.executionRecords.slice(startRecord)
  safeAssert(records.length <= 1, `${label} must record at most one execution record (no duplicate records)`)
  if (records.length === 1) {
    assertNoFailureSensitiveLeak(records[0], env.cfg, `${label} execution record`, [['abort reason', secretReasonMarker]])
    safeAssert(records[0].transport === 'ssh', `${label} execution record must use ssh transport`)
  }
  return { caught, dshMsg, elapsedMs }
}

/**
 * RSSH-ERR-12: Cross-scenario error-path sensitive information protection &
 * zero-fallback audit.
 *
 * Accepts a list of pre-built scenario runner invocations `[{ name, run }]`,
 * requires at least one failure path to actually run, and guarantees zero
 * sensitive leakage and zero local-target fallback across every executed path.
 *
 * @param {readonly { name: string, run: () => Promise<unknown> }[]} checks
 * @param {string} [label='RSSH-ERR-12 error-path sensitive protection']
 */
export async function runRsshErr12SensitiveProtectionAudit(checks, label = 'RSSH-ERR-12 error-path sensitive protection') {
  safeAssert(
    Array.isArray(checks) && checks.length > 0,
    `${label} requires at least one configured failure scenario to audit (vacuous pass rejected)`,
  )
  const completed = []
  for (const item of checks) {
    await item.run()
    completed.push(item.name)
  }
  safeAssert(completed.length === checks.length, `${label} did not complete all configured failure-path audits`)
  return { auditedCount: completed.length, scenarios: completed }
}
