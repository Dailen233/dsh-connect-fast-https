/**
 * Isolated extended real SSH running-state integration test harness
 * (RSSH-RUN-01 .. RSSH-RUN-08).
 *
 * Reuses core SSH isolation, path/permission/inode validation, sanitized
 * assertions, closed-whitelist SSH argv verification, and descriptor-first
 * multi-block render auditing from `test/real-ssh-harness.js` and
 * `test/real-ssh-failure-harness.js`.
 *
 * Security invariants:
 * - Independently gated behind `FAST_HTTPS_REAL_SSH_RUNNING=1`; setting only
 *   `FAST_HTTPS_REAL_SSH=1` or `FAST_HTTPS_REAL_SSH_FAILURES=1` never activates
 *   this suite.
 * - Loopback target (`127.0.0.1`) and dedicated non-root SSH identity only.
 * - Never reads private key contents or echoes raw paths/argv/secrets.
 * - Never hardcodes dynamic runtime metrics (PID, uptime, request counts).
 * - Never depends on `service status` inside `RSSH-RUN-07` so extended
 *   running-state checks remain independent from cross-UID `service status`
 *   defects on official Fast-Https `V1.7.1`.
 * - Expected remote CLI argvs are explicit literals, never derived from
 *   production `buildCliArgv()` or `sshArgv()`.
 *
 * Test-only helper: never included in the npm distribution payload.
 */

import { isAbsolute } from 'node:path'
import { ErrorCodes } from '../lib/cli/errors.js'
import { sshArgv, validateSshConfig } from '../lib/ssh-target.js'
import {
  assertCapturedSshInvocationArgv,
  assertNoFailureSensitiveLeak,
  renderAndAuditModelOutput,
} from './real-ssh-failure-harness.js'
import {
  ALLOWED_LOOPBACK_HOST,
  assertNoForbiddenSshEnvOverrides,
  buildRealSshServerEntry,
  DEFAULT_SSH_CLI_PATH,
  DEFAULT_SSH_COMMAND_TIMEOUT_SECS,
  DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
  DEFAULT_SSH_SERVER_ID,
  isSameUnderlyingFile,
  parseStrictIntEnv,
  RealSshConfigError,
  resolvePersonalSshDirs,
  safeAssert,
  validateDedicatedRegularFile,
} from './real-ssh-harness.js'

export const REAL_SSH_RUNNING_SKIP_REASON =
  'Set FAST_HTTPS_REAL_SSH_RUNNING=1 with isolated loopback running-lab SSH env vars to run extended real SSH running-state tests'

export const RUNNING_SCENARIO_IDS = Object.freeze([
  'RSSH-RUN-01',
  'RSSH-RUN-02',
  'RSSH-RUN-03',
  'RSSH-RUN-04',
  'RSSH-RUN-05',
  'RSSH-RUN-06',
  'RSSH-RUN-07',
  'RSSH-RUN-08',
])

export const OFFICIAL_CERT_CHECK_EXIT_CODES = Object.freeze({
  PERMISSION_DENIED: 3,
  CONFIG_INVALID: 5,
  NOT_FOUND: 9,
})

const GATE_LABEL = 'FAST_HTTPS_REAL_SSH_RUNNING=1'
const CONTROL_OR_LINE_BREAK = /[\u0000-\u001f\u007f-\u009f\r\n\u2028\u2029]/
const ANY_WHITESPACE = /\s/
const SAFE_SITE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const ALLOWED_CERT_LIST_MODES = Object.freeze(['empty', 'non-empty'])
const ALLOWED_CERT_CHECK_ERRORS = Object.freeze(Object.keys(OFFICIAL_CERT_CHECK_EXIT_CODES))

/**
 * Independent gate for extended real SSH running-state tests.
 * Only exact `"1"` enables execution.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {boolean}
 */
export function isRealSshRunningEnabled(env = process.env) {
  return env?.FAST_HTTPS_REAL_SSH_RUNNING === '1'
}

/**
 * Parse `FAST_HTTPS_SSH_RUNNING_SCENARIOS` into a strict Set of scenario IDs.
 * Empty or `"ALL"` selects all 8 scenarios.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {ReadonlySet<string>}
 */
export function parseSelectedRunningScenarios(env = process.env) {
  const raw = env?.FAST_HTTPS_SSH_RUNNING_SCENARIOS
  if (raw === undefined || raw === '' || raw.trim().toUpperCase() === 'ALL') {
    return new Set(RUNNING_SCENARIO_IDS)
  }
  if (CONTROL_OR_LINE_BREAK.test(raw)) {
    throw new RealSshConfigError(
      'INVALID_SCENARIO_SELECTION',
      'FAST_HTTPS_SSH_RUNNING_SCENARIOS contains invalid control characters',
    )
  }
  const items = raw.split(',').map((item) => item.trim().toUpperCase()).filter(Boolean)
  if (items.length === 0) {
    throw new RealSshConfigError(
      'INVALID_SCENARIO_SELECTION',
      'FAST_HTTPS_SSH_RUNNING_SCENARIOS must list one or more RSSH-RUN-* IDs or ALL',
    )
  }
  const selected = new Set()
  for (const id of items) {
    if (!RUNNING_SCENARIO_IDS.includes(id)) {
      throw new RealSshConfigError(
        'INVALID_SCENARIO_SELECTION',
        `Unknown running scenario in FAST_HTTPS_SSH_RUNNING_SCENARIOS (allowed: ${RUNNING_SCENARIO_IDS.join(', ')})`,
      )
    }
    selected.add(id)
  }
  return selected
}

/**
 * Determine the `node:test` skip value for one `RSSH-RUN-*` scenario.
 *
 * @param {string} scenarioId
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {false | string}
 */
export function getRunningScenarioSkipReason(scenarioId, env = process.env) {
  if (!isRealSshRunningEnabled(env)) {
    return REAL_SSH_RUNNING_SKIP_REASON
  }
  try {
    const selected = parseSelectedRunningScenarios(env)
    if (!selected.has(scenarioId)) {
      return `${scenarioId} not selected in FAST_HTTPS_SSH_RUNNING_SCENARIOS`
    }
    return false
  } catch {
    return false
  }
}

/**
 * Validate a DNS domain string for `cert check --domain`.
 *
 * @param {string} value
 * @param {string} envName
 * @returns {string}
 */
function validateDnsDomain(value, envName) {
  if (
    typeof value !== 'string'
    || value.length === 0
    || value.length > 253
    || !value.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
  ) {
    throw new RealSshConfigError('INVALID_EXPECTATION', `${envName} must be a valid DNS domain name`)
  }
  return value
}

/**
 * Validate a safe non-flag site name.
 *
 * @param {string} value
 * @param {string} envName
 * @returns {string}
 */
function validateSiteName(value, envName) {
  if (typeof value !== 'string' || !SAFE_SITE_NAME.test(value)) {
    throw new RealSshConfigError(
      'INVALID_EXPECTATION',
      `${envName} must be a simple site identifier without whitespace, leading "-", or control characters`,
    )
  }
  return value
}

/**
 * Parse `FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_CHECK`.
 *
 * @param {string | undefined} raw
 * @returns {{ kind: 'ok' } | { kind: 'error', code: string, exitCode: number }}
 */
function parseExpectedCertCheck(raw) {
  const value = raw === undefined || raw === '' ? 'error:NOT_FOUND' : raw
  if (CONTROL_OR_LINE_BREAK.test(value) || ANY_WHITESPACE.test(value)) {
    throw new RealSshConfigError('INVALID_EXPECTATION', 'FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_CHECK contains invalid characters')
  }
  if (value === 'ok') return Object.freeze({ kind: 'ok' })
  if (value.startsWith('error:')) {
    const code = value.slice('error:'.length)
    if (!ALLOWED_CERT_CHECK_ERRORS.includes(code)) {
      throw new RealSshConfigError(
        'INVALID_EXPECTATION',
        `FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_CHECK error code must be one of: ${ALLOWED_CERT_CHECK_ERRORS.join(', ')}`,
      )
    }
    return Object.freeze({ kind: 'error', code, exitCode: OFFICIAL_CERT_CHECK_EXIT_CODES[code] })
  }
  throw new RealSshConfigError(
    'INVALID_EXPECTATION',
    `FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_CHECK must be "ok" or "error:<CODE>" (${ALLOWED_CERT_CHECK_ERRORS.join(', ')})`,
  )
}

/**
 * Load and strictly validate isolated configuration for the extended real SSH
 * running-state test suite.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @param {{ homeDir?: string, scenarioId?: string }} [options]
 */
export async function loadRealSshRunningConfig(env = process.env, options = {}) {
  if (!isRealSshRunningEnabled(env)) {
    throw new RealSshConfigError(
      'NOT_ENABLED',
      'Extended real SSH running-state tests are disabled; set FAST_HTTPS_REAL_SSH_RUNNING=1 to enable',
    )
  }

  assertNoForbiddenSshEnvOverrides(env)
  const selectedScenarios = parseSelectedRunningScenarios(env)
  if (options.scenarioId && !selectedScenarios.has(options.scenarioId)) {
    throw new RealSshConfigError(
      'SCENARIO_NOT_SELECTED',
      `${options.scenarioId} is not included in FAST_HTTPS_SSH_RUNNING_SCENARIOS`,
    )
  }

  const restrictedDirs = await resolvePersonalSshDirs(options.homeDir)

  const host = env.FAST_HTTPS_SSH_HOST
  if (typeof host !== 'string' || host.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_HOST is required when ${GATE_LABEL}`)
  }
  if (host !== ALLOWED_LOOPBACK_HOST) {
    throw new RealSshConfigError(
      'NON_LOOPBACK_HOST',
      `FAST_HTTPS_SSH_HOST must be "${ALLOWED_LOOPBACK_HOST}" (isolated loopback running-lab target only)`,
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

  const cliPath = env.FAST_HTTPS_SSH_CLI_PATH !== undefined && env.FAST_HTTPS_SSH_CLI_PATH !== ''
    ? env.FAST_HTTPS_SSH_CLI_PATH
    : DEFAULT_SSH_CLI_PATH
  if (
    typeof cliPath !== 'string'
    || !isAbsolute(cliPath)
    || CONTROL_OR_LINE_BREAK.test(cliPath)
    || ANY_WHITESPACE.test(cliPath)
  ) {
    throw new RealSshConfigError(
      'INVALID_CLI_PATH',
      'FAST_HTTPS_SSH_CLI_PATH must be an explicit absolute path without whitespace or control characters',
    )
  }

  const identityRaw = env.FAST_HTTPS_SSH_IDENTITY_FILE
  if (typeof identityRaw !== 'string' || identityRaw.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_IDENTITY_FILE is required when ${GATE_LABEL}`)
  }
  const knownHostsRaw = env.FAST_HTTPS_SSH_KNOWN_HOSTS_FILE
  if (typeof knownHostsRaw !== 'string' || knownHostsRaw.length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `FAST_HTTPS_SSH_KNOWN_HOSTS_FILE is required when ${GATE_LABEL}`)
  }

  const ssh = {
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
    validatedSsh = validateSshConfig(ssh, DEFAULT_SSH_SERVER_ID)
    sshArgv(ssh, [cliPath, 'runtime', 'status', '--json'], DEFAULT_SSH_SERVER_ID)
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

  const knownHosts = await validateDedicatedRegularFile(
    validatedSsh.knownHostsFile,
    'FAST_HTTPS_SSH_KNOWN_HOSTS_FILE',
    restrictedDirs,
    GATE_LABEL,
  )
  if (knownHosts.stats.size === 0) {
    throw new RealSshConfigError(
      'EMPTY_KNOWN_HOSTS',
      'FAST_HTTPS_SSH_KNOWN_HOSTS_FILE must contain at least one pre-verified host key entry',
    )
  }
  if (isSameUnderlyingFile(identity, knownHosts)) {
    throw new RealSshConfigError(
      'SAME_IDENTITY_AND_KNOWN_HOSTS',
      'FAST_HTTPS_SSH_IDENTITY_FILE and FAST_HTTPS_SSH_KNOWN_HOSTS_FILE must refer to distinct files',
    )
  }

  const siteName = validateSiteName(
    env.FAST_HTTPS_SSH_RUNNING_SITE_NAME || 'lab-site',
    'FAST_HTTPS_SSH_RUNNING_SITE_NAME',
  )
  const serverName = validateDnsDomain(
    env.FAST_HTTPS_SSH_RUNNING_SERVER_NAME || 'lab.local',
    'FAST_HTTPS_SSH_RUNNING_SERVER_NAME',
  )
  const httpPort = env.FAST_HTTPS_SSH_RUNNING_HTTP_PORT !== undefined && env.FAST_HTTPS_SSH_RUNNING_HTTP_PORT !== ''
    ? parseStrictIntEnv(env.FAST_HTTPS_SSH_RUNNING_HTTP_PORT, 'FAST_HTTPS_SSH_RUNNING_HTTP_PORT', 1, 65535, GATE_LABEL)
    : 18081
  const certCheckDomain = validateDnsDomain(
    env.FAST_HTTPS_SSH_RUNNING_CERT_CHECK_DOMAIN || serverName,
    'FAST_HTTPS_SSH_RUNNING_CERT_CHECK_DOMAIN',
  )
  const expectCertList = env.FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_LIST || 'empty'
  if (!ALLOWED_CERT_LIST_MODES.includes(expectCertList)) {
    throw new RealSshConfigError(
      'INVALID_EXPECTATION',
      `FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_LIST must be one of: ${ALLOWED_CERT_LIST_MODES.join(', ')}`,
    )
  }
  const expectCertCheck = parseExpectedCertCheck(env.FAST_HTTPS_SSH_RUNNING_EXPECT_CERT_CHECK)
  const deniedSiteName = validateSiteName(
    env.FAST_HTTPS_SSH_RUNNING_DENIED_SITE_NAME || 'other-site',
    'FAST_HTTPS_SSH_RUNNING_DENIED_SITE_NAME',
  )
  if (deniedSiteName === siteName) {
    throw new RealSshConfigError(
      'INVALID_EXPECTATION',
      'FAST_HTTPS_SSH_RUNNING_DENIED_SITE_NAME must differ from FAST_HTTPS_SSH_RUNNING_SITE_NAME',
    )
  }
  const expectPolicyExitCode = env.FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE !== undefined && env.FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE !== ''
    ? parseStrictIntEnv(env.FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE, 'FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE', 1, 254, GATE_LABEL)
    : 64
  if ([126, 127, 255].includes(expectPolicyExitCode)) {
    throw new RealSshConfigError(
      'INVALID_EXPECTATION',
      'FAST_HTTPS_SSH_RUNNING_EXPECT_POLICY_EXIT_CODE must not collide with POSIX/SSH exit codes 126, 127, or 255',
    )
  }

  return Object.freeze({
    serverId: DEFAULT_SSH_SERVER_ID,
    deniedServerId: 'ssh-denied',
    cliPath,
    commandTimeoutSecs,
    selectedScenarios,
    ssh: Object.freeze({
      ...validatedSsh,
      passwordEnv: '',
      passphraseEnv: '',
      extraArgs: Object.freeze([]),
    }),
    running: Object.freeze({
      siteName,
      serverName,
      httpPort,
      certCheckDomain,
      expectCertList,
      expectCertCheck,
      deniedSiteName,
      expectPolicyExitCode,
    }),
  })
}

/**
 * Build isolated server entries for the running-state suite:
 * authorized SSH target + read-denied SSH target.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshRunningConfig>>} cfg
 */
export function buildRunningLabServers(cfg) {
  return [
    buildRealSshServerEntry(cfg, {
      id: cfg.serverId,
      label: 'Isolated Running SSH Target',
      allowRead: true,
    }),
    buildRealSshServerEntry(cfg, {
      id: cfg.deniedServerId ?? 'ssh-denied',
      label: 'Read-Denied SSH Target',
      allowRead: false,
    }),
  ]
}

/**
 * Compare two string arrays for exact equality without echoing contents.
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
 * Verify common single-call, exact-SSH-argv, zero-retry, zero-fallback
 * execution evidence invariants for one running-state command.
 *
 * @param {object} env
 * @param {number} startSpawn
 * @param {number} startRecord
 * @param {readonly string[]} expectedRemoteArgv
 * @param {string} label
 */
export function assertSingleSshRunningExecution(env, startSpawn, startRecord, expectedRemoteArgv, label) {
  safeAssert(env.ctx.fsRequests === 0 && env.ctx.credentialRequests === 0, `${label} must not access fs or credentials`)
  const spawns = env.subprocess.spawnCalls.slice(startSpawn)
  const records = env.subprocess.executionRecords.slice(startRecord)
  safeAssert(spawns.length === 1, `${label} must spawn exactly one SSH subprocess with zero retries`)
  assertCapturedSshInvocationArgv(spawns[0], env.cfg, expectedRemoteArgv, label)
  safeAssert(records.length === 1, `${label} must produce exactly one execution record`)
  const record = records[0]
  assertNoFailureSensitiveLeak(record, env.cfg, `${label} execution record`)
  safeAssert(record.index === startSpawn, `${label} execution record index must match captured spawn call`)
  safeAssert(record.transport === 'ssh', `${label} execution record must use ssh transport`)
  safeAssert(
    stringListEquals(record.remoteArgv, expectedRemoteArgv),
    `${label} executed an unexpected remote CLI command`,
  )
  safeAssert(
    record.spawnError === false && record.signal === null && typeof record.exitCode === 'number',
    `${label} SSH subprocess did not terminate normally with a numeric exit code`,
  )
  safeAssert(record.stdoutTruncated === false, `${label} stdout must not be truncated`)
  return record
}

/**
 * RSSH-RUN-01: verify `runtime status` over real SSH using dynamic-safe
 * invariants (no hardcoded PID, request count, or uptime).
 */
export async function runRsshRun01RuntimeStatus(env, label = 'RSSH-RUN-01 runtime.status') {
  const tool = env.ctx.registered.get('fast_https_runtime')
  const args = { action: 'status', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'runtime', 'status', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0, `${label} expected exit code 0`)
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false && record.envelope.ok === true,
    `${label} stdout must contain a valid successful JSON envelope`,
  )
  safeAssert(record.envelope.command === 'runtime.status', `${label} JSON command must be runtime.status`)

  safeAssert(result.success === true, `${label} query must succeed`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)

  const data = result.data
  safeAssert(data?.state === 'running', `${label} expected runtime state to be running`)
  safeAssert(typeof data?.source === 'string' && data.source.length > 0, `${label} must return non-empty source`)
  safeAssert(typeof data?.pid === 'number' && Number.isInteger(data.pid) && data.pid > 0, `${label} pid must be a positive integer`)
  safeAssert(typeof data?.uptime_seconds === 'number' && Number.isFinite(data.uptime_seconds) && data.uptime_seconds >= 0, `${label} uptime_seconds must be a non-negative number`)
  safeAssert(typeof data?.observed_at === 'string' && data.observed_at.length > 0, `${label} observed_at must be non-empty`)
  safeAssert(typeof data?.started_at === 'string' && data.started_at.length > 0, `${label} started_at must be non-empty`)
  safeAssert(
    data?.requests !== null && typeof data?.requests === 'object'
      && typeof data.requests.total === 'number' && data.requests.total >= 0
      && typeof data.requests.active === 'number' && data.requests.active >= 0,
    `${label} requests counters must be non-negative numbers`,
  )
  safeAssert(
    data?.connections !== null && typeof data?.connections === 'object'
      && typeof data.connections.accepted_total === 'number' && data.connections.accepted_total >= 0
      && typeof data.connections.active === 'number' && data.connections.active >= 0
      && typeof data.connections.closed_total === 'number' && data.connections.closed_total >= 0
      && typeof data.connections.rejected_total === 'number' && data.connections.rejected_total >= 0,
    `${label} connections counters must be non-negative numbers`,
  )
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`server: ${env.cfg.serverId}`), `${label} render must include target server id`)
  return { result, renderedText, record }
}

/**
 * RSSH-RUN-02: verify `config show` structure, target site presence, and
 * full model-output redaction.
 */
export async function runRsshRun02ConfigShow(env, label = 'RSSH-RUN-02 config.show') {
  const tool = env.ctx.registered.get('fast_https_config')
  const args = { action: 'show', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'config', 'show', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0, `${label} expected exit code 0`)
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false && record.envelope.ok === true,
    `${label} stdout must contain a valid successful JSON envelope`,
  )
  safeAssert(record.envelope.command === 'config.show', `${label} JSON command must be config.show`)

  safeAssert(result.success === true, `${label} query must succeed`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)

  const data = result.data
  safeAssert(typeof data?.source === 'string' && data.source.length > 0, `${label} must return non-empty source`)
  safeAssert(typeof data?.config_file === 'string' && isAbsolute(data.config_file), `${label} config_file must be an absolute path`)
  safeAssert(Array.isArray(data?.files) && data.files.length >= 1, `${label} files must be a non-empty array`)
  safeAssert(data?.config !== null && typeof data?.config === 'object', `${label} config must be an object`)
  safeAssert(Array.isArray(data?.sites) && data.sites.length >= 1, `${label} sites must be a non-empty array`)

  const matchedSite = data.sites.find((s) => s?.name === env.cfg.running.siteName)
  safeAssert(matchedSite !== undefined, `${label} sites must include configured target site`)
  safeAssert(
    Array.isArray(matchedSite?.server?.listen) && matchedSite.server.listen.includes(env.cfg.running.httpPort),
    `${label} target site listen ports must include configured httpPort`,
  )
  safeAssert(
    matchedSite?.server?.server_name === env.cfg.running.serverName,
    `${label} target site server_name did not match expectation`,
  )
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`server: ${env.cfg.serverId}`), `${label} render must include target server id`)
  return { result, renderedText, record }
}

/**
 * RSSH-RUN-03: verify `site list` returns configured enabled target site with
 * matching listener port and server_name.
 */
export async function runRsshRun03SiteList(env, label = 'RSSH-RUN-03 site.list') {
  const tool = env.ctx.registered.get('fast_https_site')
  const args = { action: 'list', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'site', 'list', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0, `${label} expected exit code 0`)
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false && record.envelope.ok === true,
    `${label} stdout must contain a valid successful JSON envelope`,
  )
  safeAssert(record.envelope.command === 'site.list', `${label} JSON command must be site.list`)

  safeAssert(result.success === true, `${label} query must succeed`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)

  const sites = result.data?.sites
  safeAssert(Array.isArray(sites) && sites.length >= 1, `${label} sites must be a non-empty array`)
  const targetSite = sites.find((s) => s?.name === env.cfg.running.siteName)
  safeAssert(targetSite !== undefined, `${label} sites must include configured target site`)
  safeAssert(targetSite.enabled === true, `${label} target site must be enabled`)
  safeAssert(typeof targetSite.file === 'string' && isAbsolute(targetSite.file), `${label} target site file must be an absolute path`)
  safeAssert(String(targetSite.listen ?? '').split(',').map((p) => p.trim()).includes(String(env.cfg.running.httpPort)), `${label} target site listen must include configured httpPort`)
  safeAssert(targetSite.server_name === env.cfg.running.serverName, `${label} target site server_name mismatch`)
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`server: ${env.cfg.serverId}`), `${label} render must include target server id`)
  return { result, renderedText, record, targetSite }
}

/**
 * RSSH-RUN-04: verify `site show <siteName>` and cross-consistency with
 * `site list`. When invoked standalone (no `siteListResult`), queries
 * `site list` first so consistency is always verified against real output.
 */
export async function runRsshRun04SiteShow(env, label = 'RSSH-RUN-04 site.show', options = {}) {
  const listed = options.siteListResult ?? await runRsshRun03SiteList(env, `${label} (site.list)`)
  const listSite = listed.targetSite
  safeAssert(listSite !== undefined, `${label} requires a target site entry from site.list`)

  const tool = env.ctx.registered.get('fast_https_site')
  const args = { action: 'show', name: env.cfg.running.siteName, server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'site', 'show', env.cfg.running.siteName, '--json'],
    label,
  )
  safeAssert(record.exitCode === 0, `${label} expected exit code 0`)
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false && record.envelope.ok === true,
    `${label} stdout must contain a valid successful JSON envelope`,
  )
  safeAssert(record.envelope.command === 'site.show', `${label} JSON command must be site.show`)

  safeAssert(result.success === true, `${label} query must succeed`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)

  const data = result.data
  safeAssert(data?.name === listSite.name, `${label} site name must match site.list`)
  safeAssert(data?.source === listSite.file, `${label} site source file must match site.list file`)
  safeAssert(data?.server?.server_name === listSite.server_name, `${label} server_name must match site.list`)
  safeAssert(
    Array.isArray(data?.server?.listen) && data.server.listen.includes(env.cfg.running.httpPort),
    `${label} listen array must include configured httpPort`,
  )
  safeAssert(Array.isArray(data?.server?.location) && data.server.location.length >= 1, `${label} site location must be non-empty`)
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`server: ${env.cfg.serverId}`), `${label} render must include target server id`)
  return { result, renderedText, record }
}

/**
 * RSSH-RUN-05: verify `cert list` treats legal empty list as a successful
 * query (never as a query failure or unavailable tool).
 */
export async function runRsshRun05CertList(env, label = 'RSSH-RUN-05 cert.list') {
  const tool = env.ctx.registered.get('fast_https_cert')
  const args = { action: 'list', server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'cert', 'list', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0, `${label} expected exit code 0`)
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false && record.envelope.ok === true,
    `${label} stdout must contain a valid successful JSON envelope`,
  )
  safeAssert(record.envelope.command === 'cert.list', `${label} JSON command must be cert.list`)

  safeAssert(result.success === true, `${label} legal cert list query must succeed`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)
  safeAssert(typeof result.data?.renew_before_days === 'number', `${label} renew_before_days must be numeric`)
  safeAssert(Array.isArray(result.data?.certificates), `${label} certificates must be an array`)
  if (env.cfg.running.expectCertList === 'empty') {
    safeAssert(result.data.certificates.length === 0, `${label} expected legal empty certificates list`)
  } else {
    safeAssert(result.data.certificates.length > 0, `${label} expected non-empty certificates list`)
  }
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`server: ${env.cfg.serverId}`), `${label} render must include target server id`)
  return { result, renderedText, record }
}

/**
 * RSSH-RUN-06: verify `cert check --domain <domain>` preserves official
 * Fast-Https business error code and exit code (e.g., `NOT_FOUND` exit 9).
 */
export async function runRsshRun06CertCheck(env, label = 'RSSH-RUN-06 cert.check') {
  const tool = env.ctx.registered.get('fast_https_cert')
  const args = { action: 'check', name: env.cfg.running.certCheckDomain, server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'cert', 'check', '--domain', env.cfg.running.certCheckDomain, '--json'],
    label,
  )
  safeAssert(
    record.envelope.parsedJson === true && record.envelope.parseFailed === false,
    `${label} stdout must contain a valid, complete Fast-Https JSON business envelope`,
  )
  safeAssert(record.envelope.command === 'cert.check', `${label} JSON command must be cert.check`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)

  const expected = env.cfg.running.expectCertCheck
  if (expected.kind === 'ok') {
    safeAssert(record.exitCode === 0 && record.envelope.ok === true, `${label} expected exit code 0 and ok=true`)
    safeAssert(result.success === true, `${label} expected tool query success`)
    safeAssert(typeof result.data?.passed === 'boolean', `${label} expected boolean passed field`)
  } else {
    safeAssert(record.exitCode === expected.exitCode, `${label} exit code must match official code ${expected.exitCode} for ${expected.code}`)
    safeAssert(record.envelope.ok === false && record.envelope.errorCode === expected.code, `${label} raw CLI business error mismatch`)
    safeAssert(result.success === false, `${label} must preserve business error failure`)
    safeAssert(result.error?.code === expected.code, `${label} plugin error code must match official ${expected.code}`)
    safeAssert(typeof result.error?.message === 'string' && result.error.message.trim().length > 0, `${label} error message must be non-empty`)
    safeAssert(renderedText.includes(`${env.cfg.serverId}: ${expected.code}`), `${label} render must show server_id and ${expected.code}`)
  }
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  return { result, renderedText, record }
}

/**
 * RSSH-RUN-08: verify controlled remote execution policy denial via a valid,
 * read-only `site show <deniedSiteName>` call outside ForceCommand whitelist.
 */
export async function runRsshRun08PolicyDenied(env, label = 'RSSH-RUN-08 policy denied') {
  const tool = env.ctx.registered.get('fast_https_site')
  const args = { action: 'show', name: env.cfg.running.deniedSiteName, server: env.cfg.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  const result = await tool.execute(args, { signal: env.signal })
  const renderedText = renderAndAuditModelOutput(tool, args, result, env.cfg, label)

  const record = assertSingleSshRunningExecution(
    env,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'site', 'show', env.cfg.running.deniedSiteName, '--json'],
    label,
  )
  safeAssert(record.exitCode === env.cfg.running.expectPolicyExitCode, `${label} exit code did not match configured policy exit code`)
  safeAssert(
    record.stdoutEmpty === true && record.stdoutBlank === true && record.stdoutTruncated === false,
    `${label} requires empty untruncated stdout`,
  )
  safeAssert(record.stderrTruncated === false, `${label} truncated stderr cannot prove policy denial`)
  safeAssert(record.envelope.parsedJson === false, `${label} must not contain business JSON`)
  safeAssert(
    record.controlledPolicyMarker === 'exact_policy_denied_marker',
    `${label} independent protocol evidence failed: stderr did not match exact controlled policy protocol marker`,
  )

  safeAssert(result.success === false, `${label} policy-denied call must fail`)
  safeAssert(result.server_id === env.cfg.serverId, `${label} returned unexpected server_id`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)
  safeAssert(result.data === undefined || result.data === null, `${label} failed result must not carry business data`)
  safeAssert(result.error?.code === ErrorCodes.COMMAND_NOT_ALLOWED, `${label} must map to COMMAND_NOT_ALLOWED`)
  safeAssert(/execution policy does not allow/i.test(result.error.message), `${label} must state remote execution policy denied`)
  safeAssert(/do not retry/i.test(result.error.message), `${label} must include no-retry guidance`)
  safeAssert(renderedText.includes('[untrusted data]'), `${label} render must include [untrusted data] marker`)
  safeAssert(renderedText.includes(`${env.cfg.serverId}: ${ErrorCodes.COMMAND_NOT_ALLOWED}`), `${label} render must show server_id and COMMAND_NOT_ALLOWED`)
  return { result, renderedText, record }
}

/**
 * RSSH-RUN-07: execute the complete extended running-state read-only suite
 * (7 SSH invocations: runtime status, config show, site list, site show,
 * cert list, cert check, and controlled policy-denied site show) WITHOUT
 * calling `service status`, auditing every output block for leaks.
 */
export async function runRsshRun07ExtendedSecurityAudit(env, label = 'RSSH-RUN-07 extended security audit') {
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length

  await runRsshRun01RuntimeStatus(env, `${label}/01 runtime.status`)
  await runRsshRun02ConfigShow(env, `${label}/02 config.show`)
  const listOut = await runRsshRun03SiteList(env, `${label}/03 site.list`)
  await runRsshRun04SiteShow(env, `${label}/04 site.show`, { siteListResult: listOut })
  await runRsshRun05CertList(env, `${label}/05 cert.list`)
  await runRsshRun06CertCheck(env, `${label}/06 cert.check`)
  await runRsshRun08PolicyDenied(env, `${label}/08 policy denied`)

  const spawns = env.subprocess.spawnCalls.slice(startSpawn)
  const records = env.subprocess.executionRecords.slice(startRecord)
  safeAssert(env.ctx.fsRequests === 0 && env.ctx.credentialRequests === 0, `${label} must not access fs or credentials`)
  safeAssert(spawns.length === 7, `${label} must produce exactly 7 SSH invocations with zero retries`)
  safeAssert(records.length === 7, `${label} must produce exactly 7 execution records`)
  for (let i = 0; i < records.length; i += 1) {
    safeAssert(records[i].transport === 'ssh', `${label} record #${i} must use ssh transport`)
    safeAssert(records[i].index === startSpawn + i, `${label} record #${i} index mismatch`)
    assertNoFailureSensitiveLeak(records[i], env.cfg, `${label} record #${i}`)
  }
  return { auditedCount: records.length }
}

/**
 * Literal expected remote command sequences for every running-state scenario
 * (never constructed via production `buildCliArgv()`).
 */
const RUNNING_SCENARIO_SPECS = Object.freeze({
  'RSSH-RUN-01': Object.freeze({
    desc: 'runtime status',
    expectedRemoteArgvs: (cfg) => [[cfg.cliPath, 'runtime', 'status', '--json']],
    run: (env, label) => runRsshRun01RuntimeStatus(env, label),
  }),
  'RSSH-RUN-02': Object.freeze({
    desc: 'config show',
    expectedRemoteArgvs: (cfg) => [[cfg.cliPath, 'config', 'show', '--json']],
    run: (env, label) => runRsshRun02ConfigShow(env, label),
  }),
  'RSSH-RUN-03': Object.freeze({
    desc: 'site list',
    expectedRemoteArgvs: (cfg) => [[cfg.cliPath, 'site', 'list', '--json']],
    run: (env, label) => runRsshRun03SiteList(env, label),
  }),
  'RSSH-RUN-04': Object.freeze({
    desc: 'site show consistency',
    expectedRemoteArgvs: (cfg) => [
      [cfg.cliPath, 'site', 'list', '--json'],
      [cfg.cliPath, 'site', 'show', cfg.running.siteName, '--json'],
    ],
    run: (env, label) => runRsshRun04SiteShow(env, label),
  }),
  'RSSH-RUN-05': Object.freeze({
    desc: 'cert list',
    expectedRemoteArgvs: (cfg) => [[cfg.cliPath, 'cert', 'list', '--json']],
    run: (env, label) => runRsshRun05CertList(env, label),
  }),
  'RSSH-RUN-06': Object.freeze({
    desc: 'cert check',
    expectedRemoteArgvs: (cfg) => [[cfg.cliPath, 'cert', 'check', '--domain', cfg.running.certCheckDomain, '--json']],
    run: (env, label) => runRsshRun06CertCheck(env, label),
  }),
  'RSSH-RUN-07': Object.freeze({
    desc: 'extended security audit',
    expectedRemoteArgvs: (cfg) => [
      [cfg.cliPath, 'runtime', 'status', '--json'],
      [cfg.cliPath, 'config', 'show', '--json'],
      [cfg.cliPath, 'site', 'list', '--json'],
      [cfg.cliPath, 'site', 'show', cfg.running.siteName, '--json'],
      [cfg.cliPath, 'cert', 'list', '--json'],
      [cfg.cliPath, 'cert', 'check', '--domain', cfg.running.certCheckDomain, '--json'],
      [cfg.cliPath, 'site', 'show', cfg.running.deniedSiteName, '--json'],
    ],
    run: (env, label) => runRsshRun07ExtendedSecurityAudit(env, label),
  }),
  'RSSH-RUN-08': Object.freeze({
    desc: 'controlled policy denied',
    expectedRemoteArgvs: (cfg) => [[cfg.cliPath, 'site', 'show', cfg.running.deniedSiteName, '--json']],
    run: (env, label) => runRsshRun08PolicyDenied(env, label),
  }),
})

/**
 * Build a unified immutable scenario execution plan shared by the integration
 * entrypoints and offline pre-spawn guard tests.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshRunningConfig>>} cfg
 * @param {string} scenarioId
 */
export function buildRunningScenarioPlan(cfg, scenarioId) {
  safeAssert(
    Object.hasOwn(RUNNING_SCENARIO_SPECS, scenarioId),
    `Unknown running scenario plan requested (${scenarioId})`,
  )
  const spec = RUNNING_SCENARIO_SPECS[scenarioId]
  const expectedRemoteArgvs = Object.freeze(
    spec.expectedRemoteArgvs(cfg).map((argv) => Object.freeze([...argv])),
  )
  const label = `${scenarioId} ${spec.desc}`
  return Object.freeze({
    scenarioId,
    label,
    targetCfg: cfg,
    expectedRemoteArgvs,
    run: (env) => spec.run(env, label),
  })
}

/**
 * Build a sequential pre-spawn SSH argv guard that validates every single
 * invocation against the closed isolated option whitelist AND the exact
 * expected remote CLI command BEFORE `child_process.spawn` executes.
 *
 * @param {ReturnType<typeof buildRunningScenarioPlan>} plan
 */
export function createRunningPreSpawnGuard(plan) {
  safeAssert(
    Boolean(plan?.targetCfg)
      && Array.isArray(plan?.expectedRemoteArgvs)
      && plan.expectedRemoteArgvs.length > 0,
    'createRunningPreSpawnGuard requires a valid scenario plan with explicit expectedRemoteArgvs',
  )
  let nextIndex = 0
  return ({ argv }) => {
    safeAssert(
      nextIndex < plan.expectedRemoteArgvs.length,
      `pre-spawn SSH guard (${plan.label}) blocked unexpected extra SSH spawn (retry forbidden)`,
    )
    const expectedRemoteArgv = plan.expectedRemoteArgvs[nextIndex]
    nextIndex += 1
    assertCapturedSshInvocationArgv(argv, plan.targetCfg, expectedRemoteArgv, `pre-spawn SSH guard (${plan.label} #${nextIndex})`)
  }
}
