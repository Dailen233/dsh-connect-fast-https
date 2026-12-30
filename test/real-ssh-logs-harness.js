/**
 * Isolated real SSH read-only logs integration test harness
 * (SSH-LOG-01 .. SSH-LOG-12).
 *
 * Reuses core SSH isolation, path/permission/inode validation, sanitized
 * assertions, closed-whitelist SSH argv verification, and descriptor-first
 * multi-block render auditing from `test/real-ssh-harness.js` and
 * `test/real-ssh-failure-harness.js`, plus `hasLoneSurrogate` and
 * `SYNTHETIC_LOG13_SECRETS` from existing logs verification modules.
 *
 * Security invariants:
 * - Independently gated behind `FAST_HTTPS_REAL_SSH_LOGS=1`; enabling
 *   `FAST_HTTPS_REAL_SSH`, `FAST_HTTPS_REAL_SSH_FAILURES`,
 *   `FAST_HTTPS_REAL_SSH_RUNNING`, or `FAST_HTTPS_REAL_CLI` alone NEVER
 *   activates this suite.
 * - Loopback target (`127.0.0.1`) and 5 distinct dedicated non-root SSH
 *   identities only (reader, denied, policy, edge, bulk).
 * - Never reads private key contents or echoes raw paths/argv/secrets/markers.
 * - Expected remote CLI argvs are explicit literals, never derived from
 *   production `buildCliArgv()` or `sshArgv()`.
 *
 * Test-only helper: never included in the npm distribution payload.
 */

import { ErrorCodes } from '../lib/cli/errors.js'
import { sshArgv, validateSshConfig } from '../lib/ssh-target.js'
import { SYNTHETIC_LOG13_SECRETS } from '../scripts/verify-logs-cli.mjs'
import { hasLoneSurrogate } from './real-logs-cli-helper.js'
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
  isSameUnderlyingFile,
  parseStrictIntEnv,
  RealSshConfigError,
  resolvePersonalSshDirs,
  safeAssert,
  validateDedicatedRegularFile,
} from './real-ssh-harness.js'
import { isAbsolute } from 'node:path'

export const REAL_SSH_LOGS_SKIP_REASON =
  'Set FAST_HTTPS_REAL_SSH_LOGS=1 with isolated loopback logs-lab SSH env vars to run real SSH logs integration tests'

export const SSH_LOG_SCENARIO_IDS = Object.freeze([
  'SSH-LOG-01',
  'SSH-LOG-02',
  'SSH-LOG-03',
  'SSH-LOG-04',
  'SSH-LOG-05',
  'SSH-LOG-06',
  'SSH-LOG-07',
  'SSH-LOG-08',
  'SSH-LOG-09',
  'SSH-LOG-10',
  'SSH-LOG-11',
  'SSH-LOG-12',
])

export const SSH_LOG_PRIVACY_EXTRA_SECRETS = Object.freeze({
  relSess: 'SYNTH_SL_REL_SESS',
  quotedSess: 'SYNTH_SL_QUOTED_SESS',
  jsonSess: 'SYNTH_SL_JSON_SESS',
  lfSess: 'SYNTH_SL_LF_SESS',
  crlfSess: 'SYNTH_SL_CRLF_SESS',
})

export const SSH_LOG_PRIVACY_PII_MARKERS = Object.freeze([
  '203.0.113.4',
  '203.0.113.99',
  '2001:db8::1',
  '2001:1234:5678',
  '2001:db8:abcd',
  ':1234:5678',
  'demo@example.invalid',
  '13800000000',
])

export const SSH_LOG_FORBIDDEN_REMOTE_PATHS = Object.freeze([
  '/var/log/fast-https',
  '/var/log/fast-https-edge',
  '/var/log/fast-https-symlink-outside',
  '/var/log/fast-https-bulk',
  '/etc/fast-https',
  'FAST_HTTPS_SSH_POLICY_DENIED',
])

// Config and site tools return official `/etc/fast-https` config/site paths by
// contract, while still banning log directories, lab-only override configs,
// policy markers, SSH details, and credentials.
export const SSH_LOG_CONFIG_CONTRACT_FORBIDDEN_PATHS = Object.freeze([
  '/var/log/fast-https',
  '/var/log/fast-https-edge',
  '/var/log/fast-https-symlink-outside',
  '/var/log/fast-https-bulk',
  '/etc/fast-https/lab-edge.json',
  '/etc/fast-https/lab-bulk.json',
  'FAST_HTTPS_SSH_POLICY_DENIED',
])

// Dedicated isolated logs-lab contract paths (test harness only).
export const SSH_LOG_LAB_EXPECTED_CONFIG_FILE = '/etc/fast-https/fast-https.json'
export const SSH_LOG_LAB_EXPECTED_INCLUDE_DIR = '/etc/fast-https/conf.d'
export const SSH_LOG_LAB_EXPECTED_SITE_NAME = 'logs-lab-site'
export const SSH_LOG_LAB_EXPECTED_SITE_FILE = '/etc/fast-https/conf.d/logs-lab-site.json'
const LAB_SITE_FILE_RE = /^\/etc\/fast-https\/conf\.d\/[A-Za-z0-9._-]+\.json$/
const ETC_FAST_HTTPS_TOKEN_RE = /\/etc\/fast-https[^\s"'`,;)\]}<>]*/g
const VERIFIED_CONFIG_PATH_PLACEHOLDER = '[verified-official-config-path]'

export const DEFAULT_LOG_USERS = Object.freeze({
  reader: 'fhlogreader',
  denied: 'fhlogdenied',
  policy: 'fhlogpolicy',
  edge: 'fhlogedge',
  bulk: 'fhlogbulk',
})

export const LOG_SERVER_IDS = Object.freeze({
  reader: 'ssh-logs-reader',
  denied: 'ssh-logs-denied',
  policy: 'ssh-logs-policy',
  edge: 'ssh-logs-edge',
  bulk: 'ssh-logs-bulk',
  noRead: 'ssh-logs-no-read',
})

const GATE_LABEL = 'FAST_HTTPS_REAL_SSH_LOGS=1'
const CONTROL_OR_LINE_BREAK = /[\u0000-\u001f\u007f-\u009f\r\n\u2028\u2029]/
const ANY_WHITESPACE = /\s/

/**
 * Independent gate for real SSH logs integration tests.
 * Only exact `"1"` enables execution.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {boolean}
 */
export function isRealSshLogsEnabled(env = process.env) {
  return env?.FAST_HTTPS_REAL_SSH_LOGS === '1'
}

/**
 * Parse `FAST_HTTPS_SSH_LOGS_SCENARIOS` into a strict Set of scenario IDs.
 * Empty or `"ALL"` selects all 12 scenarios.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {ReadonlySet<string>}
 */
export function parseSelectedLogScenarios(env = process.env) {
  const raw = env?.FAST_HTTPS_SSH_LOGS_SCENARIOS
  if (raw === undefined || raw === '' || raw.trim().toUpperCase() === 'ALL') {
    return new Set(SSH_LOG_SCENARIO_IDS)
  }
  if (CONTROL_OR_LINE_BREAK.test(raw)) {
    throw new RealSshConfigError(
      'INVALID_SCENARIO_SELECTION',
      'FAST_HTTPS_SSH_LOGS_SCENARIOS contains invalid control characters',
    )
  }
  const items = raw.split(',').map((item) => item.trim().toUpperCase()).filter(Boolean)
  if (items.length === 0) {
    throw new RealSshConfigError(
      'INVALID_SCENARIO_SELECTION',
      'FAST_HTTPS_SSH_LOGS_SCENARIOS must list one or more SSH-LOG-* IDs or ALL',
    )
  }
  const selected = new Set()
  for (const id of items) {
    if (!SSH_LOG_SCENARIO_IDS.includes(id)) {
      throw new RealSshConfigError(
        'INVALID_SCENARIO_SELECTION',
        `Unknown logs scenario in FAST_HTTPS_SSH_LOGS_SCENARIOS (allowed: ${SSH_LOG_SCENARIO_IDS.join(', ')})`,
      )
    }
    selected.add(id)
  }
  return selected
}

/**
 * Determine the `node:test` skip value for one `SSH-LOG-*` scenario.
 *
 * @param {string} scenarioId
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {false | string}
 */
export function getLogScenarioSkipReason(scenarioId, env = process.env) {
  if (!isRealSshLogsEnabled(env)) {
    return REAL_SSH_LOGS_SKIP_REASON
  }
  try {
    const selected = parseSelectedLogScenarios(env)
    if (!selected.has(scenarioId)) {
      return `${scenarioId} not selected in FAST_HTTPS_SSH_LOGS_SCENARIOS`
    }
    return false
  } catch {
    return false
  }
}

/**
 * Validate a dedicated non-root SSH account name.
 *
 * @param {string | undefined} raw
 * @param {string} envName
 * @param {string} defaultValue
 * @returns {string}
 */
function parseDedicatedNonRootUser(raw, envName, defaultValue) {
  const value = raw === undefined || raw === '' ? defaultValue : raw
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new RealSshConfigError('MISSING_REQUIRED', `${envName} must be a non-empty username`)
  }
  if (CONTROL_OR_LINE_BREAK.test(value) || ANY_WHITESPACE.test(value) || value.startsWith('-') || /[@:/\\]/.test(value)) {
    throw new RealSshConfigError('INVALID_USER', `${envName} contains invalid username characters`)
  }
  if (value.normalize('NFKC').toLowerCase() === 'root') {
    throw new RealSshConfigError('ROOT_USER_FORBIDDEN', `${envName} must be a dedicated non-root test account`)
  }
  return value
}

/**
 * Load and strictly validate isolated configuration for real SSH logs tests.
 *
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @param {{ homeDir?: string, scenarioId?: string }} [options]
 */
export async function loadRealSshLogsConfig(env = process.env, options = {}) {
  if (!isRealSshLogsEnabled(env)) {
    throw new RealSshConfigError(
      'NOT_ENABLED',
      'Real SSH logs integration tests are disabled; set FAST_HTTPS_REAL_SSH_LOGS=1 to enable',
    )
  }

  assertNoForbiddenSshEnvOverrides(env)
  const selectedScenarios = parseSelectedLogScenarios(env)
  if (options.scenarioId && !selectedScenarios.has(options.scenarioId)) {
    throw new RealSshConfigError(
      'SCENARIO_NOT_SELECTED',
      `${options.scenarioId} is not included in FAST_HTTPS_SSH_LOGS_SCENARIOS`,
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
      `FAST_HTTPS_SSH_HOST must be "${ALLOWED_LOOPBACK_HOST}" (isolated loopback logs-lab target only)`,
    )
  }

  const port = parseStrictIntEnv(env.FAST_HTTPS_SSH_PORT, 'FAST_HTTPS_SSH_PORT', 1, 65535, GATE_LABEL)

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

  const users = {
    reader: parseDedicatedNonRootUser(env.FAST_HTTPS_SSH_LOGS_READER_USER, 'FAST_HTTPS_SSH_LOGS_READER_USER', DEFAULT_LOG_USERS.reader),
    denied: parseDedicatedNonRootUser(env.FAST_HTTPS_SSH_LOGS_DENIED_USER, 'FAST_HTTPS_SSH_LOGS_DENIED_USER', DEFAULT_LOG_USERS.denied),
    policy: parseDedicatedNonRootUser(env.FAST_HTTPS_SSH_LOGS_POLICY_USER, 'FAST_HTTPS_SSH_LOGS_POLICY_USER', DEFAULT_LOG_USERS.policy),
    edge: parseDedicatedNonRootUser(env.FAST_HTTPS_SSH_LOGS_EDGE_USER, 'FAST_HTTPS_SSH_LOGS_EDGE_USER', DEFAULT_LOG_USERS.edge),
    bulk: parseDedicatedNonRootUser(env.FAST_HTTPS_SSH_LOGS_BULK_USER, 'FAST_HTTPS_SSH_LOGS_BULK_USER', DEFAULT_LOG_USERS.bulk),
  }

  const normalizedUsers = Object.values(users).map((u) => u.normalize('NFKC').toLowerCase())
  if (new Set(normalizedUsers).size !== normalizedUsers.length) {
    throw new RealSshConfigError(
      'DUPLICATE_LOG_USER',
      'All five dedicated SSH log test accounts must be distinct non-root usernames',
    )
  }

  const makeValidatedTarget = (serverId, user) => {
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
      validatedSsh = validateSshConfig(ssh, serverId)
      sshArgv(ssh, [cliPath, 'logs', 'access', '--json'], serverId)
    } catch (error) {
      throw new RealSshConfigError(
        'INVALID_SSH_CONFIG',
        error instanceof Error ? error.message : 'Invalid SSH configuration',
      )
    }
    return Object.freeze({
      serverId,
      deniedServerId: LOG_SERVER_IDS.noRead,
      cliPath,
      commandTimeoutSecs,
      ssh: Object.freeze({
        ...validatedSsh,
        passwordEnv: '',
        passphraseEnv: '',
        extraArgs: Object.freeze([]),
      }),
    })
  }

  const targets = Object.freeze({
    reader: makeValidatedTarget(LOG_SERVER_IDS.reader, users.reader),
    denied: makeValidatedTarget(LOG_SERVER_IDS.denied, users.denied),
    policy: makeValidatedTarget(LOG_SERVER_IDS.policy, users.policy),
    edge: makeValidatedTarget(LOG_SERVER_IDS.edge, users.edge),
    bulk: makeValidatedTarget(LOG_SERVER_IDS.bulk, users.bulk),
    noRead: makeValidatedTarget(LOG_SERVER_IDS.noRead, users.reader),
  })

  const identity = await validateDedicatedRegularFile(
    targets.reader.ssh.privateKeyPath,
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
    targets.reader.ssh.knownHostsFile,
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

  const expectCliVersion = env.FAST_HTTPS_SSH_EXPECT_CLI_VERSION !== undefined && env.FAST_HTTPS_SSH_EXPECT_CLI_VERSION !== ''
    ? env.FAST_HTTPS_SSH_EXPECT_CLI_VERSION
    : 'V1.7.1'
  if (CONTROL_OR_LINE_BREAK.test(expectCliVersion) || ANY_WHITESPACE.test(expectCliVersion)) {
    throw new RealSshConfigError('INVALID_EXPECTATION', 'FAST_HTTPS_SSH_EXPECT_CLI_VERSION contains invalid characters')
  }

  const expectPolicyExitCode = env.FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE !== undefined && env.FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE !== ''
    ? parseStrictIntEnv(env.FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE, 'FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE', 1, 254, GATE_LABEL)
    : 64
  if ([126, 127, 255].includes(expectPolicyExitCode)) {
    throw new RealSshConfigError(
      'INVALID_EXPECTATION',
      'FAST_HTTPS_SSH_LOGS_EXPECT_POLICY_EXIT_CODE must not collide with POSIX/SSH exit codes 126, 127, or 255',
    )
  }

  return Object.freeze({
    cliPath,
    commandTimeoutSecs,
    expectCliVersion,
    expectPolicyExitCode,
    selectedScenarios,
    users: Object.freeze({ ...users }),
    targets,
  })
}

/**
 * Build isolated server entries for the logs lab:
 * 5 distinct authorized SSH identities + 1 read-denied target.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshLogsConfig>>} cfg
 */
export function buildLogsLabServers(cfg) {
  return [
    buildRealSshServerEntry(cfg.targets.reader, {
      id: cfg.targets.reader.serverId,
      label: 'Isolated SSH Logs Reader',
      allowRead: true,
    }),
    buildRealSshServerEntry(cfg.targets.denied, {
      id: cfg.targets.denied.serverId,
      label: 'Isolated SSH Logs Permission Denied',
      allowRead: true,
    }),
    buildRealSshServerEntry(cfg.targets.policy, {
      id: cfg.targets.policy.serverId,
      label: 'Isolated SSH Logs Policy Denied',
      allowRead: true,
    }),
    buildRealSshServerEntry(cfg.targets.edge, {
      id: cfg.targets.edge.serverId,
      label: 'Isolated SSH Logs Edge Fixtures',
      allowRead: true,
    }),
    buildRealSshServerEntry(cfg.targets.bulk, {
      id: cfg.targets.bulk.serverId,
      label: 'Isolated SSH Logs Bulk Output',
      allowRead: true,
    }),
    buildRealSshServerEntry(cfg.targets.noRead, {
      id: cfg.targets.noRead.serverId,
      label: 'Read-Denied SSH Logs Target',
      allowRead: false,
    }),
  ]
}

/**
 * Build the list of extra `[label, needle]` pairs forbidden from appearing in
 * model-visible outputs (SSH usernames, remote filesystem paths, policy marker,
 * and caller-supplied synthetic privacy markers).
 *
 * @param {Awaited<ReturnType<typeof loadRealSshLogsConfig>>} cfg
 * @param {readonly string[]} [additional=[]]
 * @returns {readonly [string, string][]}
 */
function buildExtraForbidden(cfg, additional = [], { allowOfficialConfigPaths = false } = {}) {
  const pathList = allowOfficialConfigPaths
    ? SSH_LOG_CONFIG_CONTRACT_FORBIDDEN_PATHS
    : SSH_LOG_FORBIDDEN_REMOTE_PATHS
  return [
    ...Object.entries(cfg.users).map(([role, username]) => [`ssh ${role} user`, username]),
    ...pathList.map((value, idx) => [`remote path/marker #${idx + 1}`, value]),
    ...additional.map((value, idx) => [`synthetic sensitive marker #${idx + 1}`, value]),
  ]
}

function stringListEquals(actual, expected) {
  return Array.isArray(actual)
    && actual.length === expected.length
    && actual.every((item, index) => item === expected[index])
}

/**
 * Verify common single-call, exact-SSH-argv, zero-retry, zero-fallback
 * execution evidence invariants for one SSH logs command.
 */
export function assertSingleSshLogExecution(env, targetCfg, startSpawn, startRecord, expectedRemoteArgv, label) {
  safeAssert(env.ctx.fsRequests === 0 && env.ctx.credentialRequests === 0, `${label} must not access fs or credentials`)
  const spawns = env.subprocess.spawnCalls.slice(startSpawn)
  const records = env.subprocess.executionRecords.slice(startRecord)
  safeAssert(spawns.length === 1, `${label} must spawn exactly one SSH subprocess with zero retries`)
  assertCapturedSshInvocationArgv(spawns[0], targetCfg, expectedRemoteArgv, label)
  safeAssert(records.length === 1, `${label} must produce exactly one execution record`)
  const record = records[0]
  assertNoFailureSensitiveLeak(record, targetCfg, `${label} execution record`, buildExtraForbidden(env.cfg))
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

function cloneWithScopedPathMask(value, matcher, label, pathSegments = [], seen = new WeakMap()) {
  if (typeof value === 'string') {
    return matcher(pathSegments, value) ? VERIFIED_CONFIG_PATH_PLACEHOLDER : value
  }
  if (value === null || typeof value !== 'object') {
    return value
  }
  if (seen.has(value)) {
    return seen.get(value)
  }
  if (Array.isArray(value)) {
    const lengthDesc = Object.getOwnPropertyDescriptor(value, 'length')
    safeAssert(
      lengthDesc !== undefined
        && !('get' in lengthDesc && typeof lengthDesc.get === 'function')
        && typeof lengthDesc.value === 'number'
        && Number.isInteger(lengthDesc.value)
        && lengthDesc.value >= 0,
      `${label} array could not be safely cloned for field-level audit`,
    )
    const out = []
    seen.set(value, out)
    for (let i = 0; i < lengthDesc.value; i += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, i)
      if (!desc) continue
      safeAssert(
        !('get' in desc && typeof desc.get === 'function'),
        `${label} array element #${i} must be a data property for field-level audit`,
      )
      out[i] = cloneWithScopedPathMask(desc.value, matcher, label, [...pathSegments, i], seen)
    }
    return out
  }
  const out = {}
  seen.set(value, out)
  for (const key of Object.keys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key)
    if (!desc) continue
    safeAssert(
      !('get' in desc && typeof desc.get === 'function'),
      `${label} field "${key}" must be a data property for field-level audit`,
    )
    out[key] = cloneWithScopedPathMask(desc.value, matcher, label, [...pathSegments, key], seen)
  }
  return out
}

function maskExactAllowedEtcPathsInText(text, allowedExactSet) {
  return text.replace(ETC_FAST_HTTPS_TOKEN_RE, (token) => (
    allowedExactSet.has(token) ? VERIFIED_CONFIG_PATH_PLACEHOLDER : token
  ))
}

function cloneRenderedBlocksWithAllowedEtcPaths(value, allowedExactSet, label, seen = new WeakMap()) {
  if (typeof value === 'string') {
    return maskExactAllowedEtcPathsInText(value, allowedExactSet)
  }
  if (value === null || typeof value !== 'object') {
    return value
  }
  if (seen.has(value)) {
    return seen.get(value)
  }
  if (Array.isArray(value)) {
    const lengthDesc = Object.getOwnPropertyDescriptor(value, 'length')
    safeAssert(
      lengthDesc !== undefined
        && !('get' in lengthDesc && typeof lengthDesc.get === 'function')
        && typeof lengthDesc.value === 'number'
        && Number.isInteger(lengthDesc.value)
        && lengthDesc.value >= 0,
      `${label} render array could not be safely cloned for audit`,
    )
    const out = []
    seen.set(value, out)
    for (let i = 0; i < lengthDesc.value; i += 1) {
      const desc = Object.getOwnPropertyDescriptor(value, i)
      if (!desc) continue
      safeAssert(
        !('get' in desc && typeof desc.get === 'function'),
        `${label} render element #${i} must be a data property for audit`,
      )
      out[i] = cloneRenderedBlocksWithAllowedEtcPaths(desc.value, allowedExactSet, label, seen)
    }
    return out
  }
  const out = {}
  seen.set(value, out)
  for (const key of Object.keys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key)
    if (!desc) continue
    safeAssert(
      !('get' in desc && typeof desc.get === 'function'),
      `${label} render field "${key}" must be a data property for audit`,
    )
    out[key] = cloneRenderedBlocksWithAllowedEtcPaths(desc.value, allowedExactSet, label, seen)
  }
  return out
}

function renderAndAuditLogOutput(
  tool,
  args,
  result,
  cfg,
  targetCfg,
  label,
  additionalForbidden = [],
  options = {},
) {
  const contract = options.officialConfigContract ?? null
  if (contract === null) {
    return renderAndAuditModelOutput(
      tool,
      args,
      result,
      targetCfg,
      label,
      buildExtraForbidden(cfg, additionalForbidden, { allowOfficialConfigPaths: false }),
    )
  }

  safeAssert(
    contract === 'config_test' || contract === 'site_list',
    `${label} unsupported officialConfigContract`,
  )

  /** @type {Set<string>} */
  let allowedExactSet
  /** @type {(segments: (string | number)[], val: string) => boolean} */
  let fieldMatcher

  if (contract === 'config_test') {
    safeAssert(
      result?.data?.valid === true && result?.data?.file === SSH_LOG_LAB_EXPECTED_CONFIG_FILE,
      `${label} config validate must return valid=true and expected lab config file`,
    )
    allowedExactSet = new Set([SSH_LOG_LAB_EXPECTED_CONFIG_FILE])
    fieldMatcher = (segments, val) => (
      segments.length === 2
      && segments[0] === 'data'
      && segments[1] === 'file'
      && val === SSH_LOG_LAB_EXPECTED_CONFIG_FILE
    )
  } else {
    const includeDirs = result?.data?.include_dirs
    const sites = result?.data?.sites
    safeAssert(
      Array.isArray(includeDirs)
        && includeDirs.length >= 1
        && includeDirs.every((d) => d === SSH_LOG_LAB_EXPECTED_INCLUDE_DIR),
      `${label} site list include_dirs must match expected lab config directory`,
    )
    safeAssert(
      Array.isArray(sites) && sites.length >= 1,
      `${label} site list must return a non-empty sites array`,
    )
    safeAssert(
      sites.every((s) => s !== null && typeof s === 'object' && typeof s.file === 'string' && LAB_SITE_FILE_RE.test(s.file)),
      `${label} site list entries must carry valid lab site file paths`,
    )
    safeAssert(
      sites.some((s) => s?.name === SSH_LOG_LAB_EXPECTED_SITE_NAME && s?.enabled === true && s?.file === SSH_LOG_LAB_EXPECTED_SITE_FILE),
      `${label} site list must include enabled expected lab site`,
    )
    allowedExactSet = new Set([...includeDirs, ...sites.map((s) => s.file)])
    fieldMatcher = (segments, val) => {
      if (segments.length === 3 && segments[0] === 'data' && segments[1] === 'include_dirs' && typeof segments[2] === 'number') {
        return val === SSH_LOG_LAB_EXPECTED_INCLUDE_DIR
      }
      if (
        segments.length === 4
        && segments[0] === 'data'
        && segments[1] === 'sites'
        && typeof segments[2] === 'number'
        && segments[3] === 'file'
      ) {
        return LAB_SITE_FILE_RE.test(val)
      }
      return false
    }
  }

  // Capture the exact rendered blocks produced during a single render() call.
  let capturedRendered
  const capturingTool = {
    ...tool,
    output: {
      ...tool.output,
      render(renderArgs, renderResult) {
        capturedRendered = tool.output.render(renderArgs, renderResult)
        return capturedRendered
      },
    },
  }

  const primaryText = renderAndAuditModelOutput(
    capturingTool,
    args,
    result,
    targetCfg,
    label,
    buildExtraForbidden(cfg, additionalForbidden, { allowOfficialConfigPaths: true }),
  )

  const strictForbidden = buildExtraForbidden(cfg, additionalForbidden, { allowOfficialConfigPaths: false })
  const auditedResult = cloneWithScopedPathMask(result, fieldMatcher, `${label} result`)
  assertNoFailureSensitiveLeak(auditedResult, targetCfg, `${label} scoped result`, strictForbidden)

  const auditedRendered = cloneRenderedBlocksWithAllowedEtcPaths(capturedRendered, allowedExactSet, `${label} render`)
  assertNoFailureSensitiveLeak(auditedRendered, targetCfg, `${label} scoped full render`, strictForbidden)

  return primaryText
}

function getAllPrivacySecrets() {
  return [
    ...Object.values(SYNTHETIC_LOG13_SECRETS),
    ...Object.values(SSH_LOG_PRIVACY_EXTRA_SECRETS),
  ]
}

/**
 * SSH-LOG-01: confirm authorized target list (excludes allow.read=false) and
 * probe official CLI version over SSH.
 */
export async function runSshLog01VersionAndTargets(env, label = 'SSH-LOG-01 version & targets') {
  const serverTool = env.ctx.registered.get('fast_https_server')
  const listBefore = env.subprocess.spawnCalls.length
  const listed = await serverTool.execute({ action: 'list' }, { signal: env.signal })
  renderAndAuditLogOutput(serverTool, { action: 'list' }, listed, env.cfg, env.cfg.targets.reader, `${label} list`)
  safeAssert(env.subprocess.spawnCalls.length === listBefore, `${label} list must spawn zero subprocesses`)
  safeAssert(listed.success === true, `${label} list must succeed`)
  const ids = (listed.data?.servers ?? []).map((s) => s?.id).sort()
  const expectedIds = [
    LOG_SERVER_IDS.bulk,
    LOG_SERVER_IDS.denied,
    LOG_SERVER_IDS.edge,
    LOG_SERVER_IDS.policy,
    LOG_SERVER_IDS.reader,
  ].sort()
  safeAssert(stringListEquals(ids, expectedIds), `${label} list must include all 5 read targets and exclude no-read target`)
  safeAssert(!ids.includes(LOG_SERVER_IDS.noRead), `${label} list must exclude allow.read=false target`)

  const probeArgs = { action: 'probe', server: env.cfg.targets.reader.serverId }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const probed = await serverTool.execute(probeArgs, { signal: env.signal })
  const rendered = renderAndAuditLogOutput(serverTool, probeArgs, probed, env.cfg, env.cfg.targets.reader, `${label} probe`)
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.reader,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'service', 'version', '--json'],
    `${label} probe`,
  )
  safeAssert(record.exitCode === 0, `${label} probe expected exit code 0`)
  safeAssert(record.envelope.parsedJson === true && record.envelope.ok === true && record.envelope.command === 'service.version', `${label} probe expected service.version ok envelope`)
  safeAssert(probed.success === true && probed.server_id === env.cfg.targets.reader.serverId, `${label} probe must succeed for reader target`)
  safeAssert(probed.data?.cli_version === env.cfg.expectCliVersion, `${label} probe cli_version did not match expectation`)
  safeAssert(rendered.includes('[untrusted data]'), `${label} probe render must include [untrusted data]`)
  return { listed, probed, rendered, record }
}

/**
 * SSH-LOG-02: normal access query verifies synthetic fields and IP scrubbing.
 */
export async function runSshLog02AccessQuery(env, label = 'SSH-LOG-02 access query') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const args = { action: 'access', server: env.cfg.targets.reader.serverId, since: '30m', limit: 50 }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const result = await tool.execute(args, { signal: env.signal })
  const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.reader, label, getAllPrivacySecrets())
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.reader,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0 && record.envelope.parsedJson === true && record.envelope.ok === true, `${label} expected clean exit 0 JSON ok envelope`)
  safeAssert(record.envelope.command === 'logs.access', `${label} JSON command must be logs.access`)
  safeAssert(result.success === true && result.untrusted === true, `${label} must succeed with untrusted=true`)
  safeAssert(result.server_id === env.cfg.targets.reader.serverId, `${label} server_id mismatch`)
  safeAssert(result.data?.source_state === 'scanned', `${label} source_state must be scanned`)
  safeAssert(Array.isArray(result.data?.records) && result.data.records.length >= 5, `${label} expected at least 5 access records`)
  const hasApiHost = result.data.records.some((r) => r?.host?.toLowerCase() === 'api.demo.test' && r?.status === 502)
  const hasWebHost = result.data.records.some((r) => r?.host?.toLowerCase() === 'web.demo.test' && r?.status === 500)
  const hasRedactedRemote = result.data.records.some((r) => r?.remote_addr === '[redacted-ip]')
  safeAssert(hasApiHost && hasWebHost, `${label} missing expected synthetic access records`)
  safeAssert(hasRedactedRemote, `${label} remote_addr must be minimized to [redacted-ip]`)
  safeAssert(rendered.startsWith('[untrusted data]'), `${label} render must start with [untrusted data]`)
  return { result, rendered, record }
}

/**
 * SSH-LOG-03: normal error log query verifies synthetic error fields.
 */
export async function runSshLog03ErrorQuery(env, label = 'SSH-LOG-03 error query') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const args = { action: 'error', server: env.cfg.targets.reader.serverId, since: '30m', limit: 50 }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const result = await tool.execute(args, { signal: env.signal })
  const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.reader, label)
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.reader,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'logs', 'error', '--since', '30m', '--limit', '51', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0 && record.envelope.parsedJson === true && record.envelope.ok === true, `${label} expected clean exit 0 JSON ok envelope`)
  safeAssert(record.envelope.command === 'logs.error', `${label} JSON command must be logs.error`)
  safeAssert(result.success === true && result.untrusted === true, `${label} must succeed with untrusted=true`)
  safeAssert(result.data?.action === 'error' && result.data?.source_state === 'scanned', `${label} action/source_state mismatch`)
  safeAssert(Array.isArray(result.data?.records) && result.data.records.length >= 2, `${label} expected at least 2 error records`)
  const validError = result.data.records.some(
    (r) => r?.kind === 'error' && r?.level === 'error' && typeof r?.message === 'string' && r.message.includes('upstream dial timeout'),
  )
  safeAssert(validError, `${label} missing expected synthetic error record`)
  safeAssert(rendered.startsWith('[untrusted data]'), `${label} render must start with [untrusted data]`)
  return { result, rendered, record }
}

/**
 * SSH-LOG-04: combined since, domain, status, and limit+1 truncation filters.
 */
export async function runSshLog04Filters(env, label = 'SSH-LOG-04 filters') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const server = env.cfg.targets.reader.serverId
  const extraSecrets = getAllPrivacySecrets()
  const steps = [
    {
      name: 'domain-api',
      args: { action: 'access', server, since: '30m', limit: 50, domain: 'api.demo.test' },
      remoteArgv: [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'api.demo.test', '--json'],
      check: (res) => res.data?.returned_count === 4
        && res.data.records.every((r) => r?.host?.toLowerCase() === 'api.demo.test'),
    },
    {
      name: 'domain-web',
      args: { action: 'access', server, since: '30m', limit: 50, domain: 'web.demo.test' },
      remoteArgv: [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'web.demo.test', '--json'],
      check: (res) => res.data?.returned_count === 1
        && res.data.records[0]?.host?.toLowerCase() === 'web.demo.test',
    },
    {
      name: 'domain-status-502',
      args: { action: 'access', server, since: '30m', limit: 50, domain: 'api.demo.test', status: '502' },
      remoteArgv: [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'api.demo.test', '--status', '502', '--json'],
      check: (res) => res.data?.returned_count === 2
        && res.data.records.every((r) => r?.status === 502),
    },
    {
      name: 'domain-status-range',
      args: { action: 'access', server, since: '30m', limit: 50, domain: 'api.demo.test', status: '500-502' },
      remoteArgv: [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'api.demo.test', '--status', '500-502', '--json'],
      check: (res) => res.data?.returned_count === 2
        && res.data.records.every((r) => r?.status >= 500 && r?.status <= 502),
    },
    {
      name: 'combined-limit-plus-1',
      args: { action: 'access', server, since: '30m', limit: 2, domain: 'api.demo.test', status: '5xx' },
      remoteArgv: [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '3', '--domain', 'api.demo.test', '--status', '5xx', '--json'],
      check: (res) => res.data?.returned_count === 2
        && res.data?.limit_truncated === true
        && res.data?.truncated === true
        && res.data.records.every((r) => r?.status >= 500 && r?.status <= 599),
    },
  ]

  for (const step of steps) {
    const startSpawn = env.subprocess.spawnCalls.length
    const startRecord = env.subprocess.executionRecords.length
    const result = await tool.execute(step.args, { signal: env.signal })
    renderAndAuditLogOutput(tool, step.args, result, env.cfg, env.cfg.targets.reader, `${label}/${step.name}`, extraSecrets)
    const record = assertSingleSshLogExecution(
      env,
      env.cfg.targets.reader,
      startSpawn,
      startRecord,
      step.remoteArgv,
      `${label}/${step.name}`,
    )
    safeAssert(record.exitCode === 0 && record.envelope.parsedJson === true && record.envelope.ok === true, `${label}/${step.name} expected exit 0 ok envelope`)
    safeAssert(record.envelope.command === 'logs.access', `${label}/${step.name} JSON command must be logs.access`)
    safeAssert(result.success === true && step.check(result), `${label}/${step.name} filter results did not match expected counts/fields`)
  }
  return { stepCount: steps.length }
}

/**
 * SSH-LOG-05: cross-UID authorized reader identity can query both access and error.
 */
export async function runSshLog05CrossUidAllowed(env, label = 'SSH-LOG-05 cross-uid allowed') {
  safeAssert(
    env.cfg.users.reader.normalize('NFKC').toLowerCase() !== 'fhsvc',
    `${label} reader user must differ from service account`,
  )
  await runSshLog02AccessQuery(env, `${label}/access`)
  await runSshLog03ErrorQuery(env, `${label}/error`)
  return { checked: 2 }
}

/**
 * SSH-LOG-06: cross-UID unauthorized identity returns official PERMISSION_DENIED
 * (exit 3), never empty logs and never SSH 255 auth failure.
 */
export async function runSshLog06CrossUidDenied(env, label = 'SSH-LOG-06 cross-uid denied') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const args = { action: 'access', server: env.cfg.targets.denied.serverId, since: '30m', limit: 50 }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const result = await tool.execute(args, { signal: env.signal })
  const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.denied, label)
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.denied,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'],
    label,
  )
  safeAssert(record.exitCode === 3, `${label} expected official PERMISSION_DENIED exit code 3`)
  safeAssert(record.envelope.parsedJson === true && record.envelope.parseFailed === false, `${label} must carry valid CLI JSON error envelope`)
  safeAssert(record.envelope.command === 'logs.access', `${label} JSON command must be logs.access`)
  safeAssert(record.envelope.ok === false && record.envelope.errorCode === 'PERMISSION_DENIED', `${label} CLI error code must be PERMISSION_DENIED`)
  safeAssert(result.success === false, `${label} must NOT succeed as empty logs`)
  safeAssert(result.server_id === env.cfg.targets.denied.serverId, `${label} server_id mismatch`)
  safeAssert(result.untrusted === true, `${label} must carry untrusted=true`)
  safeAssert(result.data === undefined || result.data === null, `${label} failed result must not carry log data`)
  safeAssert(result.error?.code === 'PERMISSION_DENIED', `${label} plugin error code must be PERMISSION_DENIED`)
  safeAssert(rendered.includes('[untrusted data]') && rendered.includes('PERMISSION_DENIED'), `${label} render must show untrusted tag and PERMISSION_DENIED`)
  return { result, rendered, record }
}

/**
 * SSH-LOG-07: ForceCommand policy-denied identity returns COMMAND_NOT_ALLOWED
 * with exact controlled marker, zero retries, and no fallback queries.
 */
export async function runSshLog07PolicyDenied(env, label = 'SSH-LOG-07 policy denied') {
  const tool = env.ctx.registered.get('fast_https_logs')
  for (const action of ['access', 'error']) {
    const args = { action, server: env.cfg.targets.policy.serverId, since: '30m', limit: 50 }
    const startSpawn = env.subprocess.spawnCalls.length
    const startRecord = env.subprocess.executionRecords.length
    const result = await tool.execute(args, { signal: env.signal })
    const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.policy, `${label}/${action}`)
    const record = assertSingleSshLogExecution(
      env,
      env.cfg.targets.policy,
      startSpawn,
      startRecord,
      [env.cfg.cliPath, 'logs', action, '--since', '30m', '--limit', '51', '--json'],
      `${label}/${action}`,
    )
    safeAssert(record.exitCode === env.cfg.expectPolicyExitCode, `${label}/${action} exit code mismatch`)
    safeAssert(record.stdoutEmpty === true && record.stdoutBlank === true && record.stdoutTruncated === false, `${label}/${action} requires empty untruncated stdout`)
    safeAssert(record.stderrTruncated === false, `${label}/${action} truncated stderr cannot prove policy denial`)
    safeAssert(record.envelope.parsedJson === false, `${label}/${action} must not contain business JSON`)
    safeAssert(record.controlledPolicyMarker === 'exact_policy_denied_marker', `${label}/${action} stderr did not match exact controlled policy marker`)
    safeAssert(result.success === false && result.server_id === env.cfg.targets.policy.serverId, `${label}/${action} must fail on policy target`)
    safeAssert(result.untrusted === true && (result.data === undefined || result.data === null), `${label}/${action} failed result must be untrusted with no data`)
    safeAssert(result.error?.code === ErrorCodes.COMMAND_NOT_ALLOWED, `${label}/${action} must map to COMMAND_NOT_ALLOWED`)
    safeAssert(/do not retry/i.test(result.error?.message ?? ''), `${label}/${action} must include no-retry guidance`)
    safeAssert(rendered.includes('[untrusted data]') && rendered.includes(ErrorCodes.COMMAND_NOT_ALLOWED), `${label}/${action} render must show untrusted tag and COMMAND_NOT_ALLOWED`)
  }
  return { checked: 2 }
}

/**
 * SSH-LOG-08: distinguish missing log file from existing non-empty file with zero matches.
 */
export async function runSshLog08MissingVsEmpty(env, label = 'SSH-LOG-08 missing vs empty') {
  const tool = env.ctx.registered.get('fast_https_logs')

  // Missing error.log on edge fixture
  const missArgs = { action: 'error', server: env.cfg.targets.edge.serverId, since: '30m', limit: 50 }
  const missSpawn = env.subprocess.spawnCalls.length
  const missRec = env.subprocess.executionRecords.length
  const missRes = await tool.execute(missArgs, { signal: env.signal })
  const missTxt = renderAndAuditLogOutput(tool, missArgs, missRes, env.cfg, env.cfg.targets.edge, `${label}/missing`)
  const missExec = assertSingleSshLogExecution(
    env,
    env.cfg.targets.edge,
    missSpawn,
    missRec,
    [env.cfg.cliPath, 'logs', 'error', '--since', '30m', '--limit', '51', '--json'],
    `${label}/missing`,
  )
  safeAssert(missExec.exitCode === 0 && missExec.envelope.ok === true && missExec.envelope.command === 'logs.error', `${label}/missing expected exit 0 logs.error ok`)
  safeAssert(missRes.success === true && missRes.data?.returned_count === 0, `${label}/missing expected 0 records`)
  safeAssert(missRes.data?.source_state === 'missing', `${label}/missing source_state must be missing`)
  safeAssert(missRes.data?.range_complete === false, `${label}/missing range_complete must be false`)
  safeAssert(/scanned_bytes=0/.test(missRes.data?.source_state_basis ?? ''), `${label}/missing basis must record scanned_bytes=0`)
  safeAssert(missTxt.includes('missing'), `${label}/missing render must surface missing state`)

  // Existing non-empty access.log with zero matches (status 418) on reader
  const emptyArgs = { action: 'access', server: env.cfg.targets.reader.serverId, since: '30m', limit: 50, status: '418' }
  const emptySpawn = env.subprocess.spawnCalls.length
  const emptyRec = env.subprocess.executionRecords.length
  const emptyRes = await tool.execute(emptyArgs, { signal: env.signal })
  const emptyTxt = renderAndAuditLogOutput(tool, emptyArgs, emptyRes, env.cfg, env.cfg.targets.reader, `${label}/empty`)
  const emptyExec = assertSingleSshLogExecution(
    env,
    env.cfg.targets.reader,
    emptySpawn,
    emptyRec,
    [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--status', '418', '--json'],
    `${label}/empty`,
  )
  safeAssert(emptyExec.exitCode === 0 && emptyExec.envelope.ok === true && emptyExec.envelope.command === 'logs.access', `${label}/empty expected exit 0 logs.access ok`)
  safeAssert(emptyRes.success === true && emptyRes.data?.returned_count === 0, `${label}/empty expected 0 records`)
  safeAssert(emptyRes.data?.source_state === 'empty', `${label}/empty source_state must be empty`)
  safeAssert(/scanned_bytes=[1-9]/.test(emptyRes.data?.source_state_basis ?? ''), `${label}/empty basis must record positive scanned_bytes`)
  safeAssert(/zero matches within scanned bytes only/i.test(emptyRes.warning ?? ''), `${label}/empty warning must clarify bounded scan`)
  safeAssert(emptyTxt.includes('empty'), `${label}/empty render must surface empty state`)
  return { missRes, emptyRes }
}

/**
 * SSH-LOG-09: symlink log source returns official LOG_SOURCE_UNAVAILABLE (exit 9)
 * with absolute paths scrubbed.
 */
export async function runSshLog09SourceUnavailable(env, label = 'SSH-LOG-09 source unavailable') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const args = { action: 'access', server: env.cfg.targets.edge.serverId, since: '30m', limit: 50 }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const result = await tool.execute(args, { signal: env.signal })
  const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.edge, label)
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.edge,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'],
    label,
  )
  safeAssert(record.exitCode === 9, `${label} expected official LOG_SOURCE_UNAVAILABLE exit code 9`)
  safeAssert(record.envelope.parsedJson === true && record.envelope.ok === false, `${label} expected valid CLI JSON error envelope`)
  safeAssert(record.envelope.command === 'logs.access' && record.envelope.errorCode === 'LOG_SOURCE_UNAVAILABLE', `${label} CLI error must be LOG_SOURCE_UNAVAILABLE`)
  safeAssert(result.success === false && result.error?.code === 'LOG_SOURCE_UNAVAILABLE', `${label} plugin error must be LOG_SOURCE_UNAVAILABLE`)
  safeAssert(result.data === undefined || result.data === null, `${label} failed result must not carry log data`)
  safeAssert(rendered.includes('[untrusted data]') && rendered.includes('LOG_SOURCE_UNAVAILABLE'), `${label} render must show untrusted tag and LOG_SOURCE_UNAVAILABLE`)
  return { result, rendered, record }
}

/**
 * SSH-LOG-10: full SSH privacy audit covering secrets, session variants,
 * IPv4/IPv6, email/phone, warnings, structured result, and rendered blocks.
 */
export async function runSshLog10PrivacyAudit(env, label = 'SSH-LOG-10 privacy audit') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const args = { action: 'access', server: env.cfg.targets.reader.serverId, since: '30m', limit: 50 }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const result = await tool.execute(args, { signal: env.signal })
  const forbiddenValues = [...getAllPrivacySecrets(), ...SSH_LOG_PRIVACY_PII_MARKERS]
  const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.reader, label, forbiddenValues)
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.reader,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0 && record.envelope.ok === true && record.envelope.command === 'logs.access', `${label} expected exit 0 logs.access ok`)
  safeAssert(result.success === true && result.untrusted === true, `${label} must succeed with untrusted=true`)
  safeAssert(result.data?.redacted === true, `${label} redacted flag must be true`)
  const combined = JSON.stringify(result) + '\n' + rendered
  safeAssert(combined.includes('/login?[query_redacted]') && combined.includes('/api/me?[query_redacted]'), `${label} expected scrubbed query markers`)
  safeAssert(result.data.records.some((r) => r?.host === '[redacted-ip]'), `${label} expected IPv6 host to be redacted`)
  safeAssert(
    Array.isArray(result.data?.warnings) && result.data.warnings.some((w) => /non-json/i.test(w)),
    `${label} expected warnings to include skipped non-json line warning`,
  )
  for (const _secret of forbiddenValues) {
    safeAssert(!combined.includes(_secret), `${label} detected leaked synthetic secret or PII marker`)
  }
  return { result, rendered, record }
}

/**
 * SSH-LOG-11: CJK + Emoji bulk logs stay <= 32768 UTF-8 bytes with valid JSON
 * and accurate context_truncated / truncated flags.
 */
export async function runSshLog11OutputBudget(env, label = 'SSH-LOG-11 output budget') {
  const tool = env.ctx.registered.get('fast_https_logs')
  const args = { action: 'access', server: env.cfg.targets.bulk.serverId, since: '30m', limit: 120 }
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  const result = await tool.execute(args, { signal: env.signal })
  const rendered = renderAndAuditLogOutput(tool, args, result, env.cfg, env.cfg.targets.bulk, label)
  const record = assertSingleSshLogExecution(
    env,
    env.cfg.targets.bulk,
    startSpawn,
    startRecord,
    [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '121', '--json'],
    label,
  )
  safeAssert(record.exitCode === 0 && record.envelope.ok === true && record.envelope.command === 'logs.access', `${label} expected exit 0 logs.access ok`)
  safeAssert(result.success === true && result.untrusted === true, `${label} must succeed with untrusted=true`)
  const bytes = Buffer.byteLength(rendered, 'utf8')
  safeAssert(bytes <= 32768, `${label} rendered UTF-8 bytes exceeded 32768`)
  safeAssert(hasLoneSurrogate(rendered) === false, `${label} rendered text contains a lone UTF-16 surrogate`)
  safeAssert(result.data?.context_truncated === true && result.data?.truncated === true, `${label} expected context_truncated=true and truncated=true`)
  safeAssert(rendered.startsWith('[untrusted data]'), `${label} render must start with [untrusted data]`)
  const roundTripped = JSON.parse(JSON.stringify(result))
  safeAssert(roundTripped.success === true && roundTripped.data?.returned_count === result.data?.returned_count, `${label} JSON round-trip integrity failed`)
  return { result, rendered, bytes, record }
}

/**
 * SSH-LOG-12: fast_https_logs coexists cleanly with existing read-only tools
 * with zero extra invocations or retries.
 */
export async function runSshLog12Coexistence(env, label = 'SSH-LOG-12 coexistence') {
  const server = env.cfg.targets.reader.serverId
  const extraSecrets = getAllPrivacySecrets()
  const steps = [
    {
      tool: 'fast_https_logs',
      args: { action: 'access', server, since: '30m', limit: 50 },
      remoteArgv: [env.cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'],
      extra: extraSecrets,
      officialConfigContract: null,
    },
    {
      tool: 'fast_https_server',
      args: { action: 'probe', server },
      remoteArgv: [env.cfg.cliPath, 'service', 'version', '--json'],
      extra: [],
      officialConfigContract: null,
    },
    {
      tool: 'fast_https_config',
      args: { action: 'test', server },
      remoteArgv: [env.cfg.cliPath, 'config', 'validate', '--json'],
      extra: [],
      officialConfigContract: 'config_test',
    },
    {
      tool: 'fast_https_runtime',
      args: { action: 'status', server },
      remoteArgv: [env.cfg.cliPath, 'runtime', 'status', '--json'],
      extra: [],
      officialConfigContract: null,
    },
    {
      tool: 'fast_https_site',
      args: { action: 'list', server },
      remoteArgv: [env.cfg.cliPath, 'site', 'list', '--json'],
      extra: [],
      officialConfigContract: 'site_list',
    },
    {
      tool: 'fast_https_cert',
      args: { action: 'list', server },
      remoteArgv: [env.cfg.cliPath, 'cert', 'list', '--json'],
      extra: [],
      officialConfigContract: null,
    },
  ]
  const startSpawn = env.subprocess.spawnCalls.length
  const startRecord = env.subprocess.executionRecords.length
  for (let i = 0; i < steps.length; i += 1) {
    const s = steps[i]
    const tool = env.ctx.registered.get(s.tool)
    const stepSpawn = env.subprocess.spawnCalls.length
    const stepRecord = env.subprocess.executionRecords.length
    const res = await tool.execute(s.args, { signal: env.signal })
    renderAndAuditLogOutput(
      tool,
      s.args,
      res,
      env.cfg,
      env.cfg.targets.reader,
      `${label}/${s.tool}`,
      s.extra,
      { officialConfigContract: s.officialConfigContract },
    )
    const rec = assertSingleSshLogExecution(env, env.cfg.targets.reader, stepSpawn, stepRecord, s.remoteArgv, `${label}/${s.tool}`)
    safeAssert(rec.exitCode === 0 && res.success === true, `${label}/${s.tool} must succeed with exit code 0`)
  }
  const totalSpawns = env.subprocess.spawnCalls.slice(startSpawn).length
  const totalRecords = env.subprocess.executionRecords.slice(startRecord).length
  safeAssert(totalSpawns === 6 && totalRecords === 6, `${label} must execute exactly 6 SSH calls with zero extra invocations`)
  return { count: totalRecords }
}

const LOG_SCENARIO_SPECS = Object.freeze({
  'SSH-LOG-01': Object.freeze({
    desc: 'version and authorized targets',
    expectedSteps: (cfg) => [{ target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'service', 'version', '--json'] }],
    run: (env, label) => runSshLog01VersionAndTargets(env, label),
  }),
  'SSH-LOG-02': Object.freeze({
    desc: 'access query',
    expectedSteps: (cfg) => [{ target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] }],
    run: (env, label) => runSshLog02AccessQuery(env, label),
  }),
  'SSH-LOG-03': Object.freeze({
    desc: 'error query',
    expectedSteps: (cfg) => [{ target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'error', '--since', '30m', '--limit', '51', '--json'] }],
    run: (env, label) => runSshLog03ErrorQuery(env, label),
  }),
  'SSH-LOG-04': Object.freeze({
    desc: 'combined filters',
    expectedSteps: (cfg) => [
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'api.demo.test', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'web.demo.test', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'api.demo.test', '--status', '502', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--domain', 'api.demo.test', '--status', '500-502', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '3', '--domain', 'api.demo.test', '--status', '5xx', '--json'] },
    ],
    run: (env, label) => runSshLog04Filters(env, label),
  }),
  'SSH-LOG-05': Object.freeze({
    desc: 'cross-UID allowed',
    expectedSteps: (cfg) => [
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'error', '--since', '30m', '--limit', '51', '--json'] },
    ],
    run: (env, label) => runSshLog05CrossUidAllowed(env, label),
  }),
  'SSH-LOG-06': Object.freeze({
    desc: 'cross-UID denied',
    expectedSteps: (cfg) => [{ target: cfg.targets.denied, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] }],
    run: (env, label) => runSshLog06CrossUidDenied(env, label),
  }),
  'SSH-LOG-07': Object.freeze({
    desc: 'policy denied',
    expectedSteps: (cfg) => [
      { target: cfg.targets.policy, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] },
      { target: cfg.targets.policy, remoteArgv: [cfg.cliPath, 'logs', 'error', '--since', '30m', '--limit', '51', '--json'] },
    ],
    run: (env, label) => runSshLog07PolicyDenied(env, label),
  }),
  'SSH-LOG-08': Object.freeze({
    desc: 'missing vs empty',
    expectedSteps: (cfg) => [
      { target: cfg.targets.edge, remoteArgv: [cfg.cliPath, 'logs', 'error', '--since', '30m', '--limit', '51', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--status', '418', '--json'] },
    ],
    run: (env, label) => runSshLog08MissingVsEmpty(env, label),
  }),
  'SSH-LOG-09': Object.freeze({
    desc: 'source unavailable',
    expectedSteps: (cfg) => [{ target: cfg.targets.edge, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] }],
    run: (env, label) => runSshLog09SourceUnavailable(env, label),
  }),
  'SSH-LOG-10': Object.freeze({
    desc: 'privacy audit',
    expectedSteps: (cfg) => [{ target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] }],
    run: (env, label) => runSshLog10PrivacyAudit(env, label),
  }),
  'SSH-LOG-11': Object.freeze({
    desc: 'CJK/Emoji output budget',
    expectedSteps: (cfg) => [{ target: cfg.targets.bulk, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '121', '--json'] }],
    run: (env, label) => runSshLog11OutputBudget(env, label),
  }),
  'SSH-LOG-12': Object.freeze({
    desc: 'coexistence with other read tools',
    expectedSteps: (cfg) => [
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'logs', 'access', '--since', '30m', '--limit', '51', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'service', 'version', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'config', 'validate', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'runtime', 'status', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'site', 'list', '--json'] },
      { target: cfg.targets.reader, remoteArgv: [cfg.cliPath, 'cert', 'list', '--json'] },
    ],
    run: (env, label) => runSshLog12Coexistence(env, label),
  }),
})

/**
 * Build a unified immutable scenario execution plan shared by the integration
 * test entrypoints and offline pre-spawn guard tests.
 *
 * @param {Awaited<ReturnType<typeof loadRealSshLogsConfig>>} cfg
 * @param {string} scenarioId
 */
export function buildLogsScenarioPlan(cfg, scenarioId) {
  safeAssert(
    Object.hasOwn(LOG_SCENARIO_SPECS, scenarioId),
    `Unknown logs scenario plan requested (${scenarioId})`,
  )
  const spec = LOG_SCENARIO_SPECS[scenarioId]
  const expectedSteps = Object.freeze(
    spec.expectedSteps(cfg).map((s) => Object.freeze({
      target: s.target,
      remoteArgv: Object.freeze([...s.remoteArgv]),
    })),
  )
  const label = `${scenarioId} ${spec.desc}`
  return Object.freeze({
    scenarioId,
    label,
    expectedSteps,
    run: (env) => spec.run(env, label),
  })
}

/**
 * Build a sequential pre-spawn SSH argv guard validating every invocation
 * against the closed isolated option whitelist, exact target user/port, AND
 * exact expected remote CLI command BEFORE `child_process.spawn` executes.
 *
 * @param {ReturnType<typeof buildLogsScenarioPlan>} plan
 */
export function createLogsPreSpawnGuard(plan) {
  safeAssert(
    Array.isArray(plan?.expectedSteps) && plan.expectedSteps.length > 0,
    'createLogsPreSpawnGuard requires a valid scenario plan with explicit expectedSteps',
  )
  let nextIndex = 0
  return ({ argv }) => {
    safeAssert(
      nextIndex < plan.expectedSteps.length,
      `pre-spawn SSH guard (${plan.label}) blocked unexpected extra SSH spawn (retry forbidden)`,
    )
    const step = plan.expectedSteps[nextIndex]
    nextIndex += 1
    assertCapturedSshInvocationArgv(argv, step.target, step.remoteArgv, `pre-spawn SSH guard (${plan.label} #${nextIndex})`)
  }
}
