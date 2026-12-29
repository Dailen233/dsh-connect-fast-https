/**
 * Official read-only Fast-Https log query contract, validation, sanitization,
 * PII minimization, and 32 KiB UTF-8 output budget enforcement.
 *
 * Also retains the legacy in-memory `filterLogs` helper used by SEC-01.
 * Log lines are always untrusted data and can never select a command or target.
 *
 * @module dsh-connect-fast-https/lib/logs
 */

import { isIP, isIPv4, isIPv6 } from 'node:net'
import { CliError, ErrorCodes } from './cli/errors.js'
import { redactText } from './cli/redact.js'

export const LOGS_DEFAULT_SINCE = '30m'
export const LOGS_MAX_SINCE_SECS = 86400
export const LOGS_DEFAULT_LIMIT = 50
export const LOGS_MAX_LIMIT = 200
export const LOGS_MAX_OUTPUT_BYTES = 32 * 1024
export const LOGS_DEFAULT_MAX_READ_BYTES = 262144
export const LOGS_CLI_HEADROOM_BYTES = 64 * 1024
export const LOGS_CLI_MAX_READ_BYTES = 384 * 1024

export const ALLOWED_LOG_ACTIONS = Object.freeze(['access', 'error'])
export const ALLOWED_LOG_QUERY_KEYS = new Set(['server', 'action', 'since', 'limit', 'domain', 'status'])

const ACCESS_RECORD_FIELDS = Object.freeze([
  'time', 'kind', 'level', 'method', 'path', 'status', 'size', 'host',
  'remote_addr', 'remote_ip', 'message', 'reason', 'reject_reason', 'rule', 'truncated',
])
const ERROR_RECORD_FIELDS = Object.freeze([
  'time', 'kind', 'level', 'host', 'message', 'reason', 'reject_reason', 'rule', 'truncated',
])

const DURATION_RE = /^([1-9]\d*)(s|m|h)$/
const STATUS_EXACT_RE = /^[1-5]\d{2}$/
const STATUS_CLASS_RE = /^[1-5]xx$/
const STATUS_RANGE_RE = /^([1-5]\d{2})-([1-5]\d{2})$/
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i
const CONTROL_OR_BIDI_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g
const EMBEDDED_URL_QUERY_RE = /(https?:\/\/[^\s"'<>?#]+)\?[^\s"'<>#]*/gi
const RELATIVE_URL_QUERY_RE = /(^|[\s"'`(=,:;])(\/[^\s"'<>?#]*)\?[^\s"'<>#]*/g
const SESSION_KEY_SEP_RE = /(?<![a-zA-Z0-9_$-])(["']?)(session[-_]?id|jsessionid|phpsessid|connect\.sid|csrf[-_]?token|xsrf[-_]?token|id[-_]?token|refresh[-_]?token|access[-_]?token)\1(\s*[:=]\s*)/gi
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g
const CN_PHONE_RE = /(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)/g
const BRACKETED_IPV6_RE = /\[([0-9a-fA-F:.]+(?:%[A-Za-z0-9_.-]+)?)\](?::(\d{1,5}))?/g
// Allow compact address labels without treating arbitrary IPv6 segments as labels.
const IP_CANDIDATE_RE = /(?:(?<![0-9a-zA-Z.:%])|(?<=\b(?:client|ip|host|addr|remote|remote_addr|remote_ip|peer|src|dst):))([0-9a-fA-F:.]+(?:%[A-Za-z0-9_.-]+)?)(?![0-9a-zA-Z.:%])/gi
const ABS_PATH_RE = /(?:^|(?<=[\s"'`(=,:;]))\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+/g
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/
const CLI_VERSION_RE = /^[vV]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,32})?(?:\+[0-9A-Za-z.-]{1,32})?$/
const HTTP_METHOD_RE = /^[A-Z]{3,16}$/
const ALLOWED_LOG_KINDS = new Set(['access', 'error', 'system', 'safe'])
const ALLOWED_LOG_LEVELS = new Set(['trace', 'debug', 'info', 'warn', 'warning', 'error', 'fatal', 'panic'])
const MAX_WARNING_ITEM_BYTES = 512
const MAX_HOST_BYTES = 255
const MAX_TIME_META_CHARS = 64
const MAX_SERVER_ID_CHARS = 64

export const ALLOWED_LOG_ERROR_CODES = Object.freeze(new Set([
  'PERMISSION_DENIED',
  'LOG_SOURCE_UNAVAILABLE',
  'USAGE_ERROR',
  'INTERNAL_ERROR',
  'INVALID_ARGUMENT',
  'COMMAND_NOT_ALLOWED',
  'CAPABILITY_UNAVAILABLE',
  'REMOTE_COMMAND_FAILED',
  'CONNECTION_FAILED',
  'CLI_NOT_FOUND',
  'OPERATION_TIMEOUT',
  'OPERATION_UNKNOWN',
  'CONFIG_INVALID',
  'NOT_FOUND',
  'SERVICE_UNAVAILABLE',
  'SERVICE_UNREACHABLE',
  'OUTPUT_BUDGET_EXCEEDED',
]))

const DURATION_UNIT_SECS = Object.freeze({ s: 1, m: 60, h: 3600 })

/**
 * Normalize an external error code against the strict safe whitelist.
 * Unknown, oversized, or potentially sensitive codes collapse to
 * `INVALID_ARGUMENT` without echoing the raw value.
 *
 * @param {unknown} rawCode
 * @returns {{ code: string, replaced: boolean }}
 */
export function normalizeLogErrorCode(rawCode) {
  if (typeof rawCode === 'string' && ALLOWED_LOG_ERROR_CODES.has(rawCode)) {
    return { code: rawCode, replaced: false }
  }
  return { code: ErrorCodes.INVALID_ARGUMENT, replaced: true }
}

/**
 * Return the validated CLI version string (for example `V1.7.1` or
 * `V1.7.1+eperm-exp`), or `null` when missing/invalid/oversized.
 *
 * @param {unknown} rawVersion
 * @returns {string | null}
 */
export function parseValidatedCliVersion(rawVersion) {
  if (typeof rawVersion !== 'string' || rawVersion.length === 0 || rawVersion.length > 64) {
    return null
  }
  return CLI_VERSION_RE.test(rawVersion) ? rawVersion : null
}

/**
 * Validate and bound CLI version metadata.
 *
 * @param {unknown} rawVersion
 * @returns {string}
 */
export function sanitizeCliVersion(rawVersion) {
  return parseValidatedCliVersion(rawVersion) ?? 'unknown'
}

/**
 * Check whether `raw` is a valid IPv4/IPv6 literal (with optional `:port`,
 * brackets, or IPv6 `%zone`) using Node's built-in `node:net`.
 *
 * @param {string} raw
 * @returns {boolean}
 */
function isIpLiteral(raw) {
  if (raw.length === 0) return false
  if (raw.startsWith('[')) {
    const close = raw.indexOf(']')
    if (close <= 1) return false
    const inner = raw.slice(1, close).split('%')[0]
    const rest = raw.slice(close + 1)
    if (rest.length > 0) {
      if (!/^:\d{1,5}$/.test(rest)) return false
      const port = Number(rest.slice(1))
      if (port < 1 || port > 65535) return false
    }
    return isIPv6(inner)
  }
  const zoneStripped = raw.split('%')[0]
  if (isIP(zoneStripped) !== 0) return true
  const colonIdx = raw.lastIndexOf(':')
  if (colonIdx > 0 && raw.indexOf(':') === colonIdx) {
    const host = raw.slice(0, colonIdx)
    const portStr = raw.slice(colonIdx + 1)
    if (/^\d{1,5}$/.test(portStr)) {
      const port = Number(portStr)
      if (port >= 1 && port <= 65535 && isIPv4(host)) return true
    }
  }
  return false
}

/**
 * Linear-time scanner for session/CSRF/token key assignments covering bare,
 * single-quoted, double-quoted, JSON-style, spaced, and unclosed quoted values.
 *
 * @param {string} input
 * @returns {{ text: string, redacted: boolean }}
 */
function redactSessionAssignments(input) {
  SESSION_KEY_SEP_RE.lastIndex = 0
  let out = ''
  let cursor = 0
  let redacted = false

  while (true) {
    const match = SESSION_KEY_SEP_RE.exec(input)
    if (match === null) break
    const [full, quote, key, sep] = match
    const valStart = match.index + full.length
    if (valStart >= input.length) continue

    let valEnd = valStart
    const firstChar = input[valStart]
    let replacement = '[redacted]'
    if (firstChar === '"' || firstChar === "'") {
      let index = valStart + 1
      let closed = false
      while (index < input.length) {
        const ch = input[index]
        if (ch === '\\') {
          index += 2
          continue
        }
        if (ch === firstChar) {
          valEnd = index + 1
          closed = true
          break
        }
        index += 1
      }
      if (!closed) valEnd = input.length
      replacement = firstChar === '"' ? '"[redacted]"' : "'[redacted]'"
    } else {
      while (valEnd < input.length && !/[\s,;'"<>}\]\r\n]/.test(input[valEnd])) {
        valEnd += 1
      }
      if (valEnd === valStart) continue
    }

    out += input.slice(cursor, match.index) + quote + key + quote + sep + replacement
    cursor = valEnd
    SESSION_KEY_SEP_RE.lastIndex = valEnd
    redacted = true
  }

  if (!redacted) return { text: input, redacted: false }
  return { text: out + input.slice(cursor), redacted: true }
}

/**
 * Replace complete IPv4/IPv6 literals (including 8-group numeric IPv6,
 * compressed IPv6, IPv4-mapped IPv6, bracketed `[ipv6]:port`, and `ipv4:port`)
 * using `node:net`. Preserves timestamps, versions, domains, and status codes.
 *
 * @param {string} input
 * @returns {{ text: string, redacted: boolean }}
 */
function redactIpAddresses(input) {
  let redacted = false
  let text = input.replace(BRACKETED_IPV6_RE, (full, inner, portStr) => {
    const addr = String(inner).split('%')[0]
    if (!isIPv6(addr)) return full
    if (portStr !== undefined) {
      const port = Number(portStr)
      if (port < 1 || port > 65535) return full
    }
    redacted = true
    return '[redacted-ip]'
  })
  text = text.replace(IP_CANDIDATE_RE, (full) => {
    if (isIpLiteral(full)) {
      redacted = true
      return '[redacted-ip]'
    }
    // Handle a single trailing sentence punctuation char (`.` or `:`) cleanly.
    const last = full.at(-1)
    if (full.length > 1 && (last === '.' || last === ':')) {
      const trimmed = full.slice(0, -1)
      if (isIpLiteral(trimmed)) {
        redacted = true
        return `[redacted-ip]${last}`
      }
    }
    return full
  })
  return { text, redacted }
}

/**
 * Validate and bound `time_range` metadata fields.
 * Drops oversized or malformed strings instead of echoing arbitrary text.
 *
 * @param {unknown} rawTimeRange
 * @returns {{ timeRange: Record<string, string>, dropped: boolean }}
 */
export function sanitizeTimeRange(rawTimeRange) {
  /** @type {Record<string, string>} */
  const timeRange = {}
  let dropped = false
  if (!rawTimeRange || typeof rawTimeRange !== 'object' || Array.isArray(rawTimeRange)) {
    return { timeRange, dropped: rawTimeRange !== undefined && rawTimeRange !== null }
  }
  const tr = /** @type {Record<string, unknown>} */ (rawTimeRange)
  for (const key of ['since', 'until', 'earliest_scanned']) {
    if (!Object.hasOwn(tr, key) || tr[key] === undefined || tr[key] === null) continue
    const val = tr[key]
    if (typeof val === 'string' && val.length <= MAX_TIME_META_CHARS && (RFC3339_RE.test(val) || isValidLogDuration(val))) {
      timeRange[key] = val
    } else {
      dropped = true
    }
  }
  return { timeRange, dropped }
}

/**
 * Minimize IP addresses in `host` while preserving valid DNS hostnames
 * (with optional `:port`). Falls back to free-text sanitization and bounding.
 *
 * @param {unknown} value
 * @returns {{ text: string | null, redacted: boolean }}
 */
export function sanitizeHostField(value) {
  if (typeof value !== 'string') return { text: null, redacted: false }
  const trimmed = value.trim()
  if (trimmed.length === 0) return { text: null, redacted: false }
  if (isIpLiteral(trimmed)) {
    return { text: '[redacted-ip]', redacted: true }
  }
  // Valid DNS hostname with optional :port
  const hostPortMatch = /^([A-Za-z0-9.-]+)(?::(\d{1,5}))?$/.exec(trimmed)
  if (hostPortMatch !== null && isValidDnsDomain(hostPortMatch[1])) {
    const portNum = hostPortMatch[2] ? Number(hostPortMatch[2]) : null
    if (portNum === null || (portNum >= 1 && portNum <= 65535)) {
      return { text: trimmed, redacted: false }
    }
  }
  const cleaned = sanitizeFreeTextPiiAndUrls(trimmed)
  return {
    text: truncateUtf8Safe(cleaned.text, MAX_HOST_BYTES),
    redacted: true,
  }
}

/**
 * Check whether a projected log record contains at least one meaningful
 * business field (rejects empty `{}` or unknown-keys-only records).
 *
 * @param {Record<string, unknown>} record
 * @param {'access' | 'error'} action
 * @returns {boolean}
 */
export function hasMinimalLogRecordFields(record, action) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return false
  if (action === 'error') {
    return (
      (typeof record.message === 'string' && record.message.trim().length > 0)
      || (typeof record.reason === 'string' && record.reason.trim().length > 0)
      || (typeof record.reject_reason === 'string' && record.reject_reason.trim().length > 0)
    )
  }
  return (
    (typeof record.status === 'number' && Number.isInteger(record.status) && record.status >= 100 && record.status <= 599)
    || (typeof record.path === 'string' && record.path.trim().length > 0)
    || (typeof record.message === 'string' && record.message.trim().length > 0)
    || (typeof record.method === 'string' && HTTP_METHOD_RE.test(record.method))
    || (typeof record.reason === 'string' && record.reason.trim().length > 0)
    || (typeof record.reject_reason === 'string' && record.reject_reason.trim().length > 0)
  )
}

/**
 * Validate a DNS domain name for `--domain` filtering.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidDnsDomain(value) {
  if (typeof value !== 'string') return false
  if (value.length === 0 || value.length > 253) return false
  if (CONTROL_OR_BIDI_RE.test(value)) {
    CONTROL_OR_BIDI_RE.lastIndex = 0
    return false
  }
  CONTROL_OR_BIDI_RE.lastIndex = 0
  return value.split('.').every((label) => DNS_LABEL_RE.test(label))
}

/**
 * Validate a positive Go-compatible duration restricted to `s`, `m`, or `h`
 * within `1s..24h` (no zero, negative, `d`, whitespace, or integer overflow).
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidLogDuration(value) {
  if (typeof value !== 'string') return false
  const match = DURATION_RE.exec(value)
  if (match === null) return false
  const amount = Number(match[1])
  if (!Number.isSafeInteger(amount) || amount <= 0) return false
  const unitSecs = DURATION_UNIT_SECS[match[2]]
  const totalSecs = amount * unitSecs
  return Number.isSafeInteger(totalSecs) && totalSecs >= 1 && totalSecs <= LOGS_MAX_SINCE_SECS
}

/**
 * Validate an HTTP status filter: exact code (`502`), class (`5xx`), or closed
 * range (`500-504` with `lo <= hi`).
 *
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidLogStatus(value) {
  if (typeof value !== 'string' || value.length === 0) return false
  if (STATUS_EXACT_RE.test(value) || STATUS_CLASS_RE.test(value)) return true
  const range = STATUS_RANGE_RE.exec(value)
  if (range === null) return false
  return Number(range[1]) <= Number(range[2])
}

/**
 * Strictly validate model-facing `fast_https_logs` arguments before building
 * CLI argv or starting any subprocess.
 *
 * @param {unknown} rawArgs
 */
export function validateLogQueryArgs(rawArgs) {
  if (rawArgs === null || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    throw new CliError(ErrorCodes.INVALID_ARGUMENT, 'log query arguments must be an object')
  }
  const input = /** @type {Record<string, unknown>} */ (rawArgs)
  for (const key of Object.keys(input)) {
    if (!ALLOWED_LOG_QUERY_KEYS.has(key)) {
      throw new CliError(ErrorCodes.INVALID_ARGUMENT, `unsupported log query parameter: ${key}`)
    }
  }

  const action = input.action
  if (action !== 'access' && action !== 'error') {
    throw new CliError(ErrorCodes.INVALID_ARGUMENT, 'log action must be "access" or "error"')
  }

  const since = input.since === undefined ? LOGS_DEFAULT_SINCE : input.since
  if (!isValidLogDuration(since)) {
    throw new CliError(
      ErrorCodes.INVALID_ARGUMENT,
      'since must be a positive duration using s, m, or h between 1s and 24h (for example 30m or 2h)',
    )
  }

  const limit = input.limit === undefined ? LOGS_DEFAULT_LIMIT : input.limit
  if (
    typeof limit !== 'number'
    || !Number.isInteger(limit)
    || limit < 1
    || limit > LOGS_MAX_LIMIT
  ) {
    throw new CliError(
      ErrorCodes.INVALID_ARGUMENT,
      `limit must be an integer between 1 and ${LOGS_MAX_LIMIT}`,
    )
  }

  /** @type {string | undefined} */
  let domain
  if (input.domain !== undefined) {
    if (!isValidDnsDomain(input.domain)) {
      throw new CliError(ErrorCodes.INVALID_ARGUMENT, 'domain must be a valid DNS name (1..253 chars)')
    }
    domain = /** @type {string} */ (input.domain)
  }

  /** @type {string | undefined} */
  let status
  if (input.status !== undefined) {
    if (action !== 'access') {
      throw new CliError(ErrorCodes.INVALID_ARGUMENT, 'status filter is only supported for action "access"')
    }
    if (!isValidLogStatus(input.status)) {
      throw new CliError(
        ErrorCodes.INVALID_ARGUMENT,
        'status must be an HTTP code (100..599), class (1xx..5xx), or closed range (for example 500-504)',
      )
    }
    status = /** @type {string} */ (input.status)
  }

  const cliLimit = limit + 1
  const cliArgs = ['--since', /** @type {string} */ (since), '--limit', String(cliLimit)]
  if (domain !== undefined) cliArgs.push('--domain', domain)
  if (status !== undefined) cliArgs.push('--status', status)

  return {
    action,
    since: /** @type {string} */ (since),
    limit,
    cliLimit,
    domain,
    status,
    cliArgs,
  }
}

/**
 * Compute per-call stdout buffer headroom for the logs channel only, without
 * raising the global `maxReadBytes` cap used by the other six tools.
 *
 * @param {number} configuredMaxReadBytes
 * @returns {number}
 */
export function resolveLogsReadBytes(configuredMaxReadBytes) {
  const base = typeof configuredMaxReadBytes === 'number' && Number.isFinite(configuredMaxReadBytes) && configuredMaxReadBytes > 0
    ? Math.floor(configuredMaxReadBytes)
    : LOGS_DEFAULT_MAX_READ_BYTES
  if (base < LOGS_DEFAULT_MAX_READ_BYTES) return base
  return Math.min(base + LOGS_CLI_HEADROOM_BYTES, LOGS_CLI_MAX_READ_BYTES)
}

/**
 * Scrub secrets, embedded URL query strings, emails, phone numbers, client IPs,
 * and control/BiDi characters from free-form log text.
 *
 * @param {unknown} value
 * @returns {{ text: string, redacted: boolean }}
 */
export function sanitizeFreeTextPiiAndUrls(value) {
  const secretScrub = redactText(value)
  let text = secretScrub.text
  let redacted = secretScrub.redacted

  const replaceFlag = (pattern, replacement) => {
    text = text.replace(pattern, (...args) => {
      const next = typeof replacement === 'function' ? replacement(...args) : replacement
      if (next !== args[0]) redacted = true
      return next
    })
  }

  replaceFlag(EMBEDDED_URL_QUERY_RE, (_match, baseUrl) => `${baseUrl}?[query_redacted]`)
  replaceFlag(RELATIVE_URL_QUERY_RE, (_match, prefix, pathPart) => `${prefix}${pathPart}?[query_redacted]`)

  const sessionRes = redactSessionAssignments(text)
  text = sessionRes.text
  if (sessionRes.redacted) redacted = true

  replaceFlag(EMAIL_RE, '[redacted-email]')
  replaceFlag(CN_PHONE_RE, '[redacted-phone]')

  const ipRes = redactIpAddresses(text)
  text = ipRes.text
  if (ipRes.redacted) redacted = true

  replaceFlag(CONTROL_OR_BIDI_RE, '')

  return { text, redacted }
}

/**
 * Strip query strings and fragments from a request `path` field while keeping
 * the diagnostic path prefix.
 *
 * @param {unknown} value
 * @returns {{ text: string, redacted: boolean }}
 */
export function sanitizePathQuery(value) {
  const initial = redactText(value)
  let text = initial.text
  let redacted = initial.redacted

  const qIdx = text.indexOf('?')
  const hIdx = text.indexOf('#')
  if (qIdx >= 0 && (hIdx < 0 || qIdx < hIdx)) {
    text = `${text.slice(0, qIdx)}?[query_redacted]`
    redacted = true
  } else if (hIdx >= 0) {
    text = text.slice(0, hIdx)
    redacted = true
  }

  const cleaned = sanitizeFreeTextPiiAndUrls(text)
  return { text: cleaned.text, redacted: redacted || cleaned.redacted }
}

/**
 * Strip absolute filesystem paths and apply secret/PII sanitization to log
 * error messages and warnings.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function sanitizeLogDiagnosticText(value, maxBytes = MAX_WARNING_ITEM_BYTES) {
  const raw = String(value ?? '')
  // Scrub URLs (including relative query strings), secrets, sessions, and PII
  // BEFORE replacing absolute filesystem paths so query params are never left behind.
  const scrubbed = sanitizeFreeTextPiiAndUrls(raw).text
  const pathScrubbed = scrubbed.replace(ABS_PATH_RE, '[path omitted]')
  return truncateUtf8Safe(pathScrubbed.trim(), maxBytes)
}

/**
 * Project one raw CLI log record onto the declared whitelist, validate typed
 * fields, and scrub secrets, URL query strings, client IPs, and PII before any
 * truncation.
 *
 * @param {Record<string, unknown>} rawRecord
 * @param {'access' | 'error'} action
 * @returns {{ record: Record<string, unknown>, redacted: boolean, recordTruncated: boolean }}
 */
export function sanitizeLogRecord(rawRecord, action) {
  const allow = action === 'error' ? ERROR_RECORD_FIELDS : ACCESS_RECORD_FIELDS
  /** @type {Record<string, unknown>} */
  const out = {}
  let redacted = false
  let recordTruncated = rawRecord.truncated === true

  for (const field of allow) {
    if (!Object.hasOwn(rawRecord, field)) continue
    const val = rawRecord[field]
    if (val === undefined || val === null) continue

    if (field === 'remote_addr' || field === 'remote_ip') {
      if (typeof val === 'string' && val.length > 0) {
        out[field] = '[redacted-ip]'
        redacted = true
      }
      continue
    }
    if (field === 'host') {
      const res = sanitizeHostField(val)
      if (res.text !== null) out[field] = res.text
      if (res.redacted) redacted = true
      continue
    }
    if (field === 'path') {
      if (typeof val === 'string') {
        const res = sanitizePathQuery(val)
        out[field] = res.text
        if (res.redacted) redacted = true
      }
      continue
    }
    if (field === 'message' || field === 'reason' || field === 'reject_reason' || field === 'rule') {
      if (typeof val === 'string') {
        const res = sanitizeFreeTextPiiAndUrls(val)
        out[field] = res.text
        if (res.redacted) redacted = true
      }
      continue
    }
    if (field === 'time') {
      if (typeof val === 'string' && val.length <= MAX_TIME_META_CHARS && RFC3339_RE.test(val)) {
        out[field] = val
      } else {
        redacted = true
      }
      continue
    }
    if (field === 'kind') {
      if (typeof val === 'string' && ALLOWED_LOG_KINDS.has(val)) {
        out[field] = val
      } else {
        redacted = true
      }
      continue
    }
    if (field === 'level') {
      if (typeof val === 'string' && ALLOWED_LOG_LEVELS.has(val.toLowerCase())) {
        out[field] = val.toLowerCase()
      } else {
        redacted = true
      }
      continue
    }
    if (field === 'method') {
      if (typeof val === 'string' && HTTP_METHOD_RE.test(val)) {
        out[field] = val
      } else {
        redacted = true
      }
      continue
    }
    if (field === 'status') {
      if (typeof val === 'number' && Number.isInteger(val) && val >= 100 && val <= 599) out[field] = val
      continue
    }
    if (field === 'size') {
      if (typeof val === 'number' && Number.isSafeInteger(val) && val >= 0) out[field] = val
      continue
    }
    if (field === 'truncated') {
      if (typeof val === 'boolean') {
        out[field] = val
        if (val) recordTruncated = true
      }
    }
  }

  return { record: out, redacted, recordTruncated }
}

/**
 * Derive explicit `source_state` (`missing` | `empty` | `scanned` | `unknown`)
 * together with its observable basis and CLI version.
 *
 * @param {object} input
 * @param {number} input.returnedCount
 * @param {number | null} input.scannedBytes
 * @param {boolean | null} input.rangeComplete
 * @param {string | null} input.cliVersion
 */
export function deriveSourceState({ returnedCount, scannedBytes, rangeComplete, cliVersion }) {
  const versionLabel = sanitizeCliVersion(cliVersion)
  if (!Number.isSafeInteger(scannedBytes) || scannedBytes < 0 || typeof rangeComplete !== 'boolean') {
    return {
      source_state: 'unknown',
      source_state_basis: `cli_version=${versionLabel}; missing or invalid scanned_bytes or range_complete metadata`,
    }
  }
  if (returnedCount > 0 && scannedBytes === 0) {
    return {
      source_state: 'unknown',
      source_state_basis: `cli_version=${versionLabel}; contradiction returned=${returnedCount} with scanned_bytes=0`,
    }
  }
  if (returnedCount > 0) {
    return {
      source_state: 'scanned',
      source_state_basis: `cli_version=${versionLabel}; returned=${returnedCount}, scanned_bytes=${scannedBytes}, range_complete=${rangeComplete}`,
    }
  }
  if (scannedBytes > 0) {
    return {
      source_state: 'empty',
      source_state_basis: `cli_version=${versionLabel}; records=0, scanned_bytes=${scannedBytes}, range_complete=${rangeComplete}`,
    }
  }
  if (scannedBytes === 0 && rangeComplete === false) {
    return {
      source_state: 'missing',
      source_state_basis: `cli_version=${versionLabel}; records=0, scanned_bytes=0, range_complete=false`,
    }
  }
  return {
    source_state: 'unknown',
    source_state_basis: `cli_version=${versionLabel}; records=0, scanned_bytes=${scannedBytes}, range_complete=${rangeComplete} (indeterminate)`,
  }
}

/**
 * Normalize a verified `logs.access` or `logs.error` CLI envelope into the
 * model-facing tool result structure (with `limit + 1`, redaction, PII/URL
 * scrubbing, evidence consistency checks, `source_state`, and explicit
 * evidence-boundary warnings).
 *
 * @param {object} params
 * @param {string} params.serverId
 * @param {ReturnType<typeof validateLogQueryArgs>} params.query
 * @param {import('./cli/envelope.js').CliEnvelope} params.envelope
 * @param {string | null} params.cliVersion
 * @param {string[]} [params.extraWarnings]
 */
export function normalizeLogsResponse({ serverId, query, envelope, cliVersion, extraWarnings = [] }) {
  const safeCliVersion = sanitizeCliVersion(cliVersion)
  const rawData = /** @type {Record<string, unknown>} */ (envelope.data)
  const rawRecords = /** @type {Record<string, unknown>[]} */ (rawData.records)
  const source = /** @type {Record<string, unknown>} */ (rawData.source)
  const scannedBytes = Number.isSafeInteger(source.scanned_bytes) && /** @type {number} */ (source.scanned_bytes) >= 0
    ? /** @type {number} */ (source.scanned_bytes)
    : null
  const rangeComplete = rawData.range_complete === true
  const scanTruncated = rawData.scan_truncated === true
  const outputTruncated = rawData.output_truncated === true
  const upstreamTruncated = rawData.truncated === true

  if (scannedBytes === null || (rawRecords.length > 0 && scannedBytes === 0)) {
    return enforceLogsOutputBudget({
      success: false,
      server_id: serverId,
      data: null,
      error: {
        code: ErrorCodes.INVALID_ARGUMENT,
        message: 'log response has inconsistent or invalid source.scanned_bytes metadata',
      },
      untrusted: true,
    })
  }

  const limitTruncated = rawRecords.length > query.limit
  const keptRaw = limitTruncated ? rawRecords.slice(0, query.limit) : rawRecords

  let anyRedacted = false
  let anyRecordTruncated = false
  const records = []
  for (const rawRec of keptRaw) {
    const cleaned = sanitizeLogRecord(rawRec, query.action)
    if (!hasMinimalLogRecordFields(cleaned.record, query.action)) {
      return enforceLogsOutputBudget({
        success: false,
        server_id: serverId,
        data: null,
        error: {
          code: ErrorCodes.INVALID_ARGUMENT,
          message: 'log response contains an empty record or a record without valid business fields',
        },
        untrusted: true,
      })
    }
    if (cleaned.redacted) anyRedacted = true
    if (cleaned.recordTruncated) anyRecordTruncated = true
    records.push(cleaned.record)
  }

  const { source_state, source_state_basis } = deriveSourceState({
    returnedCount: records.length,
    scannedBytes,
    rangeComplete,
    cliVersion: safeCliVersion,
  })

  const { timeRange, dropped: droppedTimeRange } = sanitizeTimeRange(rawData.time_range)

  const warnings = []
  for (const w of [...(envelope.warnings ?? []), ...extraWarnings]) {
    const cleaned = sanitizeLogDiagnosticText(w)
    if (cleaned.length > 0) warnings.push(cleaned)
  }
  if (droppedTimeRange) {
    warnings.push('invalid or oversized time_range metadata was omitted')
  }
  warnings.push('active log file only (rotated files excluded); mixed UTC/local timestamps may miss entries on V1.7.1')
  if (!rangeComplete) {
    warnings.push('time range is not complete (incomplete scan or missing file)')
  }
  if (source_state === 'empty') {
    warnings.push('zero matches within scanned bytes only; does not prove absence of faults')
  }
  if (limitTruncated) {
    warnings.push(`results truncated at limit=${query.limit} via limit+1 check; older matching records exist`)
  }

  const data = {
    server: serverId,
    action: query.action,
    records,
    returned_count: records.length,
    source_state,
    source_state_basis,
    cli_version: safeCliVersion,
    time_range: timeRange,
    range_complete: rangeComplete,
    scan_truncated: scanTruncated,
    output_truncated: outputTruncated,
    limit_truncated: limitTruncated,
    record_truncated: anyRecordTruncated,
    context_truncated: false,
    truncated: upstreamTruncated || limitTruncated || scanTruncated || outputTruncated || anyRecordTruncated,
    warnings,
    ...(anyRedacted ? { redacted: true } : {}),
  }

  return enforceLogsOutputBudget({
    success: true,
    server_id: serverId,
    data,
    warning: warnings.join('; '),
    untrusted: true,
  })
}

/**
 * Truncate text strictly by Unicode code points so UTF-8 bytes never exceed
 * `maxBytes` and surrogate pairs are never split.
 *
 * @param {string} text
 * @param {number} maxBytes
 * @param {string} [suffix='…[truncated]']
 * @returns {string}
 */
export function truncateUtf8Safe(text, maxBytes, suffix = '…[truncated]') {
  const input = String(text ?? '')
  if (Buffer.byteLength(input, 'utf8') <= maxBytes) return input
  const suffixBytes = Buffer.byteLength(suffix, 'utf8')
  if (maxBytes <= suffixBytes) {
    let out = ''
    let used = 0
    for (const ch of suffix) {
      const b = Buffer.byteLength(ch, 'utf8')
      if (used + b > maxBytes) break
      out += ch
      used += b
    }
    return out
  }
  const budget = maxBytes - suffixBytes
  let out = ''
  let used = 0
  for (const ch of input) {
    const b = Buffer.byteLength(ch, 'utf8')
    if (used + b > budget) break
    out += ch
    used += b
  }
  return out + suffix
}

/**
 * Format the complete model-visible text for a `fast_https_logs` result.
 *
 * @param {Record<string, unknown>} value
 * @returns {string}
 */
export function formatLogsOutputText(value) {
  if (value.success !== true) {
    const err = /** @type {{ code?: string, message?: string } | undefined} */ (value.error)
    return [
      '[untrusted data]',
      `${value.server_id || '(no server)'}: ${err?.code || 'ERROR'}`,
      err?.message,
      value.warning,
    ].filter((line) => typeof line === 'string' && line.length > 0).join('\n')
  }
  const body = value.data === undefined ? '' : JSON.stringify(value.data, null, 2)
  return [
    '[untrusted data]',
    value.server_id ? `server: ${value.server_id}` : '',
    typeof value.warning === 'string' ? value.warning : '',
    body,
  ].filter((line) => line.length > 0).join('\n')
}

/**
 * Enforce the 32 KiB UTF-8 budget against the FINAL model-visible rendered text
 * (header, warnings, metadata, and JSON body). Never produces broken JSON or
 * lone Unicode surrogates.
 *
 * @param {Record<string, unknown>} result
 * @param {number} [maxBytes=LOGS_MAX_OUTPUT_BYTES]
 * @returns {Record<string, unknown>}
 */
export function enforceLogsOutputBudget(result, maxBytes = LOGS_MAX_OUTPUT_BYTES) {
  const bytes = (obj) => Buffer.byteLength(formatLogsOutputText(obj), 'utf8')
  const safeServerId = truncateUtf8Safe(
    sanitizeLogDiagnosticText(result?.server_id ?? '', MAX_SERVER_ID_CHARS),
    MAX_SERVER_ID_CHARS,
    '',
  )

  const fixedFallback = () => ({
    success: false,
    server_id: safeServerId,
    data: null,
    error: {
      code: 'OUTPUT_BUDGET_EXCEEDED',
      message: 'log output exceeded the 32 KiB UTF-8 budget and was replaced with a safe truncated result',
    },
    warning: 'output truncated to fit 32 KiB UTF-8 budget',
    untrusted: true,
  })

  if (result?.success !== true) {
    const err = /** @type {{ code?: unknown, message?: unknown } | undefined} */ (result?.error)
    const { code, replaced } = normalizeLogErrorCode(err?.code)
    const rawMsg = replaced && err?.code !== undefined
      ? sanitizeLogDiagnosticText(err?.message ?? 'log query failed')
      : sanitizeLogDiagnosticText(err?.message ?? '')
    const normalized = {
      ...result,
      server_id: safeServerId,
      error: { code, message: rawMsg },
      ...(typeof result?.warning === 'string' ? { warning: sanitizeLogDiagnosticText(result.warning) } : {}),
      untrusted: true,
    }
    if (bytes(normalized) <= maxBytes) return normalized
    const marker = 'output truncated to fit 32 KiB UTF-8 budget'
    const base = {
      success: false,
      server_id: safeServerId,
      data: null,
      error: { code, message: '' },
      warning: marker,
      untrusted: true,
    }
    const remaining = Math.max(0, maxBytes - bytes(base) - 4)
    const bounded = { ...base, error: { code, message: truncateUtf8Safe(rawMsg, remaining) } }
    if (bytes(bounded) <= maxBytes) return bounded
    return fixedFallback()
  }

  // Always bound metadata defensively (even if caller invokes renderLogsToolOutput directly).
  const origData = /** @type {Record<string, unknown>} */ (result.data ?? {})
  const safeCliVersion = sanitizeCliVersion(origData.cli_version)
  const { timeRange, dropped: droppedTimeRange } = sanitizeTimeRange(origData.time_range)
  const safeBasis = typeof origData.source_state_basis === 'string'
    ? sanitizeLogDiagnosticText(origData.source_state_basis, 256)
    : undefined
  const safeWarnings = Array.isArray(origData.warnings)
    ? origData.warnings.map((w) => sanitizeLogDiagnosticText(w)).filter((w) => w.length > 0)
    : []
  if (droppedTimeRange) {
    const note = 'invalid or oversized time_range metadata was omitted'
    if (!safeWarnings.includes(note)) safeWarnings.push(note)
  }

  const sanitizedData = {
    ...origData,
    server: typeof origData.server === 'string' ? truncateUtf8Safe(sanitizeLogDiagnosticText(origData.server, MAX_SERVER_ID_CHARS), MAX_SERVER_ID_CHARS, '') : safeServerId,
    cli_version: safeCliVersion,
    time_range: timeRange,
    ...(safeBasis !== undefined ? { source_state_basis: safeBasis } : {}),
    warnings: safeWarnings,
  }
  const normalizedResult = {
    ...result,
    server_id: safeServerId,
    data: sanitizedData,
    warning: safeWarnings.join('; '),
    untrusted: true,
  }

  if (bytes(normalizedResult) <= maxBytes) return normalizedResult

  const records = Array.isArray(sanitizedData.records)
    ? sanitizedData.records.map((r) => (r && typeof r === 'object' ? { ...r } : r))
    : []
  const warnings = [...safeWarnings]
  const budgetNote = 'output truncated to fit 32 KiB UTF-8 budget'
  if (!warnings.includes(budgetNote)) warnings.push(budgetNote)

  /** @type {Record<string, unknown>} */
  const data = {
    ...sanitizedData,
    records,
    returned_count: records.length,
    context_truncated: true,
    truncated: true,
    warnings,
  }
  const build = (d) => ({
    ...normalizedResult,
    data: d,
    warning: Array.isArray(d.warnings) ? d.warnings.join('; ') : '',
    untrusted: true,
  })

  // Step 1: Binary-search the maximum number of leading records that fit.
  if (records.length > 1) {
    let lo = 1
    let hi = records.length
    let best = 1
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2)
      const candidate = { ...data, records: records.slice(0, mid), returned_count: mid }
      if (bytes(build(candidate)) <= maxBytes) {
        best = mid
        lo = mid + 1
      } else {
        hi = mid - 1
      }
    }
    records.length = best
    data.returned_count = best
  }

  // Step 2: If a single oversized record still exceeds the budget, binary-trim text fields safely.
  if (records.length === 1 && bytes(build(data)) > maxBytes) {
    const rec = /** @type {Record<string, unknown>} */ (records[0])
    const trimField = (fieldName) => {
      if (typeof rec[fieldName] !== 'string') return
      const original = rec[fieldName]
      let lo = 0
      let hi = Buffer.byteLength(original, 'utf8')
      let best = ''
      while (lo <= hi) {
        const mid = Math.floor((lo + hi) / 2)
        const next = mid === 0 ? '' : truncateUtf8Safe(original, mid)
        rec[fieldName] = next
        data.record_truncated = true
        rec.truncated = true
        if (bytes(build(data)) <= maxBytes) {
          best = next
          lo = mid + 1
        } else {
          hi = mid - 1
        }
      }
      rec[fieldName] = best
    }
    for (const fieldName of ['message', 'path', 'reason', 'reject_reason', 'rule']) {
      if (bytes(build(data)) <= maxBytes) break
      trimField(fieldName)
    }
  }

  // Step 3: If still over budget, drop the remaining record and preserve metadata + warning.
  if (records.length > 0 && bytes(build(data)) > maxBytes) {
    records.length = 0
    data.returned_count = 0
  }

  // Step 4: Drop excess warnings if still over budget.
  if (bytes(build(data)) > maxBytes) {
    data.warnings = [budgetNote]
  }
  if (bytes(build(data)) <= maxBytes) return build(data)

  // Step 5: Fixed-size safe fallback (never echoes oversized raw fields).
  return fixedFallback()
}

/**
 * Dedicated `output.render` for `fast_https_logs` ensuring final rendered text
 * respects the 32 KiB UTF-8 budget and carries `[untrusted data]`.
 *
 * @param {unknown} _args
 * @param {Record<string, unknown>} value
 */
export function renderLogsToolOutput(_args, value) {
  const bounded = enforceLogsOutputBudget(value, LOGS_MAX_OUTPUT_BYTES)
  return [{ type: 'text', text: formatLogsOutputText(bounded) }]
}

/**
 * Legacy bounded-text filter retained for SEC-01 compatibility.
 *
 * @param {string} text Bounded file text. The caller already capped the bytes.
 * @param {object} query
 * @param {number} [query.limit]
 * @param {string} [query.since]
 * @param {string} [query.until]
 * @param {string} [query.status]
 * @param {string} [query.host]
 * @param {string} [query.path]
 * @param {number} [query.maxLines]
 */
export function filterLogs(text, query) {
  const maxLines = clamp(query.maxLines ?? query.limit ?? 200, 1, 1000)
  const limit = clamp(query.limit ?? maxLines, 1, maxLines)
  /** @type {Record<string, unknown>[]} */
  const matched = []
  for (const line of String(text ?? '').split('\n')) {
    if (line.trim().length === 0) continue
    const row = parseLine(line)
    if (query.status && String(row.status ?? '') !== String(query.status)) continue
    if (query.host && String(row.host ?? '') !== String(query.host)) continue
    if (query.path && !String(row.path ?? row.raw ?? '').includes(query.path)) continue
    if (query.since && typeof row.time === 'string' && row.time < query.since) continue
    if (query.until && typeof row.time === 'string' && row.time > query.until) continue
    matched.push(row)
  }
  const logs = matched.slice(-limit)
  return {
    total: matched.length,
    logs,
    truncated: matched.length > logs.length,
  }
}

/** @param {string} line */
function parseLine(line) {
  try {
    const parsed = JSON.parse(line)
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ...parsed, raw: line }
    }
  } catch {
    // Plain text log lines are still data.
  }
  return { raw: line }
}

/**
 * @param {number} value
 * @param {number} min
 * @param {number} max
 */
function clamp(value, min, max) {
  const number = Number(value)
  if (!Number.isFinite(number)) return min
  return Math.min(max, Math.max(min, Math.floor(number)))
}
