/**
 * Shared real subprocess adapter and plugin mount helper for integration tests.
 *
 * Uses `node:child_process.spawn` with `shell: false` and implements the DSH
 * `ctx.subprocess` runtime contract (`resolveExecutable`, `spawn`, bounded
 * stdout/stderr collection with `lossy` truncation flags, AbortSignal, and
 * bounded process/timer/listener cleanup).
 *
 * Also records sanitized per-invocation execution metadata (`executionRecords`)
 * so integration tests can verify process exit codes, truncation state, and
 * parsed CLI contract metadata without re-running commands or storing raw
 * stdout/stderr/SSH argv secrets.
 *
 * Test-only helper: never included in the npm distribution payload.
 */

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { constants as fsConstants } from 'node:fs'
import { access, stat } from 'node:fs/promises'
import { basename, delimiter, isAbsolute, join } from 'node:path'
import { apply, Config } from '../index.js'
import { parseCliEnvelope } from '../lib/cli/envelope.js'
import { classifySshFailure } from '../lib/cli/run.js'

const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/
const DEFAULT_MAX_BYTES = 262144
const DEFAULT_GRACE_MS = 5000
const FALLBACK_SYSTEM_BIN_DIRS = ['/usr/bin', '/bin', '/usr/local/bin']
const SAFE_ENVELOPE_COMMAND_ID = /^[a-z][a-z0-9_.-]{0,63}$/
const SAFE_ENVELOPE_ERROR_CODE = /^[A-Z][A-Z0-9_]{1,63}$/

const DIAG_HOST_KEY_CHANGED = /remote host identification has changed|host key for .* has changed|offending (?:\S+ )?key in/i
const DIAG_HOST_KEY_ALGORITHM_MISMATCH = /unable to negotiate with .* no matching host key type found|no matching host key type found/i
const DIAG_UNKNOWN_HOST_KEY = /the authenticity of host .* can'?t be established|no [a-z0-9-]+ host key is known for\b/i
const DIAG_CONFLICTING_SSH_FAILURE = /permission denied\s*\([^)]*(?:publickey|password|keyboard-interactive|gssapi|hostbased)[^)]*\)|connection refused|connection timed out|network is unreachable|no route to host/i
const DIAG_GENERIC_HOST_KEY_FAILED = /host key verification failed/i
const LAB_CONTROLLED_POLICY_MARKER = /^FAST_HTTPS_SSH_POLICY_DENIED(?:\r?\n)?$/

/**
 * Independent, test-layer protocol evidence check for the isolated lab's
 * controlled ForceCommand denial marker.
 *
 * Intentionally does NOT call production `classifySshFailure()` or
 * `isExplicitRemotePolicyDenial()`. Accepts ONLY the exact controlled marker
 * (`FAST_HTTPS_SSH_POLICY_DENIED`) with an optional single trailing LF or CRLF
 * when stderr is not truncated. Returns a finite safe enum without retaining
 * raw stderr.
 *
 * @param {string | undefined} stderr
 * @param {boolean} [stderrTruncated=false]
 * @returns {'exact_policy_denied_marker' | 'truncated' | 'unmatched'}
 */
export function classifyControlledPolicyMarker(stderr, stderrTruncated = false) {
  if (stderrTruncated) return 'truncated'
  const text = String(stderr ?? '')
  return LAB_CONTROLLED_POLICY_MARKER.test(text) ? 'exact_policy_denied_marker' : 'unmatched'
}

/**
 * Independent, test-layer host-key diagnostic classifier that distinguishes
 * explicit unknown host key, changed host key, host-key algorithm negotiation
 * mismatch, ambiguous mixed diagnostics, and generic host key verification
 * failures without retaining raw OpenSSH stderr.
 *
 * @param {string | undefined} stderr
 * @param {boolean} stderrTruncated
 * @returns {'host_key_changed' | 'host_key_algorithm_mismatch' | 'unknown_host_key' | 'host_key_ambiguous' | 'host_key_generic_failure' | null}
 */
export function classifyHostKeyDiagnostic(stderr, stderrTruncated = false) {
  if (stderrTruncated) return null
  const text = String(stderr ?? '')
  if (text.length === 0) return null
  if (DIAG_HOST_KEY_CHANGED.test(text)) return 'host_key_changed'
  if (DIAG_HOST_KEY_ALGORITHM_MISMATCH.test(text)) return 'host_key_algorithm_mismatch'
  if (DIAG_UNKNOWN_HOST_KEY.test(text)) {
    return DIAG_CONFLICTING_SSH_FAILURE.test(text) ? 'host_key_ambiguous' : 'unknown_host_key'
  }
  if (DIAG_GENERIC_HOST_KEY_FAILED.test(text)) return 'host_key_generic_failure'
  return null
}

/**
 * Create a Node-style ENOENT error matching DSH / POSIX executable lookup failures.
 *
 * @param {string} message
 */
function createNotFoundError(message) {
  return Object.assign(new Error(message), { code: 'ENOENT' })
}

/**
 * Verify that `candidate` is an existing, executable regular file.
 *
 * @param {string} candidate
 * @returns {Promise<boolean>}
 */
async function isExecutableFile(candidate) {
  try {
    const info = await stat(candidate)
    if (!info.isFile()) return false
    await access(candidate, fsConstants.X_OK)
    return true
  } catch {
    return false
  }
}

/**
 * Pull shell-quoted remote CLI arguments out of an OpenSSH argv without
 * exposing SSH transport flags, identity paths, or login destinations.
 *
 * @param {readonly string[]} argv
 * @returns {string[]}
 */
export function extractRemoteArgv(argv) {
  const sep = argv.indexOf('--')
  if (sep < 0 || sep + 2 > argv.length) return []
  return argv.slice(sep + 2).map((token) => (
    token.startsWith("'") && token.endsWith("'")
      ? token.slice(1, -1).replaceAll("'\\''", "'")
      : token
  ))
}

/**
 * Produce a sanitized execution evidence record from one completed subprocess
 * invocation. Never retains raw stdout, stderr, error messages, SSH argv,
 * private key paths, or connection credentials.
 *
 * Reuses production `parseCliEnvelope` to align with the Fast-Https CLI JSON
 * contract.
 *
 * @param {{
 *   index: number,
 *   transport: 'ssh' | 'local',
 *   remoteArgv: readonly string[],
 *   localExecutable?: string | null,
 *   exitCode: number | null,
 *   signal: string | null,
 *   spawnError: boolean,
 *   spawnErrorCode?: string | null,
 *   terminated?: boolean,
 *   stdout: string,
 *   stderr?: string,
 *   stdoutTruncated: boolean,
 *   stderrTruncated: boolean,
 * }} input
 */
export function summarizeSubprocessExecution(input) {
  const remoteArgv = Object.freeze([...(input.remoteArgv ?? [])])
  const commandKey = remoteArgv.length >= 3 ? `${remoteArgv[1]} ${remoteArgv[2]}` : ''
  const rawStdout = String(input.stdout ?? '')
  const stdoutEmpty = rawStdout.length === 0
  const trimmedStdout = rawStdout.trim()
  const stdoutBlank = trimmedStdout.length === 0

  let parsedJson = false
  /** @type {string | null} */
  let rawCommand = null
  /** @type {boolean | null} */
  let ok = null
  let parseFailed = true
  /** @type {boolean | null} */
  let valid = null
  /** @type {string | null} */
  let errorCode = null

  if (
    !input.spawnError
    && input.signal === null
    && typeof input.exitCode === 'number'
    && !input.stdoutTruncated
  ) {
    if (!stdoutBlank) {
      try {
        const parsed = JSON.parse(trimmedStdout)
        if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
          parsedJson = true
          if (typeof parsed.command === 'string' && SAFE_ENVELOPE_COMMAND_ID.test(parsed.command)) {
            rawCommand = parsed.command
          }
        }
      } catch {
        parsedJson = false
      }
    }

    if (parsedJson) {
      const envelope = parseCliEnvelope(trimmedStdout, {
        command: commandKey,
        exitCode: input.exitCode,
      })
      parseFailed = envelope.parseFailed === true
      if (!parseFailed) {
        ok = envelope.ok
        if (envelope.ok && envelope.data !== null && typeof envelope.data === 'object') {
          const dataObj = /** @type {Record<string, unknown>} */ (envelope.data)
          if (typeof dataObj.valid === 'boolean') {
            valid = dataObj.valid
          }
        } else if (!envelope.ok && typeof envelope.error?.code === 'string' && SAFE_ENVELOPE_ERROR_CODE.test(envelope.error.code)) {
          errorCode = envelope.error.code
        }
      }
    }
  }

  /** @type {string | null} */
  let sshFailureCategory = null
  /** @type {'host_key_changed' | 'unknown_host_key' | 'host_key_generic_failure' | null} */
  let hostKeyDiagnostic = null
  if (
    input.transport === 'ssh'
    && !input.spawnError
    && input.signal === null
    && typeof input.exitCode === 'number'
    && input.exitCode !== 0
    && !input.stdoutTruncated
    && parseFailed
  ) {
    const classified = classifySshFailure({
      exitCode: input.exitCode,
      stdout: input.stdout,
      stderr: input.stderr ?? '',
      stderrTruncated: Boolean(input.stderrTruncated),
    })
    sshFailureCategory = classified?.category ?? null
    if (input.exitCode === 255) {
      hostKeyDiagnostic = classifyHostKeyDiagnostic(input.stderr, Boolean(input.stderrTruncated))
    }
  }

  /** @type {'exact_policy_denied_marker' | 'truncated' | 'unmatched' | null} */
  const controlledPolicyMarker = (
    input.transport === 'ssh'
    && !input.spawnError
    && input.signal === null
  )
    ? classifyControlledPolicyMarker(input.stderr, Boolean(input.stderrTruncated))
    : null

  return Object.freeze({
    index: input.index,
    transport: input.transport,
    remoteArgv,
    localExecutable: input.transport === 'local' ? (input.localExecutable ?? null) : null,
    exitCode: typeof input.exitCode === 'number' ? input.exitCode : null,
    signal: typeof input.signal === 'string' ? input.signal : null,
    spawnError: Boolean(input.spawnError),
    spawnErrorCode: input.spawnError && typeof input.spawnErrorCode === 'string' ? input.spawnErrorCode : null,
    terminated: Boolean(input.terminated),
    stdoutEmpty,
    stdoutBlank,
    stdoutTruncated: Boolean(input.stdoutTruncated),
    stderrTruncated: Boolean(input.stderrTruncated),
    sshFailureCategory,
    hostKeyDiagnostic,
    controlledPolicyMarker,
    envelope: Object.freeze({
      parsedJson,
      parseFailed,
      command: rawCommand,
      ok,
      valid,
      errorCode,
    }),
  })
}

/**
 * Safely resolve an executable path without invoking a shell.
 *
 * - Absolute paths are verified directly (`isFile()` + `X_OK`).
 * - Bare command names (such as `ssh`) are only resolved when explicitly listed
 *   in `allowedBareCommands`, searched strictly across absolute directories in
 *   `pathEnv` (or standard system bin directories when `pathEnv` is empty).
 *
 * @param {string} command
 * @param {{
 *   allowedBareCommands?: readonly string[],
 *   pathEnv?: string,
 *   signal?: AbortSignal,
 * }} [options]
 * @returns {Promise<string>}
 */
export async function resolveRealExecutable(command, options = {}) {
  options.signal?.throwIfAborted?.()
  if (typeof command !== 'string' || command.length === 0 || CONTROL_CHARS.test(command)) {
    throw new Error('executable path must be a non-empty string without control characters')
  }

  if (isAbsolute(command)) {
    let info
    try {
      info = await stat(command)
    } catch (error) {
      if (error?.code === 'ENOENT') {
        throw createNotFoundError(`executable not found: ${command}`)
      }
      throw error
    }
    if (!info.isFile()) {
      throw new Error(`executable path is not a regular file: ${command}`)
    }
    await access(command, fsConstants.X_OK)
    options.signal?.throwIfAborted?.()
    return command
  }

  const allowedBare = options.allowedBareCommands ?? []
  if (command.includes('/') || command.includes('\\') || !allowedBare.includes(command)) {
    throw new Error(`expected an absolute executable path in integration test, got ${command}`)
  }

  const rawPath = options.pathEnv ?? process.env.PATH ?? ''
  const searchDirs = rawPath
    .split(delimiter)
    .map((dir) => dir.trim())
    .filter((dir) => dir.length > 0 && isAbsolute(dir))
  const dirs = searchDirs.length > 0 ? searchDirs : FALLBACK_SYSTEM_BIN_DIRS

  for (const dir of dirs) {
    options.signal?.throwIfAborted?.()
    const candidate = join(dir, command)
    if (await isExecutableFile(candidate)) {
      options.signal?.throwIfAborted?.()
      return candidate
    }
  }

  throw createNotFoundError(`executable "${command}" was not found in system PATH`)
}

/**
 * Create a real `ctx.subprocess` adapter backed by `node:child_process.spawn`
 * with `shell: false`. Tracks active child processes so tests can guarantee
 * zero leaked processes, timers, or AbortSignal listeners, and records
 * sanitized execution evidence (`executionRecords`).
 *
 * @param {{
 *   allowedBareCommands?: readonly string[],
 *   pathEnv?: string,
 *   env?: NodeJS.ProcessEnv,
 *   killGraceMs?: number,
 *   beforeSpawn?: (info: { argv: readonly string[], cwd: string }) => void,
 * }} [options]
 */
export function createRealSubprocess(options = {}) {
  /** @type {string[]} */
  const resolveCalls = []
  /** @type {string[][]} */
  const spawnCalls = []
  /** @type {ReturnType<typeof summarizeSubprocessExecution>[]} */
  const executionRecords = []
  /** @type {Set<number>} */
  const terminateRequests = new Set()
  /** @type {Set<{ child: import('node:child_process').ChildProcess, done: Promise<unknown>, forceKill: () => void }>} */
  const active = new Set()

  return {
    resolveCalls,
    spawnCalls,
    executionRecords,
    terminateRequests,
    get activeCount() {
      return active.size
    },

    async resolveExecutable(command, _env, signal) {
      resolveCalls.push(command)
      return resolveRealExecutable(command, {
        allowedBareCommands: options.allowedBareCommands,
        pathEnv: options.pathEnv,
        signal,
      })
    },

    spawn({ argv, cwd, stdio, graceMs, signal }) {
      signal?.throwIfAborted?.()
      if (!Array.isArray(argv) || argv.length === 0 || typeof argv[0] !== 'string' || !isAbsolute(argv[0])) {
        throw new Error('spawn requires an argv array starting with an absolute executable path')
      }
      if (typeof options.beforeSpawn === 'function') {
        options.beforeSpawn({ argv: [...argv], cwd })
      }
      const callIndex = spawnCalls.length
      spawnCalls.push([...argv])

      const isSshInvocation = basename(argv[0]) === 'ssh' && argv.includes('--')
      const remoteArgv = isSshInvocation ? extractRemoteArgv(argv) : [...argv]

      const maxStdout = typeof stdio?.stdout === 'object' && typeof stdio.stdout.maxBytes === 'number'
        ? Math.max(0, stdio.stdout.maxBytes)
        : DEFAULT_MAX_BYTES
      const maxStderr = typeof stdio?.stderr === 'object' && typeof stdio.stderr.maxBytes === 'number'
        ? Math.max(0, stdio.stderr.maxBytes)
        : DEFAULT_MAX_BYTES
      const effectiveGraceMs = typeof options.killGraceMs === 'number' && options.killGraceMs > 0
        ? options.killGraceMs
        : (typeof graceMs === 'number' && Number.isFinite(graceMs) && graceMs > 0 ? graceMs : DEFAULT_GRACE_MS)

      const child = spawn(argv[0], argv.slice(1), {
        cwd,
        env: options.env,
        stdio: ['ignore', 'pipe', 'pipe'],
        shell: false,
      })

      /** @type {Buffer[]} */
      const stdoutChunks = []
      /** @type {Buffer[]} */
      const stderrChunks = []
      let stdoutStored = 0
      let stderrStored = 0
      let stdoutTotal = 0
      let stderrTotal = 0
      let stdoutLossy = false
      let stderrLossy = false

      const onStdout = (chunk) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
        stdoutTotal += buf.length
        if (stdoutStored < maxStdout) {
          const remaining = maxStdout - stdoutStored
          if (buf.length <= remaining) {
            stdoutChunks.push(buf)
            stdoutStored += buf.length
          } else {
            stdoutChunks.push(buf.subarray(0, remaining))
            stdoutStored += remaining
            stdoutLossy = true
          }
        } else if (buf.length > 0) {
          stdoutLossy = true
        }
      }

      const onStderr = (chunk) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
        stderrTotal += buf.length
        if (stderrStored < maxStderr) {
          const remaining = maxStderr - stderrStored
          if (buf.length <= remaining) {
            stderrChunks.push(buf)
            stderrStored += buf.length
          } else {
            stderrChunks.push(buf.subarray(0, remaining))
            stderrStored += remaining
            stderrLossy = true
          }
        } else if (buf.length > 0) {
          stderrLossy = true
        }
      }

      child.stdout?.on('data', onStdout)
      child.stderr?.on('data', onStderr)

      /** @type {ReturnType<typeof setTimeout> | undefined} */
      let killTimer
      let settled = false
      let terminatedByCaller = false

      const clearKillTimer = () => {
        if (killTimer !== undefined) {
          clearTimeout(killTimer)
          killTimer = undefined
        }
      }

      const forceKill = () => {
        clearKillTimer()
        if (!settled && child.exitCode === null && child.signalCode === null) {
          terminatedByCaller = true
          terminateRequests.add(callIndex)
          try {
            child.kill('SIGKILL')
          } catch {
            // Process already exited.
          }
        }
      }

      const terminate = () => {
        if (settled || child.exitCode !== null || child.signalCode !== null) return
        terminatedByCaller = true
        terminateRequests.add(callIndex)
        try {
          child.kill('SIGTERM')
        } catch {
          return
        }
        if (killTimer === undefined) {
          killTimer = setTimeout(forceKill, Math.max(1, effectiveGraceMs))
          killTimer.unref?.()
        }
      }

      signal?.addEventListener('abort', terminate, { once: true })

      /** @type {{ child: import('node:child_process').ChildProcess, done: Promise<unknown>, forceKill: () => void }} */
      let entry
      /** @type {(error: Error) => void} */
      let onError
      /** @type {(exitCode: number | null, termSignal: string | null) => void} */
      let onClose

      const cleanupListeners = () => {
        settled = true
        clearKillTimer()
        signal?.removeEventListener('abort', terminate)
        child.stdout?.off('data', onStdout)
        child.stderr?.off('data', onStderr)
        if (onError) child.off('error', onError)
        if (onClose) child.off('close', onClose)
        if (entry) active.delete(entry)
      }

      const done = new Promise((resolve, reject) => {
        onError = (error) => {
          if (settled) return
          cleanupListeners()
          executionRecords.push(summarizeSubprocessExecution({
            index: callIndex,
            transport: isSshInvocation ? 'ssh' : 'local',
            remoteArgv,
            localExecutable: isSshInvocation ? null : argv[0],
            exitCode: null,
            signal: null,
            spawnError: true,
            spawnErrorCode: typeof /** @type {{ code?: unknown }} */ (error)?.code === 'string'
              ? /** @type {{ code: string }} */ (error).code
              : null,
            terminated: terminatedByCaller,
            stdout: '',
            stderr: '',
            stdoutTruncated: stdoutLossy,
            stderrTruncated: stderrLossy,
          }))
          reject(error)
        }
        onClose = (exitCode, termSignal) => {
          if (settled) return
          cleanupListeners()
          executionRecords.push(summarizeSubprocessExecution({
            index: callIndex,
            transport: isSshInvocation ? 'ssh' : 'local',
            remoteArgv,
            localExecutable: isSshInvocation ? null : argv[0],
            exitCode,
            signal: termSignal,
            spawnError: false,
            terminated: terminatedByCaller,
            stdout: Buffer.concat(stdoutChunks).toString('utf8'),
            stderr: Buffer.concat(stderrChunks).toString('utf8'),
            stdoutTruncated: stdoutLossy,
            stderrTruncated: stderrLossy,
          }))
          resolve({ exitCode, signal: termSignal })
        }
        child.once('error', onError)
        child.once('close', onClose)
      })

      entry = { child, done, forceKill }
      active.add(entry)

      return {
        done,
        terminate,
        collected: {
          stdout: {
            readFrom: () => ({
              text: Buffer.concat(stdoutChunks).toString('utf8'),
              nextOffset: stdoutTotal,
              lossy: stdoutLossy,
            }),
          },
          stderr: {
            readFrom: () => ({
              text: Buffer.concat(stderrChunks).toString('utf8'),
              nextOffset: stderrTotal,
              lossy: stderrLossy,
            }),
          },
        },
      }
    },

    /**
     * Terminate and await any still-running child processes before test exit.
     */
    async cleanup() {
      const pending = [...active]
      for (const item of pending) {
        item.forceKill()
      }
      await Promise.allSettled(pending.map((item) => item.done))
    },
  }
}

/**
 * Mount the real plugin entry (`apply` + `Config`) on a minimal Cordis-like
 * test context. Rejects unexpected `fs` or `credentials` service lookups so
 * tests prove tools never bypass the official CLI.
 *
 * @param {{
 *   config: Record<string, unknown>,
 *   subprocess: object,
 * }} options
 */
export function mountPluginForTest({ config, subprocess }) {
  const registered = new Map()
  const effects = []
  let fsRequests = 0
  let credentialRequests = 0

  const ctx = {
    registered,
    subprocess,
    get fsRequests() {
      return fsRequests
    },
    get credentialRequests() {
      return credentialRequests
    },
    tools: {
      register(definition) {
        registered.set(definition.name, definition)
        return () => registered.delete(definition.name)
      },
    },
    effect(factory) {
      effects.push(factory())
    },
    get(service) {
      if (service === 'subprocess') return subprocess
      if (service === 'fs') {
        fsRequests += 1
        assert.fail('filesystem service must not be requested in read-only CLI mode')
      }
      if (service === 'credentials') {
        credentialRequests += 1
        assert.fail('credentials service must not be requested in read-only CLI mode')
      }
      return undefined
    },
    logger() {
      return { info() {}, warn() {}, error() {} }
    },
    teardown() {
      for (const dispose of effects) {
        if (typeof dispose === 'function') dispose()
      }
      effects.length = 0
    },
  }

  apply(ctx, Config(config))
  return ctx
}
