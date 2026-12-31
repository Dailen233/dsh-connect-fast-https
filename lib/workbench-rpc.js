/**
 * Protected read-only RPC bridge between the DSH browser workbench and the
 * shared `ServerRegistry`.
 *
 * Security model:
 * - Mounted exclusively through DSH's authenticated `ctx.connection.rpc.handle`
 *   channel (`/fast-https`), which enforces `auth: 'required'`, Host/Origin
 *   request trust, and Web Token/Cookie verification.
 * - Rejects non-owner peers (`peer.principal.kind !== 'owner'`).
 * - Exposes a strict allowlist of 11 read-only endpoints matching the existing
 *   seven tools; never exposes write, lifecycle, shell, path, or credential
 *   operations.
 * - Enforces explicit exact `server` IDs (`allowDefaultServer: false`) on every
 *   single-target endpoint and collapses unknown/unauthorized targets into an
 *   indistinguishable `SERVER_UNAVAILABLE` error.
 * - Propagates `AbortSignal` directly to `ServerRegistry` and subprocesses.
 *
 * @module dsh-connect-fast-https/lib/workbench-rpc
 */

import { readFileSync } from 'node:fs'
import { isSanitizedAbortError } from './cli/spawn.js'
import { redactText } from './cli/redact.js'
import { OperationRefusedError, sanitizeEchoedServerId } from './target-policy.js'

/** Authenticated DSH Connection RPC channel prefix owned by this plugin. */
export const WORKBENCH_RPC_CHANNEL = '/fast-https'

/** Exact allowlist of read-only RPC endpoints exposed to the browser workbench. */
export const WORKBENCH_RPC_ENDPOINTS = Object.freeze([
  'servers/list',
  'server/probe',
  'service/status',
  'runtime/status',
  'config/test',
  'config/show',
  'site/list',
  'site/show',
  'cert/list',
  'cert/check',
  'logs/query',
])

const ENDPOINT_SET = new Set(WORKBENCH_RPC_ENDPOINTS)
const ALLOWED_LOG_QUERY_KEYS = new Set(['server', 'action', 'since', 'limit', 'domain', 'status'])
const ALLOWED_SINGLE_SERVER_KEYS = new Set(['server'])
const ALLOWED_SITE_SHOW_KEYS = new Set(['server', 'name'])
const ALLOWED_CERT_CHECK_KEYS = new Set(['server', 'domain'])
const MAX_STRING_ARG_LEN = 256

let cachedPluginMeta = null
function getPluginMeta() {
  if (cachedPluginMeta !== null) return cachedPluginMeta
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
    cachedPluginMeta = {
      name: typeof pkg.name === 'string' ? pkg.name : 'dsh-connect-fast-https',
      version: typeof pkg.version === 'string' ? pkg.version : '0.0.1',
    }
  } catch {
    cachedPluginMeta = { name: 'dsh-connect-fast-https', version: '0.0.1' }
  }
  return cachedPluginMeta
}

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/** @param {string} code @param {string} message @param {Record<string, unknown>} [details] */
function rpcFail(code, message, details = {}) {
  return {
    ok: false,
    error: {
      code,
      message: redactText(String(message ?? 'request failed')).text,
      details,
    },
  }
}

/** @param {unknown} value */
function rpcOk(value) {
  return { ok: true, value }
}

/**
 * Strip `undefined` / `null` recursively so envelopes remain clean JSON values.
 * Keep explicit `null` inside `data` only where callers expect it (e.g. `server_version: null`).
 * @param {Record<string, unknown>} result
 */
function normalizeOperationResult(result, expectedServerId) {
  if (!isPlainObject(result)) {
    return rpcOk({
      success: false,
      server_id: expectedServerId,
      data: null,
      error: { code: 'INVALID_ARGUMENT', message: 'unexpected empty response from host registry' },
      untrusted: true,
    })
  }
  return rpcOk({
    success: result.success === true,
    server_id: typeof result.server_id === 'string' ? result.server_id : expectedServerId,
    data: result.data ?? null,
    error: isPlainObject(result.error)
      ? {
          code: typeof result.error.code === 'string' ? result.error.code : 'ERROR',
          message: redactText(typeof result.error.message === 'string' ? result.error.message : 'operation failed').text,
        }
      : null,
    warning: typeof result.warning === 'string' && result.warning.length > 0
      ? redactText(result.warning).text
      : undefined,
    untrusted: true,
  })
}

/**
 * Validate payload object keys strictly against an allowlist.
 * @param {unknown} payload
 * @param {Set<string>} allowedKeys
 */
function validatePayloadKeys(payload, allowedKeys) {
  if (payload === undefined || payload === null) return { ok: true, obj: {} }
  if (!isPlainObject(payload)) {
    return { ok: false, error: 'request payload must be a JSON object' }
  }
  for (const key of Object.keys(payload)) {
    if (!allowedKeys.has(key)) {
      return { ok: false, error: `unsupported parameter "${redactText(key).text.slice(0, 48)}"` }
    }
  }
  return { ok: true, obj: payload }
}

/** @param {Record<string, unknown>} obj @param {string} key */
function readRequiredString(obj, key) {
  const value = obj[key]
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_STRING_ARG_LEN) {
    return { ok: false, error: `parameter "${key}" must be a non-empty string` }
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    return { ok: false, error: `parameter "${key}" contains control characters` }
  }
  return { ok: true, value }
}

/**
 * Convert `OperationRefusedError`, `AbortError`, and unexpected errors into
 * uniform, non-leaking RPC failures.
 *
 * @param {unknown} error
 * @param {import('./service.js').ServerRegistry} registry
 * @param {unknown} requestedServer
 * @param {AbortSignal | undefined} signal
 */
function mapCaughtError(error, registry, requestedServer, signal) {
  if (signal?.aborted || (error instanceof Error && (error.name === 'AbortError' || isSanitizedAbortError(error)))) {
    return rpcFail('ABORTED', 'request was cancelled before completion')
  }

  if (error instanceof OperationRefusedError) {
    const allowedIds = registry.list().map((s) => s.id)
    const knownText = allowedIds.length > 0 ? allowedIds.join(', ') : '(none)'
    const hasExplicitServer = typeof requestedServer === 'string' && requestedServer.trim().length > 0

    if (!hasExplicitServer) {
      if (allowedIds.length === 0) {
        return rpcFail('SERVER_UNAVAILABLE', 'no fast-https server is configured yet')
      }
      return rpcFail('SERVER_REQUIRED', `explicit server id is required; known ids: ${knownText}`)
    }

    const safe = sanitizeEchoedServerId(requestedServer)
    if (error.code === 'invalid-server') {
      return rpcFail(
        'INVALID_SERVER',
        safe !== null
          ? `batch or wildcard server selector "${safe}" is not supported; specify one exact server id`
          : 'batch or wildcard server selector is not supported',
      )
    }

    // Collapse unknown and read-denied targets identically.
    return rpcFail(
      'SERVER_UNAVAILABLE',
      safe !== null
        ? `unknown server "${safe}"; known ids: ${knownText}`
        : `requested server is not available; known ids: ${knownText}`,
    )
  }

  return rpcFail('INTERNAL_ERROR', 'host read-only operation failed unexpectedly')
}

/**
 * Build a read-only server list snapshot without leaking SSH paths, hostnames,
 * ports, usernames, CLI paths, or credential references.
 *
 * @param {import('./service.js').ServerRegistry} registry
 * @param {object} meta
 */
function buildServerListSnapshot(registry, meta) {
  const defaultState = registry.inspectDefaultServer()
  const servers = registry.list().map((server) => ({
    id: server.id,
    label: server.label,
    mode: server.mode,
    operations: server.operations,
    permissions: {
      read: true,
      writeConfig: false,
      lifecycle: false,
      commandTimeoutSecs: registry.limits?.commandTimeoutSecs ?? 30,
      defaultServer: defaultState.status === 'valid' && defaultState.id === server.id,
    },
  }))

  return {
    servers,
    host: {
      pluginName: meta.name,
      pluginVersion: meta.version,
      nodeVersion: process.version,
      readonly: true,
      defaultServerStatus: defaultState.status,
      commandTimeoutSecs: registry.limits?.commandTimeoutSecs ?? 30,
      maxReadBytes: registry.limits?.maxReadBytes ?? 262144,
    },
  }
}

/**
 * Create the DSH `ConnectionRpcHandler` backed by an existing `ServerRegistry`.
 *
 * @param {import('./service.js').ServerRegistry} registry
 * @param {{ logger?: { warn?: (msg: string) => void } }} [options]
 */
export function createWorkbenchRpcHandler(registry, options = {}) {
  const meta = getPluginMeta()

  return async function handleWorkbenchRpc(endpoint, payload, signal, peer) {
    // Only authenticated owner peers may invoke read-only workbench operations.
    if (!peer || !peer.principal || peer.principal.kind !== 'owner') {
      return rpcFail('FORBIDDEN', 'workbench RPC requires an authenticated owner session')
    }

    if (typeof endpoint !== 'string' || !ENDPOINT_SET.has(endpoint)) {
      return rpcFail('METHOD_NOT_FOUND', `unknown read-only endpoint "${redactText(String(endpoint ?? '')).text.slice(0, 64)}"`)
    }

    if (signal?.aborted) {
      return rpcFail('ABORTED', 'request was cancelled before execution')
    }

    if (endpoint === 'servers/list') {
      const checked = validatePayloadKeys(payload, new Set())
      if (!checked.ok) return rpcFail('INVALID_ARGUMENT', checked.error)
      return rpcOk(buildServerListSnapshot(registry, meta))
    }

    let requestedServer
    try {
      if (endpoint === 'logs/query') {
        const checked = validatePayloadKeys(payload, ALLOWED_LOG_QUERY_KEYS)
        if (!checked.ok) return rpcFail('INVALID_ARGUMENT', checked.error)
        const serverArg = readRequiredString(checked.obj, 'server')
        if (!serverArg.ok) return rpcFail('INVALID_ARGUMENT', serverArg.error)
        requestedServer = serverArg.value
        const actionArg = readRequiredString(checked.obj, 'action')
        if (!actionArg.ok) return rpcFail('INVALID_ARGUMENT', actionArg.error)
        if (actionArg.value !== 'access' && actionArg.value !== 'error') {
          return rpcFail('INVALID_ARGUMENT', 'logs/query action must be "access" or "error"')
        }
        const args = { ...checked.obj, server: serverArg.value, action: actionArg.value }
        const result = await registry.queryLogs(args, signal)
        return normalizeOperationResult(result, serverArg.value)
      }

      if (endpoint === 'site/show') {
        const checked = validatePayloadKeys(payload, ALLOWED_SITE_SHOW_KEYS)
        if (!checked.ok) return rpcFail('INVALID_ARGUMENT', checked.error)
        const serverArg = readRequiredString(checked.obj, 'server')
        if (!serverArg.ok) return rpcFail('INVALID_ARGUMENT', serverArg.error)
        const nameArg = readRequiredString(checked.obj, 'name')
        if (!nameArg.ok) return rpcFail('INVALID_ARGUMENT', nameArg.error)
        requestedServer = serverArg.value
        const target = registry.require(serverArg.value, 'read', { allowDefaultServer: false })
        const result = await registry.siteShow(target.id, nameArg.value, signal)
        return normalizeOperationResult(result, target.id)
      }

      if (endpoint === 'cert/check') {
        const checked = validatePayloadKeys(payload, ALLOWED_CERT_CHECK_KEYS)
        if (!checked.ok) return rpcFail('INVALID_ARGUMENT', checked.error)
        const serverArg = readRequiredString(checked.obj, 'server')
        if (!serverArg.ok) return rpcFail('INVALID_ARGUMENT', serverArg.error)
        const domainArg = readRequiredString(checked.obj, 'domain')
        if (!domainArg.ok) return rpcFail('INVALID_ARGUMENT', domainArg.error)
        requestedServer = serverArg.value
        const target = registry.require(serverArg.value, 'read', { allowDefaultServer: false })
        const result = await registry.certCheck(target.id, domainArg.value, signal)
        return normalizeOperationResult(result, target.id)
      }

      // Remaining single-target read-only endpoints accept strictly `{ server }`.
      const checked = validatePayloadKeys(payload, ALLOWED_SINGLE_SERVER_KEYS)
      if (!checked.ok) return rpcFail('INVALID_ARGUMENT', checked.error)
      const serverArg = readRequiredString(checked.obj, 'server')
      if (!serverArg.ok) return rpcFail('INVALID_ARGUMENT', serverArg.error)
      requestedServer = serverArg.value
      const target = registry.require(serverArg.value, 'read', { allowDefaultServer: false })

      let result
      switch (endpoint) {
        case 'server/probe':
          result = await registry.probe(target.id, signal)
          break
        case 'service/status':
          result = await registry.serviceStatus(target.id, signal)
          break
        case 'runtime/status':
          result = await registry.runtimeStatus(target.id, signal)
          break
        case 'config/test':
          result = await registry.configTest(target.id, signal)
          break
        case 'config/show':
          result = await registry.configShow(target.id, signal)
          break
        case 'site/list':
          result = await registry.siteList(target.id, signal)
          break
        case 'cert/list':
          result = await registry.certList(target.id, signal)
          break
        default:
          return rpcFail('METHOD_NOT_FOUND', 'unsupported endpoint')
      }
      return normalizeOperationResult(result, target.id)
    } catch (error) {
      const mapped = mapCaughtError(error, registry, requestedServer, signal)
      if (mapped.error.code === 'INTERNAL_ERROR') {
        options.logger?.warn?.('workbench RPC handler failed with an unexpected error')
      }
      return mapped
    }
  }
}

/**
 * Optionally attach the protected read-only RPC channel when the host exposes
 * both `connection` (`dsh-client-connection`) and `webServer`.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {import('./service.js').ServerRegistry} registry
 * @param {{ logger?: { info?: (msg: string) => void, warn?: (msg: string) => void } }} [options]
 */
export function attachWorkbenchRpc(ctx, registry, options = {}) {
  const logger = options.logger
  if (typeof ctx.inject !== 'function') return undefined

  return ctx.inject(['connection', 'webServer'], (rpcCtx) => {
    const connection = rpcCtx.get ? rpcCtx.get('connection') : rpcCtx.connection
    if (!connection?.rpc || typeof connection.rpc.handle !== 'function') {
      logger?.warn?.('workbench RPC channel not mounted: host connection.rpc.handle is unavailable')
      return undefined
    }
    const handler = createWorkbenchRpcHandler(registry, { logger })
    const mount = () => {
      const dispose = connection.rpc.handle(WORKBENCH_RPC_CHANNEL, handler)
      logger?.info?.(`fast-https read-only workbench RPC mounted at ${WORKBENCH_RPC_CHANNEL}`)
      return () => {
        try {
          const out = dispose?.()
          if (out && typeof out.catch === 'function') {
            out.catch(() => {})
          }
        } catch {
          // Ignore teardown failures during host shutdown.
        }
      }
    }
    if (typeof rpcCtx.effect === 'function') {
      rpcCtx.effect(mount, 'dsh-connect-fast-https.workbench-rpc')
      return undefined
    }
    return mount()
  })
}
