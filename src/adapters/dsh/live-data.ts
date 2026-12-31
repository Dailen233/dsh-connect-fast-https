/**
 * Live DSH data adapter talking strictly through the authenticated
 * `ctx.connection.rpc` channel (`/fast-https`).
 *
 * Never falls back to demo data. Validates target IDs on every response to
 * prevent cross-server bleed, and propagates `AbortSignal` cancellations cleanly.
 */

import {
  isAbortError,
  WorkbenchAbortError,
  type LogQueryData,
  type OperationResult,
  type ServerListSnapshot,
  type WorkbenchDataPort,
} from '../../contracts/workbench'
import type { DshConnectionService } from './types'

const RPC_CHANNEL = '/fast-https'

interface RawOperationEnvelope {
  success?: boolean
  server_id?: string
  data?: unknown
  error?: { code?: string; message?: string } | null
  warning?: string
  untrusted?: boolean
}

function nowIso(): string {
  return new Date().toISOString()
}

function toRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function bridgeUnavailable<T>(serverId: string): OperationResult<T> {
  return {
    success: false,
    serverId,
    data: null,
    error: {
      code: 'HOST_BRIDGE_UNAVAILABLE',
      message: 'DSH connection.rpc service is unavailable',
    },
    untrusted: true,
    observedAt: nowIso(),
  }
}

export function createDshLiveDataPort(
  getConnection: () => DshConnectionService | undefined,
): WorkbenchDataPort {
  async function callRpc<T>(
    endpoint: string,
    payload: unknown,
    signal?: AbortSignal,
  ): Promise<{ ok: true; value: T } | { ok: false; code: string; message: string }> {
    if (signal?.aborted) throw new WorkbenchAbortError()
    const connection = getConnection()
    if (!connection?.rpc || typeof connection.rpc.call !== 'function') {
      return {
        ok: false,
        code: 'HOST_BRIDGE_UNAVAILABLE',
        message: 'DSH connection.rpc service is unavailable',
      }
    }

    try {
      const response = await connection.rpc.call(RPC_CHANNEL, endpoint, payload, signal)
      if (signal?.aborted) throw new WorkbenchAbortError()
      if (!response || typeof response.ok !== 'boolean') {
        return {
          ok: false,
          code: 'INVALID_ARGUMENT',
          message: 'host returned malformed RPC response envelope',
        }
      }
      if (!response.ok) {
        const code = response.error?.code || 'INTERNAL_ERROR'
        if (code === 'ABORTED') throw new WorkbenchAbortError()
        return {
          ok: false,
          code,
          message: response.error?.message || 'host RPC request failed',
        }
      }
      return { ok: true, value: response.value as T }
    } catch (error) {
      if (isAbortError(error, signal)) throw new WorkbenchAbortError()
      return {
        ok: false,
        code: 'CONNECTION_FAILED',
        message: error instanceof Error ? error.message : 'host RPC transport failed',
      }
    }
  }

  async function invokeSingleTarget<T>(
    endpoint: string,
    serverId: string,
    payload: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<OperationResult<T>> {
    const rpc = await callRpc<RawOperationEnvelope>(endpoint, payload, signal)
    if (!rpc.ok) {
      return {
        success: false,
        serverId,
        data: null,
        error: { code: rpc.code, message: rpc.message },
        untrusted: true,
        observedAt: nowIso(),
      }
    }

    const env = rpc.value
    if (!env || typeof env !== 'object') {
      return bridgeUnavailable(serverId)
    }

    // Cross-target bleed guard: require an exact non-empty server_id matching requested target.
    if (typeof env.server_id !== 'string' || env.server_id.trim().length === 0 || env.server_id !== serverId) {
      return {
        success: false,
        serverId,
        data: null,
        error: {
          code: 'INVALID_ARGUMENT',
          message: 'response server_id is missing or does not match requested target',
        },
        untrusted: true,
        observedAt: nowIso(),
      }
    }

    return {
      success: env.success === true,
      serverId,
      data: (env.data ?? null) as T | null,
      error: env.error
        ? {
            code: typeof env.error.code === 'string' ? env.error.code : 'ERROR',
            message: typeof env.error.message === 'string' ? env.error.message : 'operation failed',
          }
        : null,
      ...(typeof env.warning === 'string' && env.warning.length > 0 ? { warning: env.warning } : {}),
      untrusted: true,
      observedAt: nowIso(),
    }
  }

  return {
    dataMode: 'live',

    async listServers(signal): Promise<ServerListSnapshot> {
      const rpc = await callRpc<ServerListSnapshot>('servers/list', {}, signal)
      if (!rpc.ok) {
        const err = new Error(rpc.message) as Error & { code?: string }
        err.code = rpc.code
        throw err
      }
      const value = toRecord(rpc.value)
      const servers = Array.isArray(value?.servers) ? (value.servers as ServerListSnapshot['servers']) : []
      const host = toRecord(value?.host)
      return {
        servers,
        host: {
          pluginName: typeof host?.pluginName === 'string' ? host.pluginName : 'dsh-connect-fast-https',
          pluginVersion: typeof host?.pluginVersion === 'string' ? host.pluginVersion : '0.0.1',
          nodeVersion: typeof host?.nodeVersion === 'string' ? host.nodeVersion : 'unknown',
          readonly: true,
          defaultServerStatus: typeof host?.defaultServerStatus === 'string' ? host.defaultServerStatus : 'unset',
          commandTimeoutSecs: typeof host?.commandTimeoutSecs === 'number' ? host.commandTimeoutSecs : 30,
          maxReadBytes: typeof host?.maxReadBytes === 'number' ? host.maxReadBytes : 262144,
        },
      }
    },

    probeServer(serverId, signal) {
      return invokeSingleTarget('server/probe', serverId, { server: serverId }, signal)
    },

    async queryLogs(params, signal): Promise<OperationResult<LogQueryData>> {
      const payload: Record<string, unknown> = {
        server: params.server,
        action: params.action,
        since: params.since,
        limit: params.limit,
      }
      if (params.domain && params.domain.trim().length > 0) {
        payload.domain = params.domain.trim()
      }
      if (params.action === 'access' && params.status && params.status.trim().length > 0) {
        payload.status = params.status.trim()
      }
      const res = await invokeSingleTarget<LogQueryData>('logs/query', params.server, payload, signal)
      if (!res.success || !res.data) return res
      const data = toRecord(res.data)
      if (!data) {
        return {
          ...res,
          success: false,
          data: null,
          error: { code: 'INVALID_ARGUMENT', message: 'logs/query returned non-object data' },
        }
      }
      if (typeof data.server !== 'string' || data.server !== params.server) {
        return {
          ...res,
          success: false,
          data: null,
          error: {
            code: 'INVALID_ARGUMENT',
            message: 'logs/query response server is missing or mismatched',
          },
        }
      }
      if ((data.action !== 'access' && data.action !== 'error') || data.action !== params.action) {
        return {
          ...res,
          success: false,
          data: null,
          error: {
            code: 'INVALID_ARGUMENT',
            message: 'logs/query response action is missing or mismatched',
          },
        }
      }
      if (!Array.isArray(data.records)) {
        return {
          ...res,
          success: false,
          data: null,
          error: {
            code: 'INVALID_ARGUMENT',
            message: 'logs/query response records must be an array',
          },
        }
      }
      const records = data.records as LogQueryData['records']
      return {
        ...res,
        data: {
          server: data.server,
          action: data.action,
          records,
          returned_count: typeof data.returned_count === 'number' ? data.returned_count : records.length,
          source_state:
            data.source_state === 'scanned' ||
            data.source_state === 'empty' ||
            data.source_state === 'missing' ||
            data.source_state === 'unknown'
              ? data.source_state
              : 'unknown',
          source_state_basis: typeof data.source_state_basis === 'string' ? data.source_state_basis : undefined,
          cli_version: typeof data.cli_version === 'string' ? data.cli_version : null,
          time_range: toRecord(data.time_range) as LogQueryData['time_range'],
          range_complete: data.range_complete === true,
          scan_truncated: data.scan_truncated === true,
          output_truncated: data.output_truncated === true,
          limit_truncated: data.limit_truncated === true,
          record_truncated: data.record_truncated === true,
          context_truncated: data.context_truncated === true,
          truncated: data.truncated === true,
          warnings: Array.isArray(data.warnings)
            ? data.warnings.filter((w): w is string => typeof w === 'string')
            : [],
          redacted: data.redacted === true,
          scanned_bytes: typeof data.scanned_bytes === 'number' ? data.scanned_bytes : undefined,
        },
      }
    },

    getServiceStatus(serverId, signal) {
      return invokeSingleTarget('service/status', serverId, { server: serverId }, signal)
    },

    getRuntimeStatus(serverId, signal) {
      return invokeSingleTarget('runtime/status', serverId, { server: serverId }, signal)
    },

    getConfigTest(serverId, signal) {
      return invokeSingleTarget('config/test', serverId, { server: serverId }, signal)
    },

    getConfigShow(serverId, signal) {
      return invokeSingleTarget('config/show', serverId, { server: serverId }, signal)
    },

    getSiteList(serverId, signal) {
      return invokeSingleTarget('site/list', serverId, { server: serverId }, signal)
    },

    getSiteShow(serverId, name, signal) {
      const trimmedName = typeof name === 'string' ? name.trim() : ''
      if (!trimmedName) {
        return Promise.resolve({
          success: false,
          serverId,
          data: null,
          error: { code: 'INVALID_ARGUMENT', message: 'site name is required' },
          untrusted: true,
          observedAt: nowIso(),
        })
      }
      return invokeSingleTarget('site/show', serverId, { server: serverId, name: trimmedName }, signal)
    },

    getCertList(serverId, signal) {
      return invokeSingleTarget('cert/list', serverId, { server: serverId }, signal)
    },

    checkCert(serverId, domain, signal) {
      const trimmedDomain = typeof domain === 'string' ? domain.trim() : ''
      if (!trimmedDomain) {
        return Promise.resolve({
          success: false,
          serverId,
          data: null,
          error: { code: 'INVALID_ARGUMENT', message: 'domain is required for cert check' },
          untrusted: true,
          observedAt: nowIso(),
        })
      }
      return invokeSingleTarget('cert/check', serverId, { server: serverId, domain: trimmedDomain }, signal)
    },
  }
}
