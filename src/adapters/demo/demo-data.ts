/**
 * Standalone async demo data port (NOT imported by the live DSH client entry).
 * Retained solely for offline previews and unit tests verifying demo isolation.
 */

import type {
  LogQueryData,
  LogRecord,
  OperationResult,
  ServerListSnapshot,
  WorkbenchDataPort,
} from '../../contracts/workbench'
import { WorkbenchAbortError } from '../../contracts/workbench'

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new WorkbenchAbortError()
}

function nowIso(): string {
  return new Date().toISOString()
}

function wrapOk<T>(serverId: string, data: T, warning?: string): OperationResult<T> {
  return {
    success: true,
    serverId,
    data,
    error: null,
    ...(warning ? { warning } : {}),
    untrusted: true,
    observedAt: nowIso(),
  }
}

function wrapErr<T>(serverId: string, code: string, message: string): OperationResult<T> {
  return {
    success: false,
    serverId,
    data: null,
    error: { code, message },
    untrusted: true,
    observedAt: nowIso(),
  }
}

const DEMO_ACCESS_RECORDS: LogRecord[] = [
  { kind: 'access', time: '2026-12-30T09:30:39Z', status: 200, method: 'GET', path: '/e', host: 'api.demo.test' },
  { kind: 'access', time: '2026-12-30T09:27:39Z', status: 502, method: 'GET', path: '/d', host: 'api.demo.test' },
  { kind: 'access', time: '2026-12-30T09:26:39Z', status: 502, method: 'GET', path: '/login', host: '[redacted]', redacted: true },
  { kind: 'access', time: '2026-12-30T09:23:39Z', status: 500, method: 'GET', path: '/c', host: 'web.demo.test' },
  { kind: 'access', time: '2026-12-30T09:21:39Z', status: 503, method: 'GET', path: '/b', host: 'api.demo.test' },
]

const DEMO_ERROR_RECORDS: LogRecord[] = [
  { kind: 'error', time: '2026-12-30T09:30:39Z', level: 'error', message: 'upstream connection reset', host: 'web.demo.test' },
  { kind: 'error', time: '2026-12-30T09:28:39Z', level: 'error', message: 'upstream dial timeout', host: 'api.demo.test' },
]

export function createDemoDataPort(): WorkbenchDataPort {
  return {
    dataMode: 'demo',

    async listServers(signal): Promise<ServerListSnapshot> {
      throwIfAborted(signal)
      return {
        servers: [
          {
            id: 'demo-reader',
            label: '演示只读节点',
            mode: 'ssh',
            operations: 'read-only',
            permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
          },
          {
            id: 'demo-denied',
            label: '演示权限拒绝节点',
            mode: 'ssh',
            operations: 'read-only',
            permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
          },
        ],
        host: {
          pluginName: 'dsh-connect-fast-https',
          pluginVersion: '0.0.1-demo',
          nodeVersion: 'demo',
          readonly: true,
          defaultServerStatus: 'unset',
          commandTimeoutSecs: 30,
          maxReadBytes: 262144,
        },
      }
    },

    async probeServer(serverId, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, { cli_version: 'V1.7.1', server_version: 'V1.7.1' })
    },

    async queryLogs(params, signal): Promise<OperationResult<LogQueryData>> {
      throwIfAborted(signal)
      if (params.server === 'demo-denied') {
        return wrapErr(params.server, 'PERMISSION_DENIED', 'demo permission denied')
      }
      const records = params.action === 'error' ? DEMO_ERROR_RECORDS : DEMO_ACCESS_RECORDS
      return wrapOk(params.server, {
        server: params.server,
        action: params.action,
        records,
        returned_count: records.length,
        source_state: records.length > 0 ? 'scanned' : 'empty',
        cli_version: 'V1.7.1',
        range_complete: false,
        scan_truncated: false,
        output_truncated: false,
        limit_truncated: false,
        record_truncated: false,
        context_truncated: false,
        truncated: false,
        warnings: ['demo synthetic dataset'],
        redacted: true,
      })
    },

    async getServiceStatus(serverId, signal) {
      throwIfAborted(signal)
      return wrapErr(serverId, 'COMMAND_NOT_ALLOWED', 'demo policy denied')
    },

    async getRuntimeStatus(serverId, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, {
        state: 'running',
        source: 'runtime',
        pid: 58,
        requests: { active: 0, total: 0 },
        connections: { accepted_total: 0, active: 0, closed_total: 0, rejected_total: 0 },
      })
    },

    async getConfigTest(serverId, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, { valid: true, warnings: [] })
    },

    async getConfigShow(serverId, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, { source: 'disk', sites: [] })
    },

    async getSiteList(serverId, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, { sites: [{ name: 'demo-site', server_name: 'demo.local', port: 18089, enabled: true }] })
    },

    async getSiteShow(serverId, name, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, {
        name,
        source: 'demo',
        merged: false,
        server: { listen: [18089], server_name: 'demo.local', enabled: true, location: [] },
      })
    },

    async getCertList(serverId, signal) {
      throwIfAborted(signal)
      return wrapOk(serverId, { certs: [] })
    },

    async checkCert(serverId, domain, signal) {
      throwIfAborted(signal)
      return wrapErr(serverId, 'NOT_FOUND', `no certificate for ${domain}`)
    },
  }
}
