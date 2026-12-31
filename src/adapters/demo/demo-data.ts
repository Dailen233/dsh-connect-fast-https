/**
 * Offline demo data port aligned with FH-05C visual baseline.
 *
 * All targets, records, statuses, and probe responses are synthetic, redacted
 * demo snapshots used solely before the real host read-only bridge lands in
 * FH-05E-02. Every result explicitly carries `dataMode: 'demo'`.
 */

import type {
  ConnectionProbeResult,
  DiagnosisEvent,
  DiagnosisSnapshot,
  LogKind,
  LogQueryResult,
  LogRecord,
  QueryProblem,
  ServerDetailSnapshot,
  ServerSummary,
  TimeWindowMinutes,
  WorkbenchDataPort,
} from '../../contracts/workbench'

const SNAPSHOT_DATE = '2026-12-30'
const SNAPSHOT_HOUR_CST = 17
const SNAPSHOT_HOUR_UTC = 9
const SNAPSHOT_MINUTE = '32'

const PROBLEMS: Record<string, QueryProblem> = {
  denied: {
    title: '读取权限不足',
    code: 'PERMISSION_DENIED',
    tone: 'red',
    reason: '当前账户无权读取日志。未取得任何日志记录。',
    suggestion: '请管理员核对读取权限。',
  },
  policy: {
    title: '命令被拒绝',
    code: 'COMMAND_NOT_ALLOWED',
    tone: 'red',
    reason: '远端执行策略拒绝了本次查询，无法判断日志源是否存在。',
    suggestion: '本次查询已停止。未重试或使用其他方式补查。',
  },
  sourceUnavailable: {
    title: '日志源不可用',
    code: 'LOG_SOURCE_UNAVAILABLE',
    tone: 'red',
    reason: '访问日志源无法读取，查询未完成。',
    suggestion: '请管理员核对日志源状态。',
  },
  missing: {
    title: '日志源缺失',
    code: 'missing',
    tone: 'amber',
    reason: '未找到可扫描的活动日志，已扫描 0 字节。',
    suggestion: '无法根据本次结果判断是否发生过错误。',
  },
  unknown: {
    title: '暂无样本',
    code: 'unknown',
    tone: 'amber',
    reason: '这个目标没有提供错误日志样本。',
    suggestion: '当前视图无法判断远端日志状态。',
  },
}

const DEMO_ACCESS_RECORDS: readonly LogRecord[] = [
  { id: 0, time: '30:39', status: 200, method: 'GET', pathOrMessage: '/e', host: 'api.demo.test' },
  { id: 1, time: '30:39', status: 500, method: 'GET', pathOrMessage: '/pem-unclosed', host: 'privacy.demo.test' },
  { id: 2, time: '29:39', status: 500, method: 'GET', pathOrMessage: '/pem', host: 'privacy.demo.test' },
  { id: 3, time: '27:39', status: 502, method: 'GET', pathOrMessage: '/d', host: 'api.demo.test' },
  { id: 4, time: '26:39', status: 502, method: 'GET', pathOrMessage: '/login', host: '已脱敏', hostRedacted: true, queryStripped: true },
  { id: 5, time: '23:39', status: 500, method: 'GET', pathOrMessage: '/c', host: 'web.demo.test' },
  { id: 6, time: '21:39', status: 503, method: 'GET', pathOrMessage: '/b', host: 'API.DEMO.TEST' },
  { id: 7, time: '16:39', status: 502, method: 'GET', pathOrMessage: '/a', host: 'api.demo.test' },
]

const DEMO_ERROR_RECORDS: readonly LogRecord[] = [
  {
    id: 0,
    time: '30:39',
    status: 'ERROR',
    method: 'ERR',
    pathOrMessage: 'upstream connection reset',
    host: 'web.demo.test',
    errorExplanation: '上游连接被重置。这条错误没有请求 ID，无法与某一条访问记录直接对应。',
  },
  {
    id: 1,
    time: '28:39',
    status: 'ERROR',
    method: 'ERR',
    pathOrMessage: 'upstream dial timeout',
    host: 'api.demo.test',
    errorExplanation: '连接上游超时。这条错误没有请求 ID，无法与某一条访问记录直接对应。',
  },
]

const DEMO_BULK_RECORDS: readonly LogRecord[] = Array.from({ length: 28 }, (_, i) => {
  const minute = String(31 - (i >> 1)).padStart(2, '0')
  const second = i % 2 === 1 ? ':09' : ':39'
  const statusList = [200, 200, 502, 200, 503, 500, 200] as const
  return {
    id: i,
    time: `${minute}${second}`,
    status: statusList[i % 7] ?? 200,
    method: 'GET',
    pathOrMessage: `/资源/图像-${120 - i}`,
    host: 'bulk.demo.test',
  }
})

const BASE_SERVERS: readonly Omit<
  ServerSummary,
  'queryOk' | 'outcomeLabel' | 'outcomeTone' | 'outcomeSummary' | 'outcomeExplain' | 'errorCode'
>[] = [
  {
    id: 'ssh-logs-reader',
    label: '日志只读实验站',
    mode: 'ssh',
    readonly: true,
    defaultLogKind: 'access',
    snapshotTime: '32',
    permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
  },
  {
    id: 'ssh-logs-denied',
    label: '受限账户',
    mode: 'ssh',
    readonly: true,
    defaultLogKind: 'access',
    snapshotTime: '32',
    permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
  },
  {
    id: 'ssh-logs-policy',
    label: '命令策略实验站',
    mode: 'ssh',
    readonly: true,
    defaultLogKind: 'access',
    snapshotTime: '32',
    permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
  },
  {
    id: 'ssh-logs-edge',
    label: '日志源实验站',
    mode: 'ssh',
    readonly: true,
    defaultLogKind: 'error',
    snapshotTime: '32',
    permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
  },
  {
    id: 'ssh-logs-bulk',
    label: '批量日志实验站',
    mode: 'ssh',
    readonly: true,
    defaultLogKind: 'access',
    snapshotTime: '32',
    permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
  },
]

function filterByMinutes(records: readonly LogRecord[], minutes: TimeWindowMinutes): LogRecord[] {
  if (minutes !== 15) return [...records]
  return records.filter((row) => Number.parseInt(row.time, 10) >= 17)
}

function queryDemoLogs(serverId: string, kind: LogKind, minutes: TimeWindowMinutes): LogQueryResult {
  const base = {
    serverId,
    kind,
    minutes,
    dataMode: 'demo' as const,
    snapshotDate: SNAPSHOT_DATE,
    rangeComplete: false,
    limitTruncated: false,
    outputTruncated: false,
    scannedBytes: 0,
    warnings: [] as string[],
  }

  if (serverId === 'ssh-logs-denied') {
    return { ...base, sourceState: 'unknown', problem: PROBLEMS.denied ?? null, records: [] }
  }
  if (serverId === 'ssh-logs-policy') {
    return { ...base, sourceState: 'unknown', problem: PROBLEMS.policy ?? null, records: [] }
  }
  if (serverId === 'ssh-logs-edge') {
    if (kind === 'access') {
      return { ...base, sourceState: 'unknown', problem: PROBLEMS.sourceUnavailable ?? null, records: [] }
    }
    return { ...base, sourceState: 'missing', scannedBytes: 0, problem: PROBLEMS.missing ?? null, records: [] }
  }
  if (serverId === 'ssh-logs-bulk') {
    if (kind === 'error') {
      return { ...base, sourceState: 'unknown', problem: PROBLEMS.unknown ?? null, records: [] }
    }
    return {
      ...base,
      sourceState: 'scanned',
      outputTruncated: true,
      outputBytes: 32190,
      scannedBytes: 48210,
      problem: null,
      records: filterByMinutes(DEMO_BULK_RECORDS, minutes),
      warnings: ['受输出预算限制，仅展示返回的 28 条演示样本。'],
    }
  }

  const rows = kind === 'error' ? DEMO_ERROR_RECORDS : DEMO_ACCESS_RECORDS
  return {
    ...base,
    sourceState: 'scanned',
    scannedBytes: kind === 'error' ? 612 : 1886,
    skippedNonJsonLines: kind === 'access' ? 1 : undefined,
    problem: null,
    records: filterByMinutes(rows, minutes),
    warnings: kind === 'access' ? ['演示访问日志中跳过了 1 行非 JSON 记录。'] : [],
  }
}

export function createDemoDataPort(): WorkbenchDataPort {
  return {
    dataMode: 'demo',
    snapshotDate: SNAPSHOT_DATE,
    snapshotHourCst: SNAPSHOT_HOUR_CST,
    snapshotHourUtc: SNAPSHOT_HOUR_UTC,
    snapshotMinute: SNAPSHOT_MINUTE,

    listServers(): ServerSummary[] {
      return BASE_SERVERS.map((server) => {
        const result = queryDemoLogs(server.id, server.defaultLogKind, 30)
        if (result.problem) {
          return {
            ...server,
            queryOk: false,
            outcomeLabel: result.problem.title,
            outcomeTone: result.problem.tone,
            outcomeSummary: result.problem.code,
            outcomeExplain: result.problem.reason,
            errorCode: result.problem.code,
          }
        }
        return {
          ...server,
          queryOk: true,
          outcomeLabel: '查询成功',
          outcomeTone: 'green',
          outcomeSummary: `${result.records.length} 条${result.outputTruncated ? ' · 输出已截断' : ' · 时间覆盖不完整'}`,
          outcomeExplain: result.outputTruncated
            ? '受输出预算限制，返回部分记录。'
            : '只统计活动文件内返回的记录。',
        }
      })
    },

    queryLogs(serverId, kind, minutes) {
      return queryDemoLogs(serverId, kind, minutes)
    },

    getServerDetail(serverId): ServerDetailSnapshot {
      if (serverId !== 'ssh-logs-reader') {
        return {
          serverId,
          cliVersion: '演示快照',
          hasExtendedSnapshot: false,
        }
      }
      return {
        serverId,
        cliVersion: 'V1.7.1',
        hasExtendedSnapshot: true,
        runtimeStatus: { label: '运行中', tone: 'green' },
        serviceStatus: {
          label: '未知',
          tone: 'amber',
          problemCode: 'COMMAND_NOT_ALLOWED',
          explanation: '远端策略拒绝了服务状态查询。运行时快照仍可单独查看。',
        },
        configValidation: { label: '通过', tone: 'green' },
        siteCount: 1,
        metrics: {
          pid: 58,
          startedAt: '51:38',
          totalRequests: 0,
          totalAccepted: 0,
          note: '快照计数为零，同期访问日志包含 8 条演示记录。需要核对两者的统计范围。',
        },
        sites: [
          {
            name: 'logs-lab-site',
            serverName: 'logs-lab.local',
            port: 18089,
            enabled: true,
            note: '当前列表未包含 api.demo.test，无法据此判断该站点是否存在。',
          },
        ],
        certNote: '该次演示诊断未查询证书，无法确定证书数量和到期时间。',
      }
    },

    getDiagnosis(serverId): DiagnosisSnapshot {
      if (serverId !== 'ssh-logs-reader') {
        return {
          serverId,
          dataMode: 'demo',
          accessCount: 0,
          error502Count: 0,
          upstreamErrorCount: 0,
          rangeComplete: false,
          events: [],
          adviceTitle: '缺少关联证据',
          adviceBody: '该演示目标仅有单项查询快照，无法对照访问日志和错误日志。',
          unavailableReason: '当前演示目标未提供访问与错误日志配对样本。',
        }
      }

      const events: DiagnosisEvent[] = [
        {
          id: 0,
          time: '16:39',
          kind: 'access',
          recordId: 7,
          title: 'GET /a',
          host: 'api.demo.test',
          badge: '502',
          tone: 'red',
          detailTitle: 'HTTP 502',
          evidenceNote: '同域错误晚了 12 分钟。缺少请求 ID，无法确认两条记录的关联。',
        },
        {
          id: 1,
          time: '26:39',
          kind: 'access',
          recordId: 4,
          title: 'GET /login',
          host: '已脱敏',
          badge: '502',
          tone: 'red',
          detailTitle: 'HTTP 502',
          evidenceNote: '请求主机已脱敏，无法按域名关联错误日志。',
        },
        {
          id: 2,
          time: '27:39',
          kind: 'access',
          recordId: 3,
          title: 'GET /d',
          host: 'api.demo.test',
          badge: '502',
          tone: 'red',
          detailTitle: 'HTTP 502',
          evidenceNote: '同域名的上游连接超时出现在 60 秒后。缺少请求 ID，无法确认两条记录属于同一次请求。',
        },
        {
          id: 3,
          time: '28:39',
          kind: 'error',
          recordId: 1,
          title: 'upstream dial timeout',
          host: 'api.demo.test',
          badge: '错误日志',
          tone: 'amber',
          detailTitle: '上游连接异常',
          evidenceNote: '同域名的 /d 请求早了 60 秒。时间接近，仍缺少逐条对应的证据。',
        },
        {
          id: 4,
          time: '30:39',
          kind: 'error',
          recordId: 0,
          title: 'upstream connection reset',
          host: 'web.demo.test',
          badge: '错误日志',
          tone: 'amber',
          detailTitle: '上游连接异常',
          evidenceNote: '当前样本中未发现该域名的 502 请求。',
        },
      ]

      return {
        serverId,
        dataMode: 'demo',
        accessCount: 8,
        error502Count: 3,
        upstreamErrorCount: 2,
        rangeComplete: false,
        events,
        adviceTitle: '优先核对上游连接',
        adviceBody: '检查对应时间的连接超时和重置记录。运行时快照显示进程运行中，服务状态查询被拒绝。现有证据不足以支持重启。',
      }
    },

    probeConnection(serverId): ConnectionProbeResult {
      return {
        serverId,
        dataMode: 'demo',
        ok: true,
        message: '模拟版本探测成功 · V1.7.1（未访问真实网络）。日志读取权限单独判定。',
      }
    },
  }
}

export function formatSnapshotClock(
  offset: string,
  timezone: 'cst' | 'utc',
  hourCst = SNAPSHOT_HOUR_CST,
  hourUtc = SNAPSHOT_HOUR_UTC,
): string {
  const hour = String(timezone === 'utc' ? hourUtc : hourCst).padStart(2, '0')
  return `${hour}:${offset}`
}

export function formatTimezoneLabel(timezone: 'cst' | 'utc'): string {
  return timezone === 'utc' ? 'UTC' : '北京时间'
}

export function formatWindowRange(minutes: TimeWindowMinutes, timezone: 'cst' | 'utc'): string {
  const endHour = timezone === 'utc' ? SNAPSHOT_HOUR_UTC : SNAPSHOT_HOUR_CST
  const startHour = minutes === 60 ? endHour - 1 : endHour
  const startMin = minutes === 30 ? '02' : minutes === 15 ? '17' : '32'
  return `${String(startHour).padStart(2, '0')}:${startMin} – ${String(endHour).padStart(2, '0')}:${SNAPSHOT_MINUTE} ${formatTimezoneLabel(timezone)}`
}
