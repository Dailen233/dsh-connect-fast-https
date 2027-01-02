/**
 * Page 4: 故障诊断 (Diagnosis) — deterministic structured evidence collector
 * combining authorized read-only service, runtime, config, site, cert, and logs
 * queries with explicit separation of facts, clues, gaps, and policy denials.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import {
  isAbortError,
  type AccessLogOutcome,
  type CertListData,
  type ConfigTestData,
  type DiagnosisBundle,
  type DiagnosisCheckKey as CheckKey,
  type DiagnosisFactItem as FactItem,
  type DiagnosisIssueItem as IssueItem,
  type DiagnosisTimelineItem as TimelineItem,
  type LogCoverageState,
  type LogKind,
  type LogQueryData,
  type LogRecord,
  type LogSince,
  type OperationResult,
  type RuntimeStatusData,
  type ServerObservation,
  type ServerSummary,
  type SiteListData,
  type ServiceStatusData,
  type StatusTone,
  type WorkbenchDataPort,
  type WorkbenchTimezone,
} from '../../contracts/workbench'
import {
  describeError,
  formatSinceLabel,
  formatTimestamp,
  formatTimezoneLabel,
  getRecordHost,
  getRecordText,
  getRecordTime,
  hasAnyLogTruncation,
  isAssociableHost,
  isPolicyOrPermissionError,
  parseTimestampMs,
} from '../utils/format'
import { Button, KeyValueList, SegmentedControl, SelectField } from '../components/Controls'
import { Icon } from '../components/Icons'
import { MetricStrip } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { EmptyState, InfoBanner, LoadingState } from '../components/StateFeedback'
import { HttpStatusBadge, StatusDot, Tag } from '../components/StatusTag'
import { STATUS_TONE_CLASS } from '../theme/tokens'

const NEAR_TIME_MS = 60_000

const CHECK_OPTIONS: readonly { key: CheckKey; label: string; defaultOn: boolean }[] = [
  { key: 'service', label: '服务状态', defaultOn: true },
  { key: 'runtime', label: '运行时快照', defaultOn: true },
  { key: 'config', label: '配置校验', defaultOn: true },
  { key: 'accessLogs', label: '访问日志 (5xx)', defaultOn: true },
  { key: 'errorLogs', label: '错误日志', defaultOn: true },
  { key: 'sites', label: '站点列表', defaultOn: false },
  { key: 'certs', label: '证书列表', defaultOn: false },
]

function labelForCheck(key: CheckKey): string {
  return CHECK_OPTIONS.find((c) => c.key === key)?.label ?? key
}

function buildClueNote(
  recordTime: string,
  host: string,
  counterpartLabel: string,
  counterpartRecords: readonly LogRecord[],
): string {
  if (!isAssociableHost(host)) {
    return '主机字段已脱敏或缺失，不能作为真实域名关联依据；缺少请求 ID，无法直接归因。'
  }
  const lower = host.trim().toLowerCase()
  const matches = counterpartRecords.filter((rec) => {
    const other = getRecordHost(rec)
    return isAssociableHost(other) && other.trim().toLowerCase() === lower
  })
  if (matches.length === 0) {
    return `当前${counterpartLabel}样本未见真实同域记录。`
  }

  const baseMs = parseTimestampMs(recordTime)
  let minDiffMs: number | null = null
  if (baseMs !== null) {
    for (const match of matches) {
      const otherMs = parseTimestampMs(getRecordTime(match))
      if (otherMs === null) continue
      const diff = Math.abs(baseMs - otherMs)
      if (minDiffMs === null || diff < minDiffMs) minDiffMs = diff
    }
  }

  if (minDiffMs !== null && minDiffMs <= NEAR_TIME_MS) {
    const secs = Math.round(minDiffMs / 1000)
    return `可能存在同域线索（${counterpartLabel}样本中有真实同域记录，观测时间差约 ${secs} 秒）；缺少请求 ID，仍无法直接归因。`
  }
  return `可能存在同域线索（${counterpartLabel}样本中有真实同域记录，未确认时间接近）；缺少请求 ID，无法直接归因。`
}

function collectLogWarnings(
  label: string,
  data: LogQueryData,
  extraWarning: string | undefined,
  addGap: (text: string) => void,
) {
  if (data.source_state === 'missing') {
    addGap(`${label}活动文件缺失（missing），无法据此判断是否存在异常记录。`)
  } else if (data.source_state === 'unknown') {
    addGap(`${label}源状态未知（unknown），不得将返回结果视作完整扫描或无故障。`)
  } else if (data.source_state === 'empty') {
    addGap(`${label}扫描范围内无匹配（empty），不代表完整时间窗口无异常。`)
  }
  if (!data.range_complete) {
    addGap(`${label} time range 不完整，轮转文件未纳入。`)
  }
  const truncFlags = [
    data.limit_truncated ? '条数上限 limit_truncated' : '',
    data.output_truncated ? '输出预算 output_truncated' : '',
    data.context_truncated ? '上下文预算 context_truncated' : '',
    data.scan_truncated ? '扫描上限 scan_truncated' : '',
    data.record_truncated ? '单行截断 record_truncated' : '',
    data.truncated &&
    !data.limit_truncated &&
    !data.output_truncated &&
    !data.context_truncated &&
    !data.scan_truncated &&
    !data.record_truncated
      ? '结果截断 truncated'
      : '',
  ].filter(Boolean)
  if (truncFlags.length > 0) {
    addGap(`${label}发生截断（${truncFlags.join('、')}），汇总数量仅为已返回样本下界。`)
  }
  for (const w of data.warnings ?? []) {
    if (typeof w === 'string' && w.trim().length > 0) addGap(`${label}告警：${w.trim()}`)
  }
  if (typeof extraWarning === 'string' && extraWarning.trim().length > 0) {
    for (const part of extraWarning.split(';')) {
      const text = part.trim()
      if (text) addGap(`${label}告警：${text}`)
    }
  }
}

export function DiagnosisPage({
  port,
  servers,
  serverId,
  onChangeServer,
  timezone,
  savedBundle = null,
  onSaveBundle,
  onOpenDetail,
  onOpenLogs,
  onRecordObservation,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  serverId: string
  onChangeServer: (serverId: string) => void
  timezone: WorkbenchTimezone
  savedBundle?: DiagnosisBundle | null
  onSaveBundle?: (bundle: DiagnosisBundle) => void
  onOpenDetail: (serverId: string) => void
  onOpenLogs: (serverId: string, kind: LogKind, since?: LogSince) => void
  onRecordObservation: (obs: ServerObservation) => void
}) {
  const [since, setSince] = useState<LogSince>(savedBundle?.since ?? '30m')
  const [selectedChecks, setSelectedChecks] = useState<ReadonlySet<CheckKey>>(
    () => new Set(CHECK_OPTIONS.filter((c) => c.defaultOn).map((c) => c.key)),
  )
  const [running, setRunning] = useState(false)
  const [cancelled, setCancelled] = useState(false)
  const [localBundle, setLocalBundle] = useState<DiagnosisBundle | null>(savedBundle)
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null)
  const [timelineFilter, setTimelineFilter] = useState<'all' | 'access' | 'error'>('all')

  const abortRef = useRef<AbortController | null>(null)
  const seqRef = useRef(0)

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const toggleCheck = (key: CheckKey) => {
    setSelectedChecks((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const runDiagnosis = useCallback(async () => {
    if (!serverId || selectedChecks.size === 0) return
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    const seq = ++seqRef.current

    setRunning(true)
    setCancelled(false)
    const keys = [...selectedChecks]

    const facts: FactItem[] = []
    const denials: IssueItem[] = []
    const failures: IssueItem[] = []
    const gaps: string[] = []
    const seenGaps = new Set<string>()
    const addGap = (text: string) => {
      if (!seenGaps.has(text)) {
        seenGaps.add(text)
        gaps.push(text)
      }
    }

    let accessData: LogQueryData | null = null
    let errorData: LogQueryData | null = null
    let accessOutcome: AccessLogOutcome = keys.includes('accessLogs') ? 'error' : 'unchecked'
    let serviceRunning: string | null = null
    let runtimeRunning = false
    let hasUnknownLogSource = false
    let hasRestrictedLogSource = false

    const recordIssue = (dimension: string, code: string, message: string) => {
      if (isPolicyOrPermissionError(code)) {
        denials.push({ dimension, code, message })
      } else {
        failures.push({ dimension, code, message })
      }
    }

    const safeCall = async <T,>(
      key: CheckKey,
      fn: () => Promise<OperationResult<T>>,
    ): Promise<OperationResult<T> | null> => {
      try {
        return await fn()
      } catch (error) {
        if (isAbortError(error, controller.signal)) return null
        const dimension = labelForCheck(key)
        const message = error instanceof Error ? error.message : '请求异常'
        failures.push({ dimension, code: 'CONNECTION_FAILED', message })
        addGap(`${dimension}查询失败（CONNECTION_FAILED）：${message}`)
        return null
      }
    }

    const tasks: Promise<void>[] = []

    if (keys.includes('service')) {
      tasks.push(
        safeCall<ServiceStatusData>('service', () =>
          port.getServiceStatus(serverId, controller.signal),
        ).then((res) => {
          if (!res) return
          if (!res.success || !res.data) {
            const code = res.error?.code || 'ERROR'
            recordIssue('服务状态', code, res.error?.message || '')
            if (!isPolicyOrPermissionError(code)) {
              addGap(`服务状态查询失败（${code}）：无法确认服务进程状态。`)
            }
            return
          }
          const st =
            typeof res.data.status === 'string'
              ? res.data.status
              : res.data.running
                ? 'running'
                : 'unknown'
          serviceRunning = st
          facts.push({
            label: '服务状态',
            value: `${st}${res.data.stale_pid ? ' (stale_pid=true)' : ''}`,
            tone: st === 'running' ? 'green' : st === 'stopped' ? 'amber' : 'dim',
          })
          if (st === 'unknown') {
            addGap('service status 返回 unknown（在官方 V1.7.1 跨 UID 场景下可能受 EPERM 误判影响）。')
          }
        }),
      )
    }

    if (keys.includes('runtime')) {
      tasks.push(
        safeCall<RuntimeStatusData>('runtime', () =>
          port.getRuntimeStatus(serverId, controller.signal),
        ).then((res) => {
          if (!res) return
          if (!res.success || !res.data) {
            const code = res.error?.code || 'ERROR'
            recordIssue('运行时快照', code, res.error?.message || '')
            if (!isPolicyOrPermissionError(code)) {
              addGap(`运行时快照不可达（${code}）：可能处于停机态或接口不可访问。`)
            }
            return
          }
          const st =
            typeof res.data.state === 'string' && res.data.state
              ? res.data.state
              : typeof res.data.status === 'string' && res.data.status
                ? res.data.status
                : res.data.running
                  ? 'running'
                  : 'unknown'
          const reqTotal = res.data.requests?.total ?? res.data.req_total
          runtimeRunning = st === 'running' || res.data.running === true
          facts.push({
            label: '运行时快照',
            value: `${st}${typeof res.data.pid === 'number' ? ` · PID ${res.data.pid}` : ''}${typeof reqTotal === 'number' ? ` · req_total=${reqTotal}` : ''}`,
            tone: runtimeRunning ? 'green' : 'amber',
          })
        }),
      )
    }

    if (keys.includes('config')) {
      tasks.push(
        safeCall<ConfigTestData>('config', () =>
          port.getConfigTest(serverId, controller.signal),
        ).then((res) => {
          if (!res) return
          if (!res.success || !res.data) {
            const code = res.error?.code || 'ERROR'
            const msg = res.error?.message || ''
            if (code === 'CONFIG_INVALID') {
              facts.push({
                label: '配置校验',
                value: '校验未通过 (CONFIG_INVALID)',
                tone: 'amber',
              })
            } else {
              recordIssue('配置校验', code, msg)
              addGap(`配置校验无法执行（${code}）：不代表配置文件本身未通过校验。`)
            }
            return
          }
          const valid = res.data.valid === true
          facts.push({
            label: '配置校验',
            value: valid ? '通过 (valid=true)' : '校验未通过 (valid=false)',
            tone: valid ? 'green' : 'amber',
          })
        }),
      )
    }

    if (keys.includes('sites')) {
      tasks.push(
        safeCall<SiteListData>('sites', () => port.getSiteList(serverId, controller.signal)).then(
          (res) => {
            if (!res) return
            if (!res.success || !res.data) {
              const code = res.error?.code || 'ERROR'
              recordIssue('站点列表', code, res.error?.message || '')
              if (!isPolicyOrPermissionError(code)) {
                addGap(`站点列表查询失败（${code}）：不能假定站点数量为 0。`)
              }
              return
            }
            const sites = Array.isArray(res.data.sites) ? res.data.sites : []
            facts.push({
              label: '站点列表',
              value: `${sites.length} 个站点`,
              tone: sites.length > 0 ? 'green' : 'dim',
            })
          },
        ),
      )
    }

    if (keys.includes('certs')) {
      tasks.push(
        safeCall<CertListData>('certs', () => port.getCertList(serverId, controller.signal)).then(
          (res) => {
            if (!res) return
            if (!res.success || !res.data) {
              const code = res.error?.code || 'ERROR'
              recordIssue('证书列表', code, res.error?.message || '')
              if (!isPolicyOrPermissionError(code)) {
                addGap(`证书列表查询失败（${code}）：不能假定证书数量为 0。`)
              }
              return
            }
            const certs = Array.isArray(res.data.certs)
              ? res.data.certs
              : Array.isArray(res.data.certificates)
                ? res.data.certificates
                : []
            facts.push({
              label: '证书列表',
              value: `${certs.length} 张证书`,
              tone: certs.length > 0 ? 'green' : 'dim',
            })
          },
        ),
      )
    }

    if (keys.includes('accessLogs')) {
      tasks.push(
        safeCall<LogQueryData>('accessLogs', () =>
          port.queryLogs(
            { server: serverId, action: 'access', since, limit: 50, status: '5xx' },
            controller.signal,
          ),
        ).then((res) => {
          if (!res) {
            accessOutcome = 'error'
            return
          }
          if (!res.success || !res.data) {
            const code = res.error?.code || 'ERROR'
            recordIssue('访问日志 (5xx)', code, res.error?.message || '')
            accessOutcome = isPolicyOrPermissionError(code) ? 'denied' : 'error'
            addGap(
              isPolicyOrPermissionError(code)
                ? `访问日志 (5xx) 被拒绝（${code}）：无法确认 502/5xx 数量。`
                : `访问日志 (5xx) 查询失败（${code}）：无法确认 502/5xx 数量。`,
            )
            return
          }
          accessData = res.data
          if (res.data.source_state === 'scanned' && res.data.records.length === 0) {
            const isTruncated = hasAnyLogTruncation(res.data)
            hasRestrictedLogSource = true
            accessOutcome = isTruncated ? 'truncated_empty' : 'anomalous_empty'
            facts.push({
              label: '访问日志 (5xx)',
              value: isTruncated
                ? '结果已截断，当前没有可展示的记录 (source_state=scanned)'
                : '结果状态异常 / 证据不足 (source_state=scanned, 0 条)',
              tone: 'amber',
            })
            addGap(
              isTruncated
                ? '访问日志 (5xx) 已扫描命中但全部记录被截断裁剪，不能据此判断原始 502/5xx 数量为零。'
                : '访问日志 (5xx) 返回 source_state=scanned 且 0 条记录但无截断证据，不得降级为 empty 或判定 502 数为零。',
            )
          } else {
            accessOutcome = res.data.source_state
            if (res.data.source_state === 'unknown') hasUnknownLogSource = true
            facts.push({
              label: '访问日志 (5xx)',
              value: `${res.data.records.length} 条 · source_state=${res.data.source_state}`,
              tone:
                res.data.source_state === 'missing' || res.data.source_state === 'unknown'
                  ? 'amber'
                  : res.data.records.length > 0
                    ? 'amber'
                    : 'dim',
            })
          }
          collectLogWarnings('访问日志', res.data, res.warning, addGap)
        }),
      )
    }

    if (keys.includes('errorLogs')) {
      tasks.push(
        safeCall<LogQueryData>('errorLogs', () =>
          port.queryLogs(
            { server: serverId, action: 'error', since, limit: 50 },
            controller.signal,
          ),
        ).then((res) => {
          if (!res) return
          if (!res.success || !res.data) {
            const code = res.error?.code || 'ERROR'
            recordIssue('错误日志', code, res.error?.message || '')
            addGap(
              isPolicyOrPermissionError(code)
                ? `错误日志被拒绝（${code}）：无法确认上游错误记录。`
                : `错误日志查询失败（${code}）：无法确认上游错误记录。`,
            )
            return
          }
          errorData = res.data
          if (res.data.source_state === 'scanned' && res.data.records.length === 0) {
            const isTruncated = hasAnyLogTruncation(res.data)
            hasRestrictedLogSource = true
            facts.push({
              label: '错误日志',
              value: isTruncated
                ? '结果已截断，当前没有可展示的记录 (source_state=scanned)'
                : '结果状态异常 / 证据不足 (source_state=scanned, 0 条)',
              tone: 'amber',
            })
            addGap(
              isTruncated
                ? '错误日志已扫描命中但全部记录被截断裁剪，不能据此确认无上游错误。'
                : '错误日志返回 source_state=scanned 且 0 条记录但无截断证据，不得降级为 empty 或确认无上游错误。',
            )
          } else {
            if (res.data.source_state === 'unknown') hasUnknownLogSource = true
            facts.push({
              label: '错误日志',
              value: `${res.data.records.length} 条 · source_state=${res.data.source_state}`,
              tone:
                res.data.source_state === 'missing' || res.data.source_state === 'unknown'
                  ? 'amber'
                  : res.data.records.length > 0
                    ? 'amber'
                    : 'dim',
            })
          }
          collectLogWarnings('错误日志', res.data, res.warning, addGap)
        }),
      )
    }

    await Promise.allSettled(tasks)
    if (seq !== seqRef.current) return
    if (controller.signal.aborted) {
      setRunning(false)
      setCancelled(true)
      onRecordObservation({
        serverId,
        source: 'diagnosis',
        label: '故障诊断',
        status: 'cancelled',
        tone: 'dim',
        summary: '诊断已取消',
        observedAt: new Date().toISOString(),
      })
      return
    }

    // Cross-dimension evidence checks.
    if (runtimeRunning && serviceRunning === 'unknown') {
      addGap('运行时快照显示运行中，但服务状态返回 unknown；请勿仅据此执行重启。')
    }
    const unchecked = CHECK_OPTIONS.filter((c) => !keys.includes(c.key)).map((c) => c.label)
    if (unchecked.length > 0) {
      addGap(`以下维度本次未勾选查询：${unchecked.join('、')}。`)
    }

    // Strict log coverage calculation based on EVERY checked log dimension.
    const checkedLogDimensions: Array<LogQueryData | null> = []
    if (keys.includes('accessLogs')) checkedLogDimensions.push(accessData)
    if (keys.includes('errorLogs')) checkedLogDimensions.push(errorData)

    let logCoverage: LogCoverageState = 'unchecked'
    if (checkedLogDimensions.length > 0) {
      const okDims = checkedLogDimensions.filter((d): d is LogQueryData => d !== null)
      if (okDims.length === 0) {
        logCoverage = 'unavailable'
      } else if (
        okDims.length === checkedLogDimensions.length &&
        okDims.every(
          (d) =>
            (d.source_state === 'scanned' || d.source_state === 'empty') &&
            !(d.source_state === 'scanned' && d.records.length === 0) &&
            d.range_complete === true &&
            !hasAnyLogTruncation(d),
        )
      ) {
        logCoverage = 'complete'
      } else {
        logCoverage = 'incomplete'
      }
    }

    const timeline: TimelineItem[] = []
    const accessRecords = (accessData as LogQueryData | null)?.records ?? []
    const errorRecords = (errorData as LogQueryData | null)?.records ?? []

    for (let i = 0; i < accessRecords.length; i++) {
      const r = accessRecords[i]!
      const host = getRecordHost(r)
      const time = getRecordTime(r)
      timeline.push({
        id: `access-${i}`,
        time,
        kind: 'access',
        title: `${typeof r.method === 'string' ? r.method : 'HTTP'} ${getRecordText(r, 'access')}`,
        host,
        badge: String(r.status ?? '5xx'),
        tone: r.status === 502 ? 'red' : 'amber',
        clueNote: buildClueNote(time, host, '错误日志', errorRecords),
      })
    }

    for (let i = 0; i < errorRecords.length; i++) {
      const r = errorRecords[i]!
      const host = getRecordHost(r)
      const time = getRecordTime(r)
      timeline.push({
        id: `error-${i}`,
        time,
        kind: 'error',
        title: getRecordText(r, 'error'),
        host,
        badge: '错误日志',
        tone: 'amber',
        clueNote: buildClueNote(time, host, '5xx 访问日志', accessRecords),
      })
    }

    timeline.sort((a, b) => a.time.localeCompare(b.time))

    const finalAccessOutcome = accessOutcome as AccessLogOutcome
    const canCount502 = finalAccessOutcome === 'scanned' || finalAccessOutcome === 'empty'
    const error502Count = canCount502
      ? accessRecords.filter((r) => r.status === 502).length
      : null

    const completedAt = new Date().toISOString()
    const nextBundle: DiagnosisBundle = {
      serverId,
      since,
      completedAt,
      checkedKeys: keys,
      facts,
      denials,
      failures,
      gaps,
      timeline,
      accessLogOutcome: finalAccessOutcome,
      error502Count,
      upstreamErrorCount: errorData ? errorRecords.length : null,
      logCoverage,
    }
    setLocalBundle(nextBundle)
    onSaveBundle?.(nextBundle)
    setSelectedEventId(timeline[0]?.id ?? null)
    setTimelineFilter('all')
    setRunning(false)

    const issueTotal = denials.length + failures.length
    const firstIssueCode = denials[0]?.code ?? failures[0]?.code
    const obsStatus: ServerObservation['status'] =
      facts.length === 0 && issueTotal > 0
        ? 'error'
        : issueTotal > 0 || hasUnknownLogSource || hasRestrictedLogSource
          ? 'partial'
          : 'ok'
    const obsTone: StatusTone =
      obsStatus === 'error'
        ? 'red'
        : obsStatus === 'partial' || gaps.length > 0
          ? 'amber'
          : 'green'

    onRecordObservation({
      serverId,
      source: 'diagnosis',
      label: '故障诊断',
      status: obsStatus,
      tone: obsTone,
      summary: `事实 ${facts.length} · 拒绝 ${denials.length} · 失败 ${failures.length} · 缺口 ${gaps.length}`,
      ...(obsStatus === 'error' && firstIssueCode ? { errorCode: firstIssueCode } : {}),
      observedAt: completedAt,
    })
  }, [onRecordObservation, port, selectedChecks, serverId, since])

  const cancelDiagnosis = useCallback(() => {
    abortRef.current?.abort()
    seqRef.current++
    setRunning(false)
    setCancelled(true)
    onRecordObservation({
      serverId,
      source: 'diagnosis',
      label: '故障诊断',
      status: 'cancelled',
      tone: 'dim',
      summary: '诊断已取消',
      observedAt: new Date().toISOString(),
    })
  }, [onRecordObservation, serverId])

  const activeBundle =
    localBundle && localBundle.serverId === serverId
      ? localBundle
      : savedBundle && savedBundle.serverId === serverId
        ? savedBundle
        : null
  const visibleTimeline = activeBundle
    ? activeBundle.timeline.filter((item) => timelineFilter === 'all' || item.kind === timelineFilter)
    : []
  const selectedEvent =
    visibleTimeline.find((item) => item.id === selectedEventId) ??
    visibleTimeline[0] ??
    null

  const error502Metric = (() => {
    if (!activeBundle) return { value: '—', unit: undefined, tone: 'dim' as StatusTone }
    switch (activeBundle.accessLogOutcome) {
      case 'unchecked':
        return { value: '未查询', unit: undefined, tone: 'dim' as StatusTone }
      case 'denied':
        return { value: '权限/策略拒绝', unit: undefined, tone: 'amber' as StatusTone }
      case 'error':
        return { value: '查询失败', unit: undefined, tone: 'red' as StatusTone }
      case 'missing':
        return { value: '日志缺失', unit: undefined, tone: 'amber' as StatusTone }
      case 'unknown':
        return { value: '状态未知', unit: undefined, tone: 'amber' as StatusTone }
      case 'truncated_empty':
        return { value: '结果已截断', unit: undefined, tone: 'amber' as StatusTone }
      case 'anomalous_empty':
        return { value: '样本不足', unit: undefined, tone: 'amber' as StatusTone }
      case 'scanned':
      case 'empty': {
        const count = activeBundle.error502Count ?? 0
        return {
          value: count,
          unit: '条',
          tone: (count > 0 ? 'red' : 'dim') as StatusTone,
        }
      }
    }
  })()

  const coverageMetric = (() => {
    if (!activeBundle) return { value: '—', tone: 'dim' as StatusTone }
    switch (activeBundle.logCoverage) {
      case 'unchecked':
        return { value: '未查询', tone: 'dim' as StatusTone }
      case 'unavailable':
        return { value: '无法确认', tone: 'red' as StatusTone }
      case 'incomplete':
        return { value: '不完整', tone: 'amber' as StatusTone }
      case 'complete':
        return { value: '完整', tone: 'green' as StatusTone }
    }
  })()

  return (
    <>
      <PageHeader
        title="故障诊断"
        context={
          <SelectField
            label="目标服务器"
            plain
            value={serverId}
            onChange={(val) => {
              abortRef.current?.abort()
              onChangeServer(val)
              setRunning(false)
              setCancelled(false)
            }}
            options={servers.map((s) => ({ value: s.id, label: s.id }))}
          />
        }
        actions={
          <>
            {running ? (
              <Button icon="stop" onClick={cancelDiagnosis}>
                取消诊断
              </Button>
            ) : (
              <Button
                variant="primary"
                icon="pulse"
                disabled={!serverId || selectedChecks.size === 0}
                onClick={() => void runDiagnosis()}
              >
                开始诊断
              </Button>
            )}
            <Button icon="servers" disabled={!serverId} onClick={() => onOpenDetail(serverId)}>
              服务器详情
            </Button>
            <Button
              icon="log"
              disabled={!serverId}
              onClick={() => onOpenLogs(serverId, 'access', since)}
            >
              日志中心
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        {port.dataMode === 'demo' ? (
          <InfoBanner tone="blue">当前为演示模式，诊断结果不代表真实服务器。</InfoBanner>
        ) : null}

        <section className="fh-wb-panel fh-wb-box">
          <div className="fh-wb-row" style={{ gap: 12 }}>
            <h2>诊断范围</h2>
            <div className="fh-wb-right fh-wb-flex">
              <Icon name="clock" />
              <SelectField<LogSince>
                label="日志时间范围"
                value={since}
                onChange={(val) => setSince(val as LogSince)}
                options={[
                  { value: '15m', label: '近 15 分钟' },
                  { value: '30m', label: '近 30 分钟' },
                  { value: '1h', label: '近 1 小时' },
                  { value: '6h', label: '近 6 小时' },
                  { value: '24h', label: '近 24 小时' },
                ]}
              />
            </div>
          </div>
          <div className="fh-wb-chip-row" style={{ marginTop: 12 }}>
            {CHECK_OPTIONS.map((opt) => {
              const checked = selectedChecks.has(opt.key)
              return (
                <label
                  key={opt.key}
                  className="fh-wb-check-pill"
                  data-checked={checked ? 'true' : undefined}
                >
                  <input
                    type="checkbox"
                    className="fh-wb-checkbox"
                    checked={checked}
                    onChange={() => toggleCheck(opt.key)}
                  />
                  <span>{opt.label}</span>
                </label>
              )
            })}
          </div>
        </section>

        {running ? (
          <section className="fh-wb-panel">
            <LoadingState
              label={`正在并发采集 ${serverId} 的 ${selectedChecks.size} 项只读诊断证据...`}
              onCancel={cancelDiagnosis}
            />
          </section>
        ) : cancelled ? (
          <section className="fh-wb-panel">
            <EmptyState
              icon="stop"
              title="诊断已取消"
              description="已中止等待未完成维度，点击“开始诊断”可重新采集。"
              action={<Button onClick={() => void runDiagnosis()}>重新诊断</Button>}
            />
          </section>
        ) : !activeBundle ? (
          <section className="fh-wb-panel">
            <EmptyState
              icon="pulse"
              title="确定性结构化证据诊断"
              description="勾选需要采集的只读维度并点击“开始诊断”。结果将严格区分已确认事实、权限/策略拒绝、通信/执行失败、相关性线索与证据缺口，不依赖模型且不伪造根因结论。"
              action={
                <Button
                  variant="primary"
                  icon="pulse"
                  disabled={!serverId || selectedChecks.size === 0}
                  onClick={() => void runDiagnosis()}
                >
                  开始诊断
                </Button>
              }
            />
          </section>
        ) : (
          <>
            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>诊断摘要</h2>
                <small>
                  完成于 {formatTimestamp(activeBundle.completedAt, timezone)}{' '}
                  {formatTimezoneLabel(timezone)}
                </small>
              </div>
              <MetricStrip
                items={[
                  {
                    icon: 'ok',
                    label: '已确认事实',
                    value: activeBundle.facts.length,
                    unit: '项',
                    tone: activeBundle.facts.length > 0 ? 'green' : 'dim',
                  },
                  {
                    icon: 'warn',
                    label: '502 请求 (样本)',
                    value: error502Metric.value,
                    unit: error502Metric.unit,
                    tone: error502Metric.tone,
                  },
                  {
                    icon: 'block',
                    label: '权限 / 策略拒绝',
                    value: activeBundle.denials.length,
                    unit: '项',
                    tone: activeBundle.denials.length > 0 ? 'amber' : 'dim',
                  },
                  {
                    icon: 'clock',
                    label: '日志时间覆盖',
                    value: coverageMetric.value,
                    tone: coverageMetric.tone,
                  },
                ]}
              />
            </section>

            <div className="fh-wb-split">
              <div className="fh-wb-stack">
                <section className="fh-wb-panel fh-wb-tier-facts">
                  <div className="fh-wb-bar">
                    <h2>关键发现</h2>
                    <Tag>{`已确认事实 ${activeBundle.facts.length}`}</Tag>
                    <small>事实、拒绝与执行失败分层呈现</small>
                  </div>
                  <div className="fh-wb-box">
                    {activeBundle.facts.length === 0 ? (
                      <p>本次没有成功返回的事实维度。</p>
                    ) : (
                      <KeyValueList
                        items={activeBundle.facts.map((fact) => ({
                          key: fact.label,
                          value: <StatusDot label={fact.value} tone={fact.tone} />,
                        }))}
                      />
                    )}
                  </div>
                </section>

                <section className="fh-wb-panel">
                  <div className="fh-wb-bar">
                    <h2>事件时间线</h2>
                    <div className="fh-wb-right fh-wb-flex" style={{ gap: 8 }}>
                      <SegmentedControl<'all' | 'access' | 'error'>
                        ariaLabel="时间线类型筛选"
                        value={timelineFilter}
                        onChange={setTimelineFilter}
                        options={[
                          { value: 'all', label: `全部 ${activeBundle.timeline.length}` },
                          { value: 'access', label: '访问 5xx' },
                          { value: 'error', label: '错误日志' },
                        ]}
                      />
                      <small>{formatSinceLabel(activeBundle.since)}</small>
                    </div>
                  </div>
                  {visibleTimeline.length === 0 ? (
                    <div className="fh-wb-box">
                      <p>当前筛选下无时间线事件。</p>
                    </div>
                  ) : (
                    <div>
                      {visibleTimeline.slice(0, 40).map((event) => {
                        const active = selectedEvent?.id === event.id
                        return (
                          <button
                            key={event.id}
                            type="button"
                            className="fh-wb-line-item"
                            data-active={active ? 'true' : undefined}
                            onClick={() => setSelectedEventId(event.id)}
                          >
                            <span>{formatTimestamp(event.time, timezone)}</span>
                            <i
                              className={`fh-wb-line-dot ${STATUS_TONE_CLASS[event.tone]}`}
                              aria-hidden="true"
                            />
                            <span className="fh-wb-line-main">
                              <b>{event.title}</b>
                              <small>{event.host}</small>
                            </span>
                            {event.kind === 'error' ? (
                              <StatusDot label={event.badge} tone={event.tone} />
                            ) : (
                              <HttpStatusBadge status={Number(event.badge) || 500} />
                            )}
                          </button>
                        )
                      })}
                    </div>
                  )}
                </section>
              </div>

              <div className="fh-wb-stack">
                {selectedEvent ? (
                  <section className="fh-wb-panel">
                    <div className="fh-wb-bar">
                      <h2>证据详情</h2>
                      <small>{selectedEvent.kind === 'error' ? '错误日志' : '访问日志'}</small>
                    </div>
                    <div className="fh-wb-box">
                      <KeyValueList
                        items={[
                          {
                            key: '时间',
                            value: `${formatTimestamp(selectedEvent.time, timezone, { includeDate: true })} ${formatTimezoneLabel(timezone)}`,
                          },
                          { key: '请求主机', value: selectedEvent.host },
                          { key: '观测内容', value: selectedEvent.title },
                        ]}
                      />
                      <div className="fh-wb-evidence">
                        <p>{selectedEvent.clueNote}</p>
                      </div>
                      <hr />
                      <Button
                        variant="link"
                        icon="log"
                        onClick={() => onOpenLogs(serverId, selectedEvent.kind, activeBundle.since)}
                      >
                        打开日志中心
                      </Button>
                    </div>
                  </section>
                ) : null}

                {activeBundle.denials.length > 0 ? (
                  <section className="fh-wb-panel fh-wb-tier-denied">
                    <div className="fh-wb-bar">
                      <h2>权限或执行策略拒绝</h2>
                    </div>
                    <div className="fh-wb-box">
                      <KeyValueList
                        items={activeBundle.denials.map((d) => ({
                          key: d.dimension,
                          value: (
                            <span className="fh-wb-code fh-wb-tone-red">
                              {describeError(d.code).title} · {d.code}
                            </span>
                          ),
                        }))}
                      />
                    </div>
                  </section>
                ) : null}

                {activeBundle.failures.length > 0 ? (
                  <section className="fh-wb-panel fh-wb-tier-failed">
                    <div className="fh-wb-bar">
                      <h2>查询失败（通信 / 执行异常）</h2>
                    </div>
                    <div className="fh-wb-box">
                      <KeyValueList
                        items={activeBundle.failures.map((f) => ({
                          key: f.dimension,
                          value: (
                            <span className="fh-wb-code fh-wb-tone-amber">
                              {describeError(f.code).title} · {f.code}
                            </span>
                          ),
                        }))}
                      />
                    </div>
                  </section>
                ) : null}

                <section className="fh-wb-panel">
                  <div className="fh-wb-bar">
                    <h2>未确认事项</h2>
                    <Tag>{`缺口 ${activeBundle.gaps.length}`}</Tag>
                  </div>
                  <div className="fh-wb-box">
                    {activeBundle.gaps.length === 0 ? (
                      <p>本次已勾选维度均已取得完整响应，仍建议结合业务上游日志确认根因。</p>
                    ) : (
                      <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.75, color: 'var(--fh-sub)' }}>
                        {activeBundle.gaps.map((gap, i) => (
                          <li key={i}>{gap}</li>
                        ))}
                      </ul>
                    )}
                    <hr />
                    <Tag icon="shield">确定性证据视图 · 未调用模型</Tag>
                  </div>
                </section>
              </div>
            </div>
          </>
        )}
      </div>
    </>
  )
}
