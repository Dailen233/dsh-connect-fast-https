/**
 * Page 3: 日志中心 (Logs Center) — live `fast_https_logs` (`access`/`error`) viewer.
 *
 * Strictly separates server-side query execution (triggered by explicit user
 * actions or navigation intent, protected by `AbortController` + request sequence)
 * from local sample filtering (search/status/host on returned records only).
 * Scope drawer and distribution charts strictly reuse the active snapshot.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  isAbortError,
  type LogKind,
  type LogQueryData,
  type LogQueryParams,
  type LogQuerySnapshot,
  type LogRecord,
  type LogSince,
  type RequestPhase,
  type ServerObservation,
  type ServerSummary,
  type WorkbenchDataPort,
  type WorkbenchPageId,
  type WorkbenchTimezone,
} from '../../contracts/workbench'
import type { LogsNavIntent } from '../hooks/useWorkbenchState'
import {
  describeError,
  formatBytes,
  formatSinceLabel,
  formatTimestamp,
  formatTimezoneLabel,
  getRecordBadgeValue,
  getRecordHost,
  getRecordText,
  getRecordTime,
  hasAnyLogTruncation,
  isHostRedacted,
} from '../utils/format'
import { Button, DetailList, SearchInput, SelectField } from '../components/Controls'
import { Icon } from '../components/Icons'
import { PageHeader } from '../components/PageHeader'
import {
  EmptyState,
  InfoBanner,
  LoadingState,
  ProblemPanel,
} from '../components/StateFeedback'
import { HttpStatusBadge, Tag } from '../components/StatusTag'
import { HTTP_STATUS_COLORS, STATUS_TONE_CLASS } from '../theme/tokens'

function derivePhaseFromSnapshot(snapshot: LogQuerySnapshot | null, cancelled?: boolean): RequestPhase {
  if (cancelled) return 'cancelled'
  if (!snapshot) return 'idle'
  if (!snapshot.result.success || !snapshot.result.data) {
    return snapshot.result.error?.code === 'ABORTED' ? 'cancelled' : 'error'
  }
  const data = snapshot.result.data
  if (data.source_state === 'missing') return 'empty'
  if (data.source_state === 'unknown') return data.records.length > 0 ? 'success' : 'empty'
  if (data.source_state === 'empty' || data.records.length === 0) return 'empty'
  return 'success'
}

export function LogsPage({
  port,
  servers,
  serverId,
  onChangeServer,
  logsIntent,
  onConsumeLogsIntent,
  activeLogSnapshot,
  timezone,
  previousPage,
  onBack,
  onOpenDetail,
  onOpenDiagnosis,
  onOpenScopeDrawer,
  onSnapshotChange,
  onRecordObservation,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  serverId: string
  onChangeServer: (serverId: string) => void
  logsIntent: LogsNavIntent | null
  onConsumeLogsIntent: (nonce: number) => void
  activeLogSnapshot: LogQuerySnapshot | null
  timezone: WorkbenchTimezone
  previousPage: WorkbenchPageId | null
  onBack: () => void
  onOpenDetail: (serverId: string) => void
  onOpenDiagnosis: (serverId: string) => void
  onOpenScopeDrawer: () => void
  onSnapshotChange: (snapshot: LogQuerySnapshot | null) => void
  onRecordObservation: (obs: ServerObservation) => void
}) {
  const initialSnapshot =
    !logsIntent && activeLogSnapshot && activeLogSnapshot.params.server === serverId
      ? activeLogSnapshot
      : null

  const [kind, setKind] = useState<LogKind>(
    logsIntent?.kind ?? initialSnapshot?.params.action ?? 'access',
  )
  const [since, setSince] = useState<LogSince>(
    logsIntent?.since ?? initialSnapshot?.params.since ?? '30m',
  )
  const [limit, setLimit] = useState<number>(
    logsIntent?.limit ?? initialSnapshot?.params.limit ?? 50,
  )
  const [serverDomain, setServerDomain] = useState<string>(initialSnapshot?.params.domain ?? '')
  const [serverStatus, setServerStatus] = useState<string>(initialSnapshot?.params.status ?? '')

  const [phase, setPhase] = useState<RequestPhase>(() => derivePhaseFromSnapshot(initialSnapshot))
  const [snapshot, setSnapshot] = useState<LogQuerySnapshot | null>(initialSnapshot)

  // Local filters act strictly on returned records (zero extra RPC calls).
  const [localStatus, setLocalStatus] = useState<string>('')
  const [localHost, setLocalHost] = useState<string>('')
  const [localSearch, setLocalSearch] = useState<string>('')
  const [asc, setAsc] = useState<boolean>(false)
  const [selectedIndex, setSelectedIndex] = useState<number>(0)

  const abortRef = useRef<AbortController | null>(null)
  const seqRef = useRef(0)
  const consumedNonceRef = useRef<number>(0)

  const resetLocalFilters = useCallback(() => {
    setLocalStatus('')
    setLocalHost('')
    setLocalSearch('')
    setAsc(false)
    setSelectedIndex(0)
  }, [])

  const runQuery = useCallback(
    async (params: LogQueryParams) => {
      if (!params.server) return
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      const seq = ++seqRef.current

      setPhase('loading')
      resetLocalFilters()

      try {
        const result = await port.queryLogs(params, controller.signal)
        if (controller.signal.aborted || seq !== seqRef.current) return

        const nextSnapshot: LogQuerySnapshot = { params, result }
        setSnapshot(nextSnapshot)
        onSnapshotChange(nextSnapshot)

        if (!result.success || !result.data) {
          const code = result.error?.code || 'ERROR'
          const desc = describeError(code)
          setPhase(code === 'ABORTED' ? 'cancelled' : 'error')
          if (code !== 'ABORTED') {
            onRecordObservation({
              serverId: params.server,
              source: 'logs',
              label: params.action === 'error' ? '错误日志' : '访问日志',
              status: 'error',
              tone: desc.tone,
              summary: code,
              errorCode: code,
              observedAt: result.observedAt,
              logKind: params.action,
            })
          }
          return
        }

        const data = result.data
        if (data.source_state === 'missing') {
          setPhase('empty')
          onRecordObservation({
            serverId: params.server,
            source: 'logs',
            label: params.action === 'error' ? '错误日志' : '访问日志',
            status: 'missing',
            tone: 'amber',
            summary: 'missing · 活动日志缺失',
            observedAt: result.observedAt,
            logKind: params.action,
          })
        } else if (data.source_state === 'unknown') {
          setPhase(data.records.length > 0 ? 'success' : 'empty')
          const flags = [
            data.limit_truncated ? '条数截断' : '',
            data.output_truncated || data.context_truncated ? '输出截断' : '',
            data.scan_truncated ? '扫描截断' : '',
            data.record_truncated ? '单行截断' : '',
            !data.range_complete ? '时间覆盖不完整' : '',
          ].filter(Boolean)
          onRecordObservation({
            serverId: params.server,
            source: 'logs',
            label: params.action === 'error' ? '错误日志' : '访问日志',
            status: 'unknown',
            tone: 'amber',
            summary: `unknown · ${data.records.length} 条${flags.length > 0 ? ` · ${flags.join(' / ')}` : ''}`,
            observedAt: result.observedAt,
            logKind: params.action,
          })
        } else if (data.source_state === 'empty') {
          setPhase('empty')
          onRecordObservation({
            serverId: params.server,
            source: 'logs',
            label: params.action === 'error' ? '错误日志' : '访问日志',
            status: 'empty',
            tone: 'dim',
            summary: 'empty · 0 条匹配',
            observedAt: result.observedAt,
            logKind: params.action,
          })
        } else if (data.source_state === 'scanned' && data.records.length === 0) {
          const isTruncated = hasAnyLogTruncation(data)
          setPhase('empty')
          onRecordObservation({
            serverId: params.server,
            source: 'logs',
            label: params.action === 'error' ? '错误日志' : '访问日志',
            status: 'restricted',
            tone: 'amber',
            summary: isTruncated ? '结果已截断 · 无可展示记录' : '结果状态异常 / 证据不足',
            observedAt: result.observedAt,
            logKind: params.action,
          })
        } else {
          setPhase('success')
          const flags = [
            data.limit_truncated ? '条数截断' : '',
            data.output_truncated || data.context_truncated ? '输出截断' : '',
            data.scan_truncated ? '扫描截断' : '',
            data.record_truncated ? '单行截断' : '',
            !data.range_complete ? '时间覆盖不完整' : '',
          ].filter(Boolean)
          onRecordObservation({
            serverId: params.server,
            source: 'logs',
            label: params.action === 'error' ? '错误日志' : '访问日志',
            status: 'ok',
            tone: 'green',
            summary: `${data.records.length} 条${flags.length > 0 ? ` · ${flags.join(' / ')}` : ''}`,
            observedAt: result.observedAt,
            logKind: params.action,
          })
        }
      } catch (error) {
        if (controller.signal.aborted || seq !== seqRef.current) return
        if (isAbortError(error, controller.signal)) {
          setPhase('cancelled')
          return
        }
        const message = error instanceof Error ? error.message : '日志查询失败'
        const fallbackSnapshot: LogQuerySnapshot = {
          params,
          result: {
            success: false,
            serverId: params.server,
            data: null,
            error: { code: 'CONNECTION_FAILED', message },
            untrusted: true,
            observedAt: new Date().toISOString(),
          },
        }
        setSnapshot(fallbackSnapshot)
        onSnapshotChange(fallbackSnapshot)
        setPhase('error')
      }
    },
    [onRecordObservation, onSnapshotChange, port, resetLocalFilters],
  )

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  // Handle one-shot navigation intents (snapshot reuse from Patrol or explicit query from Overview/Diagnosis).
  useEffect(() => {
    if (!logsIntent || logsIntent.nonce === consumedNonceRef.current) return
    consumedNonceRef.current = logsIntent.nonce
    onConsumeLogsIntent(logsIntent.nonce)
    abortRef.current?.abort()
    seqRef.current++
    resetLocalFilters()

    setKind(logsIntent.kind)
    setSince(logsIntent.since)
    if (logsIntent.limit !== undefined) setLimit(logsIntent.limit)
    setServerDomain(logsIntent.snapshot?.params.domain ?? '')
    setServerStatus(logsIntent.snapshot?.params.status ?? '')

    if (logsIntent.mode === 'snapshot') {
      const snap = logsIntent.snapshot ?? null
      setSnapshot(snap)
      onSnapshotChange(snap)
      setPhase(derivePhaseFromSnapshot(snap, logsIntent.cancelled))
      return
    }

    void runQuery({
      server: logsIntent.serverId,
      action: logsIntent.kind,
      since: logsIntent.since,
      limit: logsIntent.limit ?? limit,
    })
  }, [limit, logsIntent, onConsumeLogsIntent, onSnapshotChange, resetLocalFilters, runQuery])

  const cancelQuery = useCallback(() => {
    abortRef.current?.abort()
    setPhase('cancelled')
  }, [])

  const triggerQuery = (overrides?: Partial<LogQueryParams>) => {
    const nextAction = overrides?.action ?? kind
    const nextServer = overrides?.server ?? serverId
    const nextSince = overrides?.since ?? since
    const nextLimit = overrides?.limit ?? limit
    const nextDomain = overrides?.domain !== undefined ? overrides.domain : serverDomain
    const nextStatus =
      nextAction === 'error'
        ? ''
        : overrides?.status !== undefined
          ? overrides.status
          : serverStatus
    void runQuery({
      server: nextServer,
      action: nextAction,
      since: nextSince,
      limit: nextLimit,
      ...(nextDomain.trim() ? { domain: nextDomain.trim() } : {}),
      ...(nextAction === 'access' && nextStatus.trim() ? { status: nextStatus.trim() } : {}),
    })
  }

  // Only show data matching the currently selected server to prevent cross-target bleed.
  const activeSnapshot = snapshot && snapshot.params.server === serverId ? snapshot : null
  const activeData: LogQueryData | null =
    activeSnapshot?.result.success ? activeSnapshot.result.data : null
  const records: LogRecord[] = activeData?.records ?? []

  const hostOptions = useMemo(() => {
    const hosts = Array.from(new Set(records.map((r) => getRecordHost(r).toLowerCase()))).filter(
      (h) => h !== '—',
    )
    return [{ value: '', label: '全部主机' }, ...hosts.map((h) => ({ value: h, label: h }))]
  }, [records])

  const indexedFiltered = useMemo(() => {
    const q = localSearch.trim().toLowerCase()
    const list = records
      .map((record, rawIdx) => ({ record, rawIdx }))
      .filter(({ record }) => {
        const host = getRecordHost(record).toLowerCase()
        if (localHost && host !== localHost) return false
        if (localStatus) {
          const val = record.status
          if (localStatus === '5xx') {
            if (typeof val !== 'number' || val < 500) return false
          } else if (String(val) !== localStatus) {
            return false
          }
        }
        if (q) {
          const text = getRecordText(record, activeData?.action ?? kind).toLowerCase()
          if (!text.includes(q)) return false
        }
        return true
      })
    return asc ? [...list].reverse() : list
  }, [activeData?.action, asc, kind, localHost, localSearch, localStatus, records])

  const selectedEntry =
    indexedFiltered.find((item) => item.rawIdx === selectedIndex) ?? indexedFiltered[0]

  const distribution = useMemo(() => {
    if (!activeData || activeData.action !== 'access') return []
    const buckets: Record<string, number> = {}
    for (const r of records) {
      const key = String(r.status ?? '')
      if (!key) continue
      buckets[key] = (buckets[key] ?? 0) + 1
    }
    return Object.entries(buckets)
      .map(([code, count]) => ({
        code,
        count,
        color:
          HTTP_STATUS_COLORS[code] ??
          (code.startsWith('2')
            ? '#299e7c'
            : code.startsWith('4')
              ? '#e8a23a'
              : code.startsWith('5')
                ? '#e5625b'
                : '#7c8ba1'),
      }))
      .sort((a, b) => a.code.localeCompare(b.code))
  }, [activeData, records])

  const backLabel =
    previousPage === 'overview'
      ? '返回服务器总览'
      : previousPage === 'patrol'
        ? '返回多机巡检'
        : previousPage === 'diagnosis'
          ? '返回故障诊断'
          : previousPage === 'detail'
            ? '返回服务器详情'
            : undefined

  return (
    <>
      <PageHeader
        title="日志中心"
        backLabel={backLabel}
        onBack={backLabel ? onBack : undefined}
        context={
          <>
            <Icon name="servers" />
            <SelectField
              label="当前服务器"
              plain
              value={serverId}
              onChange={(val) => {
                abortRef.current?.abort()
                onChangeServer(val)
                setPhase('idle')
                setSnapshot(null)
                resetLocalFilters()
                onSnapshotChange(null)
              }}
              options={servers.map((s) => ({ value: s.id, label: s.id }))}
            />
          </>
        }
        actions={
          <>
            {phase === 'loading' ? (
              <Button icon="stop" onClick={cancelQuery}>
                取消查询
              </Button>
            ) : (
              <Button
                variant="primary"
                icon="search"
                disabled={!serverId}
                onClick={() => triggerQuery()}
              >
                查询日志
              </Button>
            )}
            <Button icon="pulse" disabled={!serverId} onClick={() => onOpenDiagnosis(serverId)}>
              故障诊断
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        {port.dataMode === 'demo' ? (
          <InfoBanner tone="blue">当前为演示模式，不访问真实服务器。</InfoBanner>
        ) : null}

        <section className="fh-wb-panel">
          <div className="fh-wb-tabrow">
            <button
              type="button"
              className="fh-wb-tab"
              data-active={kind === 'access' ? 'true' : undefined}
              onClick={() => {
                setKind('access')
                if (serverId) triggerQuery({ action: 'access' })
              }}
            >
              <span>访问日志</span>
              {activeData?.action === 'access' ? (
                <span className="fh-wb-counter">{activeData.records.length}</span>
              ) : null}
            </button>
            <button
              type="button"
              className="fh-wb-tab"
              data-active={kind === 'error' ? 'true' : undefined}
              onClick={() => {
                setKind('error')
                setServerStatus('')
                if (serverId) triggerQuery({ action: 'error', status: '' })
              }}
            >
              <span>错误日志</span>
              {activeData?.action === 'error' ? (
                <span className="fh-wb-counter">{activeData.records.length}</span>
              ) : null}
            </button>

            <div className="fh-wb-right fh-wb-flex" style={{ flexWrap: 'wrap', padding: '8px 0' }}>
              <SelectField<LogSince>
                label="时间范围"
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
              <SelectField<number>
                label="条数上限"
                value={limit}
                onChange={(val) => setLimit(Number(val))}
                options={[
                  { value: 20, label: 'limit 20' },
                  { value: 50, label: 'limit 50' },
                  { value: 100, label: 'limit 100' },
                  { value: 200, label: 'limit 200' },
                ]}
              />
              <input
                type="text"
                className="fh-wb-select"
                style={{ width: 150, cursor: 'text' }}
                aria-label="服务端域名过滤"
                placeholder="域名过滤（可选）"
                value={serverDomain}
                onChange={(e) => setServerDomain(e.target.value)}
              />
              {kind === 'access' ? (
                <SelectField
                  label="服务端状态码过滤"
                  value={serverStatus}
                  onChange={setServerStatus}
                  options={[
                    { value: '', label: '全部状态' },
                    { value: '5xx', label: '5xx' },
                    { value: '4xx', label: '4xx' },
                    { value: '2xx', label: '2xx' },
                    { value: '502', label: '502' },
                    { value: '500', label: '500' },
                    { value: '503', label: '503' },
                  ]}
                />
              ) : null}
            </div>
          </div>

          {phase === 'idle' ? (
            <EmptyState
              icon="log"
              title="选择参数后发起只读日志查询"
              description={`目标：${serverId || '未选择'} · ${kind === 'error' ? '错误日志' : '访问日志'} · ${formatSinceLabel(since)} · 上限 ${limit} 条。工作台不会在重渲染或切换主题时自动发起 SSH 请求。`}
              action={
                <Button variant="primary" icon="search" disabled={!serverId} onClick={() => triggerQuery()}>
                  查询日志
                </Button>
              }
            />
          ) : phase === 'loading' ? (
            <LoadingState
              label={`正在向 ${serverId} 查询 ${kind === 'error' ? '错误日志' : '访问日志'}...`}
              onCancel={cancelQuery}
            />
          ) : phase === 'cancelled' ? (
            <EmptyState
              icon="stop"
              title="查询已取消"
              description="已中止等待响应；可随时重新发起查询。"
              action={<Button onClick={() => triggerQuery()}>重新查询</Button>}
            />
          ) : phase === 'error' && activeSnapshot && !activeSnapshot.result.success ? (
            <ProblemPanel
              code={activeSnapshot.result.error?.code || 'ERROR'}
              message={activeSnapshot.result.error?.message}
              onRetry={() => triggerQuery()}
              onViewServer={() => onOpenDetail(serverId)}
            />
          ) : activeData && activeData.source_state === 'missing' ? (
            <EmptyState
              icon="warn"
              tone="amber"
              title="活动日志源缺失（missing）"
              description="目标服务器未找到可扫描的活动日志文件（scanned_bytes = 0）。无法根据此结果断言是否发生过故障。"
              action={
                <div className="fh-wb-row">
                  <Button onClick={onOpenScopeDrawer}>查询范围</Button>
                  <Button onClick={() => onOpenDetail(serverId)}>查看服务器</Button>
                </div>
              }
            />
          ) : activeData && activeData.source_state === 'unknown' && records.length === 0 ? (
            <>
              <EmptyState
                icon="warn"
                tone="amber"
                title="日志源状态未知（unknown）"
                description="本次返回未确认日志源状态（source_state = unknown）。0 条记录不得视作 empty（已扫描无匹配）或无故障，请核对查询范围或目标服务器状态。"
                action={
                  <div className="fh-wb-row">
                    <Button onClick={onOpenScopeDrawer}>查询范围</Button>
                    <Button onClick={() => onOpenDetail(serverId)}>查看服务器</Button>
                    <Button onClick={() => triggerQuery()}>重新查询</Button>
                  </div>
                }
              />
              <div className="fh-wb-boundary-row">
                <Tag icon="warn">source_state: unknown</Tag>
                <Tag>{`range_complete: ${String(activeData.range_complete)}`}</Tag>
                <Tag icon={activeData.limit_truncated ? 'warn' : undefined}>
                  {`limit_truncated: ${String(activeData.limit_truncated)}`}
                </Tag>
                <Tag icon={activeData.context_truncated ? 'warn' : undefined}>
                  {`context_truncated: ${String(activeData.context_truncated)}`}
                </Tag>
                <Button
                  variant="link"
                  mini
                  icon="info"
                  className={`fh-wb-right ${STATUS_TONE_CLASS.amber}`}
                  onClick={onOpenScopeDrawer}
                >
                  查询范围
                </Button>
              </div>
            </>
          ) : activeData && activeData.source_state === 'empty' ? (
            <EmptyState
              icon="search"
              title="扫描范围内无匹配记录（empty）"
              description={`已扫描活动日志文件${activeData.scanned_bytes !== undefined ? `（${formatBytes(activeData.scanned_bytes)}）` : ''}，但未命中当前筛选条件。零匹配仅代表当前扫描范围，不能证明没有发生过故障。`}
              action={
                <div className="fh-wb-row">
                  <Button onClick={onOpenScopeDrawer}>查询范围</Button>
                  <Button
                    onClick={() => {
                      setServerDomain('')
                      setServerStatus('')
                      triggerQuery({ domain: '', status: '' })
                    }}
                  >
                    放宽条件重查
                  </Button>
                </div>
              }
            />
          ) : activeData &&
            activeData.source_state === 'scanned' &&
            records.length === 0 &&
            hasAnyLogTruncation(activeData) ? (
            <>
              <EmptyState
                icon="warn"
                tone="amber"
                title="结果已截断，当前没有可展示的记录"
                description="已完成活动日志扫描并命中记录，但受输出预算或截断限制，当前没有可展示的记录。不能据此判断原始匹配数量为零；请缩小时间范围或补充域名/状态码过滤后重试。"
                action={
                  <div className="fh-wb-row">
                    <Button onClick={onOpenScopeDrawer}>查询范围</Button>
                    <Button onClick={() => onOpenDetail(serverId)}>查看服务器</Button>
                    <Button onClick={() => triggerQuery()}>重新查询</Button>
                  </div>
                }
              />
              <div className="fh-wb-boundary-row">
                <Tag>source_state: scanned</Tag>
                <Tag>{`range_complete: ${String(activeData.range_complete)}`}</Tag>
                <Tag icon={activeData.limit_truncated ? 'warn' : undefined}>
                  {`limit_truncated: ${String(activeData.limit_truncated)}`}
                </Tag>
                <Tag icon={activeData.context_truncated ? 'warn' : undefined}>
                  {`context_truncated: ${String(activeData.context_truncated)}`}
                </Tag>
                {activeData.output_truncated ? (
                  <Tag icon="warn">output_truncated: true</Tag>
                ) : null}
                {activeData.scan_truncated ? (
                  <Tag icon="warn">scan_truncated: true</Tag>
                ) : null}
                {activeData.record_truncated ? (
                  <Tag icon="warn">record_truncated: true</Tag>
                ) : null}
                <Button
                  variant="link"
                  mini
                  icon="info"
                  className={`fh-wb-right ${STATUS_TONE_CLASS.amber}`}
                  onClick={onOpenScopeDrawer}
                >
                  查询范围
                </Button>
              </div>
            </>
          ) : activeData && activeData.source_state === 'scanned' && records.length === 0 ? (
            <>
              <EmptyState
                icon="warn"
                tone="amber"
                title="日志结果状态异常或证据不足（scanned · 0 条）"
                description="响应标记 source_state = scanned 但未返回任何记录且缺少截断证据。不允许自动降级为 empty 或据此推断无故障，请核对查询范围或目标服务响应。"
                action={
                  <div className="fh-wb-row">
                    <Button onClick={onOpenScopeDrawer}>查询范围</Button>
                    <Button onClick={() => onOpenDetail(serverId)}>查看服务器</Button>
                    <Button onClick={() => triggerQuery()}>重新查询</Button>
                  </div>
                }
              />
              <div className="fh-wb-boundary-row">
                <Tag icon="warn">source_state: scanned</Tag>
                <Tag>{`range_complete: ${String(activeData.range_complete)}`}</Tag>
                <Tag>{`limit_truncated: ${String(activeData.limit_truncated)}`}</Tag>
                <Tag>{`context_truncated: ${String(activeData.context_truncated)}`}</Tag>
                <Button
                  variant="link"
                  mini
                  icon="info"
                  className={`fh-wb-right ${STATUS_TONE_CLASS.amber}`}
                  onClick={onOpenScopeDrawer}
                >
                  查询范围
                </Button>
              </div>
            </>
          ) : activeData ? (
            <>
              {activeData.source_state === 'unknown' ? (
                <div style={{ padding: '12px 16px 0' }}>
                  <InfoBanner tone="amber">
                    当前日志源状态为 <b>unknown</b>，已返回记录不能替代完整范围校验；请结合查询范围与目标状态核对。
                  </InfoBanner>
                </div>
              ) : null}
              <div className="fh-wb-summary-logs">
                <div className="fh-wb-metric">
                  <div className="fh-wb-metric-caption">
                    <Icon name="log" />
                    <span>{activeData.action === 'error' ? '错误记录' : '访问记录'}</span>
                  </div>
                  <div className="fh-wb-value">
                    {records.length}
                    <small>条</small>
                  </div>
                </div>
                {activeData.action === 'error' ? (
                  <>
                    <div className="fh-wb-metric">
                      <div className="fh-wb-metric-caption">
                        <Icon name="clock" />
                        <span>超时类</span>
                      </div>
                      <div className="fh-wb-value fh-wb-tone-red">
                        {
                          records.filter((r) =>
                            getRecordText(r, 'error').toLowerCase().includes('timeout'),
                          ).length
                        }
                        <small>条</small>
                      </div>
                    </div>
                    <div className="fh-wb-metric">
                      <div className="fh-wb-metric-caption">
                        <Icon name="block" />
                        <span>连接重置</span>
                      </div>
                      <div className="fh-wb-value fh-wb-tone-amber">
                        {
                          records.filter((r) =>
                            getRecordText(r, 'error').toLowerCase().includes('reset'),
                          ).length
                        }
                        <small>条</small>
                      </div>
                    </div>
                    <div className="fh-wb-metric">
                      <div className="fh-wb-metric-caption">
                        <span>涉及主机（样本）</span>
                      </div>
                      <div className="fh-wb-row" style={{ marginTop: 8, gap: 6 }}>
                        {Array.from(new Set(records.map(getRecordHost)))
                          .slice(0, 4)
                          .map((h) => (
                            <Tag key={h}>{h}</Tag>
                          ))}
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="fh-wb-metric">
                      <div className="fh-wb-metric-caption">
                        <Icon name="warn" />
                        <span>5xx 请求</span>
                      </div>
                      <div className="fh-wb-value">
                        {
                          records.filter((r) => typeof r.status === 'number' && r.status >= 500)
                            .length
                        }
                        <small>条</small>
                      </div>
                    </div>
                    <div className="fh-wb-metric">
                      <div className="fh-wb-metric-caption">
                        <Icon name="cross" />
                        <span>502 请求</span>
                      </div>
                      <div className="fh-wb-value fh-wb-tone-red">
                        {records.filter((r) => r.status === 502).length}
                        <small>条</small>
                      </div>
                    </div>
                    <div className="fh-wb-metric">
                      <div className="fh-wb-metric-caption">
                        <span>状态码分布</span>
                        <small className="fh-wb-right">仅当前返回样本</small>
                      </div>
                      <div className="fh-wb-dist-bar">
                        {distribution.map((item) => (
                          <button
                            key={item.code}
                            type="button"
                            className="fh-wb-dist-seg"
                            title={`筛选 ${item.code} · ${item.count} 条`}
                            style={{ flex: item.count, background: item.color }}
                            onClick={() =>
                              setLocalStatus((prev) => (prev === item.code ? '' : item.code))
                            }
                          />
                        ))}
                      </div>
                      <div className="fh-wb-legend">
                        {distribution.slice(0, 6).map((item) => (
                          <button
                            key={item.code}
                            type="button"
                            className="fh-wb-swatch"
                            data-active={localStatus === item.code ? 'true' : undefined}
                            onClick={() =>
                              setLocalStatus((prev) => (prev === item.code ? '' : item.code))
                            }
                          >
                            <span
                              className="fh-wb-swatch-box"
                              style={{ background: item.color }}
                            />
                            <span>
                              {item.code} <b>× {item.count}</b>
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  </>
                )}
              </div>

              {activeData.limit_truncated ||
              activeData.context_truncated ||
              activeData.output_truncated ||
              activeData.scan_truncated ||
              activeData.record_truncated ? (
                <div style={{ padding: '10px 16px 0' }}>
                  <InfoBanner tone="amber">
                    当前返回样本已被截断（
                    {[
                      activeData.limit_truncated ? '条数上限 limit_truncated' : '',
                      activeData.context_truncated ? '上下文预算 context_truncated' : '',
                      activeData.output_truncated ? '输出预算 output_truncated' : '',
                      activeData.scan_truncated ? '扫描上限 scan_truncated' : '',
                      activeData.record_truncated ? '单行截断 record_truncated' : '',
                    ]
                      .filter(Boolean)
                      .join('、')}
                    ），不代表完整时间窗口；请缩小时间范围或补充域名/状态码过滤。
                  </InfoBanner>
                </div>
              ) : null}

              <div className="fh-wb-boundary-row">
                <Tag>{`source_state: ${activeData.source_state}`}</Tag>
                <Tag>{`range_complete: ${String(activeData.range_complete)}`}</Tag>
                <Tag icon={activeData.limit_truncated ? 'warn' : undefined}>
                  {`limit_truncated: ${String(activeData.limit_truncated)}`}
                </Tag>
                <Tag icon={activeData.context_truncated ? 'warn' : undefined}>
                  {`context_truncated: ${String(activeData.context_truncated)}`}
                </Tag>
                {activeData.output_truncated ? (
                  <Tag icon="warn">output_truncated: true</Tag>
                ) : null}
                {activeData.scan_truncated ? (
                  <Tag icon="warn">scan_truncated: true</Tag>
                ) : null}
                {activeData.record_truncated ? (
                  <Tag icon="warn">record_truncated: true</Tag>
                ) : null}
                <Button
                  variant="link"
                  mini
                  icon="info"
                  className={`fh-wb-right ${activeData.truncated || !activeData.range_complete ? STATUS_TONE_CLASS.amber : ''}`}
                  onClick={onOpenScopeDrawer}
                >
                  查询范围
                </Button>
              </div>
            </>
          ) : null}
        </section>

        {activeData && activeData.records.length > 0 && phase === 'success' ? (
          <section className="fh-wb-panel">
            <div className="fh-wb-split-logs">
              <div style={{ minWidth: 0 }}>
                <div className="fh-wb-toolbar">
                  <SearchInput
                    label="样本内搜索"
                    placeholder={
                      activeData.action === 'error' ? '样本内搜索错误信息' : '样本内搜索请求路径'
                    }
                    value={localSearch}
                    onChange={setLocalSearch}
                  />
                  {activeData.action === 'access' ? (
                    <SelectField
                      label="样本状态码筛选"
                      value={localStatus}
                      onChange={setLocalStatus}
                      options={[
                        { value: '', label: '全部状态码' },
                        { value: '5xx', label: '5xx' },
                        ...distribution.map((d) => ({ value: d.code, label: d.code })),
                      ]}
                    />
                  ) : null}
                  <SelectField
                    label="样本主机筛选"
                    value={localHost}
                    onChange={setLocalHost}
                    options={hostOptions}
                  />
                  <Button onClick={resetLocalFilters}>重置</Button>
                  <small className="fh-wb-right">
                    显示 {indexedFiltered.length} / {records.length} 条
                  </small>
                </div>

                {indexedFiltered.length === 0 ? (
                  <EmptyState
                    title="当前样本无匹配记录"
                    description={`仅筛选已返回的 ${records.length} 条记录，未重新发起服务端查询。`}
                    action={<Button onClick={resetLocalFilters}>清除样本筛选</Button>}
                  />
                ) : (
                  <div className="fh-wb-scroll fh-wb-clamp">
                    <table className="fh-wb-table fh-wb-table-clickable">
                      <thead>
                        <tr>
                          <th>
                            <Button
                              variant="ghost"
                              mini
                              icon={asc ? 'up' : 'down'}
                              onClick={() => setAsc((prev) => !prev)}
                            >
                              时间
                            </Button>
                          </th>
                          <th>{activeData.action === 'error' ? '级别' : '状态码'}</th>
                          {activeData.action === 'access' ? (
                            <th className="fh-wb-optional">方法</th>
                          ) : null}
                          <th>{activeData.action === 'error' ? '错误信息' : '请求路径'}</th>
                          <th className="fh-wb-optional">请求主机</th>
                        </tr>
                      </thead>
                      <tbody>
                        {indexedFiltered.map(({ record, rawIdx }) => {
                          const host = getRecordHost(record)
                          const badge = getRecordBadgeValue(record, activeData.action)
                          return (
                            <tr
                              key={rawIdx}
                              data-selected={selectedEntry?.rawIdx === rawIdx ? 'true' : undefined}
                              onClick={() => setSelectedIndex(rawIdx)}
                            >
                              <td>{formatTimestamp(getRecordTime(record), timezone)}</td>
                              <td>
                                <HttpStatusBadge
                                  status={typeof badge === 'number' ? badge : 'ERROR'}
                                />
                              </td>
                              {activeData.action === 'access' ? (
                                <td className="fh-wb-optional fh-wb-code">
                                  {typeof record.method === 'string' ? record.method : '—'}
                                </td>
                              ) : null}
                              <td className="fh-wb-mono">
                                {getRecordText(record, activeData.action)}
                              </td>
                              <td className="fh-wb-optional">
                                {isHostRedacted(host) ? (
                                  <span className="fh-wb-tone-dim">{host}</span>
                                ) : (
                                  host
                                )}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <aside className="fh-wb-side">
                {selectedEntry ? (
                  <>
                    <div className="fh-wb-row">
                      <h2>记录详情</h2>
                      <span className="fh-wb-right">
                        <Tag>{activeData.action}</Tag>
                      </span>
                    </div>
                    <DetailList
                      items={[
                        {
                          label: '时间',
                          value: (
                            <>
                              {formatTimestamp(getRecordTime(selectedEntry.record), timezone, {
                                includeDate: true,
                              })}{' '}
                              <small>{formatTimezoneLabel(timezone)}</small>
                            </>
                          ),
                        },
                        {
                          label: activeData.action === 'error' ? '级别' : '状态码',
                          value: String(
                            getRecordBadgeValue(selectedEntry.record, activeData.action),
                          ),
                        },
                        { label: '请求主机', value: getRecordHost(selectedEntry.record) },
                        ...(activeData.action === 'error'
                          ? [
                              {
                                label: '错误信息',
                                value: (
                                  <code>{getRecordText(selectedEntry.record, 'error')}</code>
                                ),
                              },
                            ]
                          : [
                              {
                                label: '请求方法',
                                value:
                                  typeof selectedEntry.record.method === 'string'
                                    ? selectedEntry.record.method
                                    : '—',
                              },
                              {
                                label: '请求路径',
                                value: (
                                  <code>{getRecordText(selectedEntry.record, 'access')}</code>
                                ),
                              },
                            ]),
                        {
                          label: '隐私处理',
                          value:
                            selectedEntry.record.redacted || activeData.redacted
                              ? '已脱敏（保留脱敏结果）'
                              : '已通过宿主脱敏投影',
                        },
                      ]}
                    />
                    <hr />
                    <p>
                      当前记录属于不可信观测文本，仅作排障展示，不作为命令参数或权限依据。
                    </p>
                  </>
                ) : (
                  <p>选择一条记录查看详情</p>
                )}
              </aside>
            </div>

            <div className="fh-wb-foot">
              <Icon name="shield" />
              <span>
                已脱敏 · 仅活动文件 · 本地筛选不触发额外查询
                {activeData.cli_version && activeData.cli_version !== 'unknown'
                  ? ` · CLI ${activeData.cli_version}`
                  : ''}
              </span>
              <Button variant="link" mini icon="info" className="fh-wb-right" onClick={onOpenScopeDrawer}>
                查询范围
              </Button>
            </div>
          </section>
        ) : null}
      </div>
    </>
  )
}
