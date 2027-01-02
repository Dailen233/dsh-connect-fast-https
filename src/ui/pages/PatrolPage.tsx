/**
 * Page 2: 多机巡检 (Multi-server Inspection) — real bounded-concurrency runner
 * calling `port.queryLogs(...)` with per-target state & AbortController cancel.
 */

import { useCallback, useState, type Dispatch, type MutableRefObject, type SetStateAction } from 'react'
import {
  isAbortError,
  type LogKind,
  type LogQueryData,
  type LogQueryParams,
  type LogSince,
  type PatrolItemPhase,
  type PatrolItemState,
  type PatrolRun,
  type ServerObservation,
  type ServerSummary,
  type StatusTone,
  type WorkbenchDataPort,
  type WorkbenchTimezone,
} from '../../contracts/workbench'
import { describeError, formatSinceLabel, formatTimestamp, hasAnyLogTruncation } from '../utils/format'
import { Button, SegmentedControl, SegmentedProgressBar, SelectField } from '../components/Controls'
import { Icon } from '../components/Icons'
import { PageHeader } from '../components/PageHeader'
import { EmptyState, InfoBanner } from '../components/StateFeedback'
import { StatusDot, Tag } from '../components/StatusTag'

function phaseBadge(
  phase: PatrolItemPhase,
  errorCode?: string,
  truncated?: boolean,
): { label: string; tone: StatusTone } {
  switch (phase) {
    case 'queued':
      return { label: '待执行', tone: 'dim' }
    case 'running':
      return { label: '查询中', tone: 'blue' }
    case 'success':
      return { label: '已取得日志', tone: 'green' }
    case 'empty':
      return { label: '已扫描无匹配', tone: 'dim' }
    case 'missing':
      return { label: '日志源缺失', tone: 'amber' }
    case 'unknown':
      return { label: '状态未知', tone: 'amber' }
    case 'restricted':
      return truncated
        ? { label: '结果已截断', tone: 'amber' }
        : { label: '结果异常 / 证据不足', tone: 'amber' }
    case 'cancelled':
      return { label: '已取消', tone: 'dim' }
    case 'error':
      return { label: describeError(errorCode).title, tone: describeError(errorCode).tone }
  }
}

export function PatrolPage({
  port,
  servers,
  timezone,
  selection,
  onSelectionChange,
  kind,
  onKindChange,
  since,
  onSinceChange,
  limit,
  onLimitChange,
  concurrency,
  onConcurrencyChange,
  run,
  onRunChange,
  abortRef,
  runIdRef,
  onRecordObservation,
  onOpenPatrolResult,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  timezone: WorkbenchTimezone
  selection: ReadonlySet<string>
  onSelectionChange: (next: ReadonlySet<string>) => void
  kind: LogKind
  onKindChange: (next: LogKind) => void
  since: LogSince
  onSinceChange: (next: LogSince) => void
  limit: number
  onLimitChange: (next: number) => void
  concurrency: number
  onConcurrencyChange: (next: number) => void
  run: PatrolRun | null
  onRunChange: Dispatch<SetStateAction<PatrolRun | null>>
  abortRef: MutableRefObject<AbortController | null>
  runIdRef: MutableRefObject<number>
  onRecordObservation: (obs: ServerObservation) => void
  onOpenPatrolResult: (item: PatrolItemState) => void
}) {
  const [resultFilter, setResultFilter] = useState<'all' | 'issue' | 'failed' | 'ok'>('all')

  const allSelected = servers.length > 0 && servers.every((s) => selection.has(s.id))

  const toggleAll = (checked: boolean) => {
    onSelectionChange(checked ? new Set(servers.map((s) => s.id)) : new Set())
  }

  const toggleOne = (id: string, checked: boolean) => {
    const next = new Set(selection)
    if (checked) next.add(id)
    else next.delete(id)
    onSelectionChange(next)
  }

  const updateItem = useCallback(
    (runId: number, serverId: string, patch: Partial<PatrolItemState>) => {
      if (runId !== runIdRef.current) return
      onRunChange((prev) => {
        if (!prev) return prev
        return {
          ...prev,
          items: prev.items.map((item) => (item.serverId === serverId ? { ...item, ...patch } : item)),
        }
      })
    },
    [onRunChange, runIdRef],
  )

  const startPatrol = useCallback(async () => {
    const selectedIds = servers.filter((s) => selection.has(s.id)).map((s) => s.id)
    if (selectedIds.length === 0) return

    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    const myRunId = ++runIdRef.current
    const workerCount = Math.max(1, Math.min(3, concurrency, selectedIds.length))

    const startedAt = new Date().toISOString()
    const startedMs = Date.now()
    setResultFilter('all')
    onRunChange({
      kind,
      since,
      limit,
      concurrency: workerCount,
      running: true,
      cancelled: false,
      startedAt,
      items: selectedIds.map((serverId) => ({
        serverId,
        phase: 'queued',
        summary: '等待调度',
        params: { server: serverId, action: kind, since, limit },
        result: null,
      })),
    })

    let nextIndex = 0
    const executeOne = async (targetId: string) => {
      const params: LogQueryParams = { server: targetId, action: kind, since, limit }
      if (controller.signal.aborted || myRunId !== runIdRef.current) {
        updateItem(myRunId, targetId, { phase: 'cancelled', summary: '启动前已取消', params, result: null })
        return
      }
      updateItem(myRunId, targetId, { phase: 'running', summary: '正在调用只读日志查询...', params })
      try {
        const res = await port.queryLogs(params, controller.signal)
        if (myRunId !== runIdRef.current) return
        if (controller.signal.aborted) {
          updateItem(myRunId, targetId, { phase: 'cancelled', summary: '已取消', params, result: null })
          return
        }
        if (!res.success || !res.data) {
          const code = res.error?.code || 'ERROR'
          const msg = res.error?.message || '查询失败'
          const desc = describeError(code)
          updateItem(myRunId, targetId, {
            phase: code === 'ABORTED' ? 'cancelled' : 'error',
            params,
            result: res,
            errorCode: code,
            errorMessage: msg,
            summary: code,
            updatedAt: res.observedAt,
          })
          if (code !== 'ABORTED') {
            onRecordObservation({
              serverId: targetId,
              source: 'patrol',
              label: kind === 'error' ? '巡检·错误日志' : '巡检·访问日志',
              status: 'error',
              tone: desc.tone,
              summary: code,
              errorCode: code,
              observedAt: res.observedAt,
              logKind: kind,
            })
          }
          return
        }

        const data: LogQueryData = res.data
        if (data.source_state === 'missing') {
          updateItem(myRunId, targetId, {
            phase: 'missing',
            params,
            result: res,
            returnedCount: 0,
            truncated: false,
            summary: 'missing · 未找到活动日志',
            updatedAt: res.observedAt,
          })
          onRecordObservation({
            serverId: targetId,
            source: 'patrol',
            label: kind === 'error' ? '巡检·错误日志' : '巡检·访问日志',
            status: 'missing',
            tone: 'amber',
            summary: 'missing · 活动日志缺失',
            observedAt: res.observedAt,
            logKind: kind,
          })
        } else if (data.source_state === 'unknown') {
          const flags = [
            data.limit_truncated ? '条数截断' : '',
            data.output_truncated || data.context_truncated ? '输出截断' : '',
            data.scan_truncated ? '扫描截断' : '',
            data.record_truncated ? '单行截断' : '',
            !data.range_complete ? '时间覆盖不完整' : '',
          ].filter(Boolean)
          const summary = `unknown · ${data.records.length} 条${flags.length > 0 ? ` · ${flags.join(' / ')}` : ''}`
          updateItem(myRunId, targetId, {
            phase: 'unknown',
            params,
            result: res,
            returnedCount: data.records.length,
            truncated: data.truncated,
            summary,
            updatedAt: res.observedAt,
          })
          onRecordObservation({
            serverId: targetId,
            source: 'patrol',
            label: kind === 'error' ? '巡检·错误日志' : '巡检·访问日志',
            status: 'unknown',
            tone: 'amber',
            summary,
            observedAt: res.observedAt,
            logKind: kind,
          })
        } else if (data.source_state === 'empty') {
          updateItem(myRunId, targetId, {
            phase: 'empty',
            params,
            result: res,
            returnedCount: 0,
            truncated: data.truncated,
            summary: 'empty · 扫描范围内无匹配',
            updatedAt: res.observedAt,
          })
          onRecordObservation({
            serverId: targetId,
            source: 'patrol',
            label: kind === 'error' ? '巡检·错误日志' : '巡检·访问日志',
            status: 'empty',
            tone: 'dim',
            summary: 'empty · 0 条匹配',
            observedAt: res.observedAt,
            logKind: kind,
          })
        } else if (data.source_state === 'scanned' && data.records.length === 0) {
          const isTruncated = hasAnyLogTruncation(data)
          updateItem(myRunId, targetId, {
            phase: 'restricted',
            params,
            result: res,
            returnedCount: 0,
            truncated: isTruncated,
            summary: isTruncated
              ? '结果已截断，当前没有可展示的记录（不能判断原始匹配数为 0）'
              : 'scanned · 0 条且无截断证据（结果状态异常 / 证据不足）',
            updatedAt: res.observedAt,
          })
          onRecordObservation({
            serverId: targetId,
            source: 'patrol',
            label: kind === 'error' ? '巡检·错误日志' : '巡检·访问日志',
            status: 'restricted',
            tone: 'amber',
            summary: isTruncated ? '结果已截断 · 无可展示记录' : '结果状态异常 / 证据不足',
            observedAt: res.observedAt,
            logKind: kind,
          })
        } else {
          const flags = [
            data.limit_truncated ? '条数截断' : '',
            data.output_truncated || data.context_truncated ? '输出截断' : '',
            data.scan_truncated ? '扫描截断' : '',
            data.record_truncated ? '单行截断' : '',
            !data.range_complete ? '时间覆盖不完整' : '',
          ].filter(Boolean)
          const summary = `${data.records.length} 条${flags.length > 0 ? ` · ${flags.join(' / ')}` : ''}`
          updateItem(myRunId, targetId, {
            phase: 'success',
            params,
            result: res,
            returnedCount: data.records.length,
            truncated: data.truncated,
            summary,
            updatedAt: res.observedAt,
          })
          onRecordObservation({
            serverId: targetId,
            source: 'patrol',
            label: kind === 'error' ? '巡检·错误日志' : '巡检·访问日志',
            status: 'ok',
            tone: 'green',
            summary,
            observedAt: res.observedAt,
            logKind: kind,
          })
        }
      } catch (error) {
        if (myRunId !== runIdRef.current) return
        if (isAbortError(error, controller.signal)) {
          updateItem(myRunId, targetId, { phase: 'cancelled', summary: '请求已取消', params, result: null })
          return
        }
        const msg = error instanceof Error ? error.message : '巡检执行异常'
        updateItem(myRunId, targetId, {
          phase: 'error',
          params,
          result: {
            success: false,
            serverId: targetId,
            data: null,
            error: { code: 'CONNECTION_FAILED', message: msg },
            untrusted: true,
            observedAt: new Date().toISOString(),
          },
          errorCode: 'CONNECTION_FAILED',
          errorMessage: msg,
          summary: 'CONNECTION_FAILED',
          updatedAt: new Date().toISOString(),
        })
      }
    }

    const workers = Array.from({ length: workerCount }, async () => {
      while (nextIndex < selectedIds.length) {
        const idx = nextIndex++
        const targetId = selectedIds[idx]
        if (!targetId) break
        await executeOne(targetId)
      }
    })

    await Promise.allSettled(workers)
    if (myRunId !== runIdRef.current) return
    const completedAt = new Date().toISOString()
    const durationMs = Math.max(0, Date.now() - startedMs)
    onRunChange((prev) =>
      prev
        ? {
            ...prev,
            running: false,
            completedAt,
            durationMs,
            items: prev.items.map((item) =>
              item.phase === 'queued' || item.phase === 'running'
                ? { ...item, phase: 'cancelled', summary: '已取消' }
                : item,
            ),
          }
        : prev,
    )
  }, [
    abortRef,
    concurrency,
    kind,
    limit,
    onRecordObservation,
    onRunChange,
    port,
    runIdRef,
    selection,
    servers,
    since,
    updateItem,
  ])

  const cancelPatrol = useCallback(() => {
    if (!run?.running) return
    abortRef.current?.abort()
    onRunChange((prev) =>
      prev
        ? {
            ...prev,
            running: false,
            cancelled: true,
            items: prev.items.map((item) =>
              item.phase === 'queued'
                ? { ...item, phase: 'cancelled', summary: '未启动已取消' }
                : item.phase === 'running'
                  ? { ...item, phase: 'cancelled', summary: '已请求取消在途查询' }
                  : item,
            ),
          }
        : prev,
    )
  }, [abortRef, onRunChange, run?.running])

  const resetRun = useCallback(() => {
    abortRef.current?.abort()
    onRunChange(null)
  }, [abortRef, onRunChange])

  if (run) {
    const settled = run.items.filter((i) => i.phase !== 'queued' && i.phase !== 'running').length
    const queryOkCount = run.items.filter((i) => i.phase === 'success' || i.phase === 'empty').length
    const errorOnlyCount = run.items.filter((i) => i.phase === 'error').length
    const restrictedCount = run.items.filter(
      (i) => i.phase === 'missing' || i.phase === 'unknown' || i.phase === 'restricted',
    ).length
    const issueCount = errorOnlyCount + restrictedCount
    const cancelCount = run.items.filter((i) => i.phase === 'cancelled').length
    const completionPct = Math.round((settled * 100) / Math.max(1, run.items.length))
    const successPct = Math.round((queryOkCount * 100) / Math.max(1, run.items.length))
    const statusTitle = run.running ? '巡检中' : run.cancelled ? '已取消' : '巡检完成'
    const visibleItems = run.items.filter((item) => {
      if (resultFilter === 'all') return true
      if (resultFilter === 'failed') return item.phase === 'error'
      if (resultFilter === 'ok') return item.phase === 'success' || item.phase === 'empty'
      return (
        item.phase === 'error' ||
        item.phase === 'missing' ||
        item.phase === 'unknown' ||
        item.phase === 'restricted'
      )
    })

    return (
      <>
        <PageHeader
          title="多机巡检"
          actions={
            run.running ? (
              <Button icon="stop" onClick={cancelPatrol}>
                取消巡检
              </Button>
            ) : (
              <>
                <Button icon="sliders" onClick={resetRun}>
                  调整范围
                </Button>
                <Button variant="primary" icon="patrol" onClick={resetRun}>
                  新建巡检
                </Button>
              </>
            )
          }
        />

        <div className="fh-wb-stack">
          <section className="fh-wb-panel fh-wb-box">
            <div className="fh-wb-row">
              <h2>{statusTitle}</h2>
              <Tag>{run.kind === 'error' ? '错误日志' : '访问日志'}</Tag>
              <Tag>并发 {run.concurrency}</Tag>
              <small>
                {formatSinceLabel(run.since)} · limit {run.limit}
              </small>
              <b className="fh-wb-right">
                {settled} / {run.items.length}
              </b>
            </div>
            <SegmentedProgressBar
              total={run.items.length}
              ariaLabel={`巡检分段进度：成功 ${queryOkCount}，受限 ${restrictedCount}，失败 ${errorOnlyCount}，取消 ${cancelCount}`}
              segments={[
                { key: 'ok', label: '查询成功', count: queryOkCount, tone: 'green' },
                { key: 'restricted', label: '受限/缺失/未知', count: restrictedCount, tone: 'amber' },
                { key: 'error', label: '失败', count: errorOnlyCount, tone: 'red' },
                { key: 'cancel', label: '已取消', count: cancelCount, tone: 'dim' },
              ]}
            />
            <div className="fh-wb-row fh-wb-small" style={{ gap: 18 }}>
              <StatusDot label={`查询成功（含无匹配） ${queryOkCount}`} tone="green" />
              <StatusDot label={`异常 / 缺失 / 受限 / 未知 ${issueCount}`} tone="amber" />
              {errorOnlyCount > 0 ? <StatusDot label={`失败 ${errorOnlyCount}`} tone="red" /> : null}
              <StatusDot label={`已取消 ${cancelCount}`} tone="dim" />
            </div>
            <div className="fh-wb-patrol-metrics">
              <div className="fh-wb-patrol-kpi">
                <small>执行完成率</small>
                <b>{`${completionPct}%`}</b>
              </div>
              <div className="fh-wb-patrol-kpi">
                <small>查询成功率（非健康度）</small>
                <b>{`${successPct}%`}</b>
              </div>
              <div className="fh-wb-patrol-kpi">
                <small>完成时间</small>
                <b>{run.completedAt ? formatTimestamp(run.completedAt, timezone) : run.running ? '执行中' : '—'}</b>
              </div>
              <div className="fh-wb-patrol-kpi">
                <small>实际耗时</small>
                <b>
                  {typeof run.durationMs === 'number'
                    ? run.durationMs >= 1000
                      ? `${(run.durationMs / 1000).toFixed(1)} 秒`
                      : `${run.durationMs} ms`
                    : run.running
                      ? '计时中'
                      : '—'}
                </b>
              </div>
            </div>
          </section>

          <section className="fh-wb-panel">
            <div className="fh-wb-toolbar">
              <h2>逐台结果</h2>
              <div className="fh-wb-right">
                <SegmentedControl<'all' | 'issue' | 'failed' | 'ok'>
                  value={resultFilter}
                  onChange={setResultFilter}
                  options={[
                    { value: 'all', label: `全部 ${run.items.length}` },
                    { value: 'issue', label: `异常 / 缺失 / 受限 / 未知 ${issueCount}` },
                    { value: 'failed', label: `仅失败 ${errorOnlyCount}` },
                    { value: 'ok', label: `查询成功 ${queryOkCount}` },
                  ]}
                />
              </div>
            </div>
            <div className="fh-wb-scroll">
              <table className="fh-wb-table fh-wb-table-servers">
                <thead>
                  <tr>
                    <th>服务器</th>
                    <th>执行状态</th>
                    <th className="fh-wb-optional">返回摘要 / 错误码</th>
                    <th className="fh-wb-optional">时间</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleItems.length === 0 ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', color: 'var(--fh-muted)' }}>
                        暂无此类结果
                      </td>
                    </tr>
                  ) : (
                    visibleItems.map((item) => {
                      const server = servers.find((s) => s.id === item.serverId)
                      const badge = phaseBadge(item.phase, item.errorCode, item.truncated)
                      const canOpen = item.phase !== 'queued' && item.phase !== 'running'
                      return (
                        <tr key={item.serverId}>
                          <td>
                            <div className="fh-wb-server-cell">
                              <span className="fh-wb-server-icon">
                                <Icon name="servers" />
                              </span>
                              <div>
                                <b>{item.serverId}</b>
                                <small>{server?.label ?? item.serverId}</small>
                              </div>
                            </div>
                          </td>
                          <td>
                            <StatusDot label={badge.label} tone={badge.tone} />
                          </td>
                          <td className="fh-wb-optional fh-wb-code" title={item.errorMessage}>
                            {item.summary}
                          </td>
                          <td className="fh-wb-optional">
                            {item.updatedAt ? formatTimestamp(item.updatedAt, timezone) : '—'}
                          </td>
                          <td>
                            {canOpen ? (
                              <Button
                                variant="link"
                                onClick={() => onOpenPatrolResult(item)}
                              >
                                查看结果
                              </Button>
                            ) : (
                              '—'
                            )}
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>
            <div className="fh-wb-foot">
              <Icon name="info" />
              <span>
                {run.cancelled
                  ? '已停止未开始目标并请求取消在途请求；远端进程状态无法仅凭本地取消确认。'
                  : '查询成功仅代表已完成只读日志拉取，不代表目标服务健康或运行中；查看结果直接复用本次巡检快照。'}
              </span>
            </div>
          </section>
        </div>
      </>
    )
  }

  return (
    <>
      <PageHeader
        title="多机巡检"
        actions={
          <>
            <small>已选 {selection.size} 个目标</small>
            <Button
              variant="primary"
              icon="play"
              disabled={selection.size === 0}
              onClick={() => void startPatrol()}
            >
              开始巡检
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        {port.dataMode === 'demo' ? (
          <InfoBanner tone="blue">当前为演示模式，不会访问真实服务器。</InfoBanner>
        ) : null}

        <section className="fh-wb-panel fh-wb-box">
          <div className="fh-wb-row" style={{ gap: 14 }}>
            <h2>巡检参数</h2>
            <SegmentedControl<LogKind>
              value={kind}
              onChange={onKindChange}
              options={[
                { value: 'access', label: '访问日志' },
                { value: 'error', label: '错误日志' },
              ]}
            />
            <div className="fh-wb-right fh-wb-flex" style={{ flexWrap: 'wrap' }}>
              <SelectField<LogSince>
                label="时间范围"
                value={since}
                onChange={(val) => onSinceChange(val as LogSince)}
                options={[
                  { value: '15m', label: '近 15 分钟' },
                  { value: '30m', label: '近 30 分钟' },
                  { value: '1h', label: '近 1 小时' },
                  { value: '6h', label: '近 6 小时' },
                  { value: '24h', label: '近 24 小时' },
                ]}
              />
              <SelectField<number>
                label="单机条数上限"
                value={limit}
                onChange={(val) => onLimitChange(Number(val))}
                options={[
                  { value: 20, label: '最多 20 条' },
                  { value: 50, label: '最多 50 条' },
                  { value: 100, label: '最多 100 条' },
                  { value: 200, label: '最多 200 条' },
                ]}
              />
              <SelectField<number>
                label="并发上限"
                value={concurrency}
                onChange={(val) => onConcurrencyChange(Number(val))}
                options={[
                  { value: 2, label: '并发 2' },
                  { value: 3, label: '并发 3' },
                ]}
              />
            </div>
          </div>
          <hr />
          <p>
            按有界并发（{concurrency}）逐台执行官方只读
            <code>{kind === 'error' ? ' logs error' : ' logs access'}</code> 查询。失败或被拒目标独立记录，不自动重试。
          </p>
        </section>

        <section className="fh-wb-panel">
          <div className="fh-wb-toolbar">
            <h2>选择服务器</h2>
            <Tag>只读</Tag>
            <small className="fh-wb-right">
              已选 {selection.size} / {servers.length}
            </small>
          </div>

          {servers.length === 0 ? (
            <EmptyState
              icon="servers"
              title="暂无可选授权服务器"
              description="请先在服务器总览中确认已配置并加载可读目标。"
            />
          ) : (
            <div className="fh-wb-scroll">
              <table className="fh-wb-table fh-wb-table-servers">
                <thead>
                  <tr>
                    <th className="fh-wb-col-check">
                      <input
                        type="checkbox"
                        className="fh-wb-checkbox"
                        aria-label="全选服务器"
                        checked={allSelected}
                        onChange={(event) => toggleAll(event.target.checked)}
                      />
                    </th>
                    <th>服务器</th>
                    <th className="fh-wb-optional">连接方式</th>
                    <th>授权范围</th>
                  </tr>
                </thead>
                <tbody>
                  {servers.map((server) => {
                    const checked = selection.has(server.id)
                    return (
                      <tr key={server.id} data-selected={checked ? 'true' : undefined}>
                        <td className="fh-wb-col-check">
                          <input
                            type="checkbox"
                            className="fh-wb-checkbox"
                            aria-label={server.id}
                            checked={checked}
                            onChange={(event) => toggleOne(server.id, event.target.checked)}
                          />
                        </td>
                        <td>
                          <div className="fh-wb-server-cell">
                            <span className="fh-wb-server-icon">
                              <Icon name="servers" />
                            </span>
                            <div>
                              <b>{server.id}</b>
                              <small>{server.label || server.id}</small>
                            </div>
                          </div>
                        </td>
                        <td className="fh-wb-optional">
                          {server.mode === 'ssh' ? 'SSH' : '本机'}
                        </td>
                        <td>
                          <Tag>只读</Tag>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}

          <div className="fh-wb-foot">
            <Icon name="shield" />
            <span>通过宿主受保护只读通道发起实际查询，支持随时取消。</span>
          </div>
        </section>
      </div>
    </>
  )
}
