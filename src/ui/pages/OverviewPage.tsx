/**
 * Page 1: 服务器总览 (Server Overview) — live authorized targets & last observations.
 */

import { useMemo, useState } from 'react'
import type {
  AsyncState,
  DataMode,
  LogKind,
  ServerDetailTab,
  ServerListSnapshot,
  ServerObservation,
  ServerSummary,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { formatTimestamp, formatTimezoneLabel } from '../utils/format'
import { Button, SearchInput, SegmentedControl, SelectField } from '../components/Controls'
import { DataTable, type TableColumn } from '../components/DataTable'
import { Icon } from '../components/Icons'
import { MetricTile } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { EmptyState, InfoBanner, ProblemPanel, SkeletonLines } from '../components/StateFeedback'
import { StatusDot, Tag } from '../components/StatusTag'

type FilterGroup = 'all' | 'untested' | 'ok' | 'issue'
type SortKey = 'id-asc' | 'issue-first' | 'recent'

function issueRank(obs: ServerObservation | undefined): number {
  if (!obs) return 2
  switch (obs.status) {
    case 'error':
      return 0
    case 'missing':
    case 'unknown':
    case 'restricted':
    case 'partial':
      return 1
    case 'cancelled':
      return 2
    case 'empty':
      return 3
    case 'ok':
      return 4
  }
}

export function OverviewPage({
  dataMode,
  serversState,
  observations,
  timezone,
  onRefresh,
  onNewPatrol,
  onOpenDetail,
  onOpenLogs,
}: {
  dataMode: DataMode
  serversState: AsyncState<ServerListSnapshot>
  observations: Readonly<Record<string, ServerObservation>>
  timezone: WorkbenchTimezone
  onRefresh: () => void
  onNewPatrol: () => void
  onOpenDetail: (serverId: string, tab?: ServerDetailTab) => void
  onOpenLogs: (serverId: string, kind: LogKind) => void
}) {
  const [group, setGroup] = useState<FilterGroup>('all')
  const [query, setQuery] = useState('')
  const [sortBy, setSortBy] = useState<SortKey>('id-asc')

  const servers = serversState.data?.servers ?? []

  const counts = useMemo(() => {
    let tested = 0
    let ok = 0
    let issue = 0
    let cancelled = 0
    for (const s of servers) {
      const obs = observations[s.id]
      if (!obs) continue
      tested++
      if (obs.status === 'ok' || obs.status === 'empty') ok++
      else if (obs.status === 'cancelled') cancelled++
      else issue++
    }
    return { total: servers.length, tested, untested: servers.length - tested, ok, issue, cancelled }
  }, [observations, servers])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    const list = servers.filter((server) => {
      const obs = observations[server.id]
      if (group === 'untested' && obs) return false
      if (group === 'ok' && (!obs || (obs.status !== 'ok' && obs.status !== 'empty'))) return false
      if (
        group === 'issue' &&
        (!obs || obs.status === 'ok' || obs.status === 'empty' || obs.status === 'cancelled')
      ) {
        return false
      }
      if (!q) return true
      return `${server.id} ${server.label}`.toLowerCase().includes(q)
    })
    if (sortBy === 'issue-first') {
      return [...list].sort((a, b) => {
        const diff = issueRank(observations[a.id]) - issueRank(observations[b.id])
        return diff !== 0 ? diff : a.id.localeCompare(b.id)
      })
    }
    if (sortBy === 'recent') {
      return [...list].sort((a, b) => {
        const ta = observations[a.id]?.observedAt ?? ''
        const tb = observations[b.id]?.observedAt ?? ''
        if (ta !== tb) return tb.localeCompare(ta)
        return a.id.localeCompare(b.id)
      })
    }
    return [...list].sort((a, b) => a.id.localeCompare(b.id))
  }, [group, observations, query, servers, sortBy])

  const columns: TableColumn<ServerSummary>[] = [
    {
      key: 'server',
      header: '服务器',
      render: (server) => (
        <div className="fh-wb-server-cell">
          <span className="fh-wb-server-icon">
            <Icon name="servers" />
          </span>
          <div>
            <b>{server.id}</b>
            <small>{server.label || server.id}</small>
          </div>
        </div>
      ),
    },
    {
      key: 'mode',
      header: '连接方式',
      className: 'fh-wb-optional',
      render: (server) => (
        <div className="fh-wb-flex">
          <span>{server.mode === 'ssh' ? 'SSH' : '本机'}</span>
          <Tag>只读</Tag>
        </div>
      ),
    },
    {
      key: 'lastQuery',
      header: '最近操作',
      className: 'fh-wb-optional',
      render: (server) => {
        const obs = observations[server.id]
        if (!obs) return <span className="fh-wb-tone-dim">—</span>
        return (
          <div>
            <div>{obs.label}</div>
            <small>{formatTimestamp(obs.observedAt, timezone)}</small>
          </div>
        )
      },
    },
    {
      key: 'result',
      header: '最近结果',
      render: (server) => {
        const obs = observations[server.id]
        if (!obs) return <StatusDot label="未检测" tone="dim" />
        const statusText =
          obs.status === 'ok'
            ? '查询成功'
            : obs.status === 'empty'
              ? '已扫描无匹配'
              : obs.status === 'restricted'
                ? '结果受限'
                : obs.status === 'partial'
                  ? '部分完成'
                  : obs.status === 'missing'
                    ? '日志源缺失'
                    : obs.status === 'unknown'
                      ? '状态未知'
                      : obs.status === 'cancelled'
                        ? '已取消'
                        : '查询失败'
        return <StatusDot label={statusText} tone={obs.tone} />
      },
    },
    {
      key: 'summary',
      header: '摘要 / 错误码',
      className: 'fh-wb-optional fh-wb-code',
      render: (server) => {
        const obs = observations[server.id]
        if (!obs) return '等待用户查询或巡检'
        return obs.status === 'error' && obs.errorCode ? `${obs.errorCode}` : obs.summary
      },
    },
    {
      key: 'actions',
      header: '操作',
      render: (server) => {
        const obs = observations[server.id]
        return (
          <div className="fh-wb-actions">
            <Button
              variant="link"
              className="fh-wb-btn-row-primary"
              onClick={() => onOpenDetail(server.id, 'metrics')}
            >
              详情
            </Button>
            <Button variant="link" onClick={() => onOpenDetail(server.id, 'config')}>
              配置
            </Button>
            <Button
              variant="link"
              onClick={() => onOpenLogs(server.id, obs?.logKind ?? 'access')}
            >
              日志
            </Button>
          </div>
        )
      },
    },
  ]

  const isLoading = serversState.phase === 'loading' && !serversState.data

  return (
    <>
      <PageHeader
        title="服务器总览"
        actions={
          <>
            {serversState.updatedAt ? (
              <small>
                列表更新 {formatTimestamp(serversState.updatedAt, timezone)}{' '}
                {formatTimezoneLabel(timezone)}
              </small>
            ) : null}
            <Button disabled={serversState.phase === 'loading'} onClick={onRefresh}>
              {serversState.phase === 'loading' ? '刷新中...' : '刷新列表'}
            </Button>
            <Button variant="primary" icon="patrol" disabled={servers.length === 0} onClick={onNewPatrol}>
              新建巡检
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        {dataMode === 'demo' ? (
          <InfoBanner tone="blue">
            当前处于 <b>只读演示模式</b>，数据为合成样本，不会访问真实服务器。
          </InfoBanner>
        ) : null}

        {serversState.phase === 'error' && serversState.error ? (
          <section className="fh-wb-panel">
            <ProblemPanel
              code={serversState.error.code}
              message={serversState.error.message}
              onRetry={onRefresh}
            />
          </section>
        ) : (
          <>
            <div className="fh-wb-grid-3">
              <MetricTile
                icon="servers"
                tone="blue"
                label="已授权"
                value={counts.total}
                unit="个目标"
                detail={`宿主授权只读目标（未检测 ${counts.untested} 个）`}
              />
              <MetricTile
                icon="ok"
                tone="green"
                label="已检测"
                value={counts.tested}
                unit="个目标"
                detail={
                  counts.cancelled > 0
                    ? `含已取消 ${counts.cancelled} 个（不计为成功）`
                    : '本会话已执行只读查询的目标'
                }
              />
              <MetricTile
                icon="warn"
                tone="amber"
                label="异常 / 受限"
                value={counts.issue}
                unit="个目标"
                detail="部分完成、拒绝、缺失、未知或失败"
              />
            </div>

            <section className="fh-wb-panel">
              <div className="fh-wb-toolbar">
                <h2>服务器列表</h2>
                <div className="fh-wb-right fh-wb-flex" style={{ flexWrap: 'wrap' }}>
                  <SegmentedControl<FilterGroup>
                    ariaLabel="按检测结果筛选"
                    value={group}
                    onChange={setGroup}
                    options={[
                      { value: 'all', label: `全部 ${counts.total}` },
                      { value: 'untested', label: `未检测 ${counts.untested}` },
                      { value: 'ok', label: `查询成功 ${counts.ok}` },
                      { value: 'issue', label: `异常 / 受限 ${counts.issue}` },
                    ]}
                  />
                  <SelectField<SortKey>
                    label="排序方式"
                    value={sortBy}
                    onChange={(val) => setSortBy(val as SortKey)}
                    options={[
                      { value: 'id-asc', label: '按 ID 排序' },
                      { value: 'issue-first', label: '异常优先' },
                      { value: 'recent', label: '最近检测' },
                    ]}
                  />
                  <SearchInput
                    label="搜索服务器"
                    placeholder="搜索服务器名称或 ID"
                    value={query}
                    onChange={setQuery}
                  />
                </div>
              </div>

              {isLoading ? (
                <SkeletonLines rows={5} />
              ) : (
                <DataTable
                  columns={columns}
                  rows={filtered}
                  rowKey={(server) => server.id}
                  className="fh-wb-table-servers"
                  emptyContent={
                    servers.length === 0 ? (
                      <EmptyState
                        icon="servers"
                        title="尚未配置授权服务器"
                        description="请在 DSH 插件配置中添加允许只读访问的 servers[] 目标，然后点击刷新。"
                        action={<Button onClick={onRefresh}>刷新列表</Button>}
                      />
                    ) : (
                      <EmptyState
                        title="未找到匹配的服务器"
                        description="请调整搜索关键词或筛选条件。"
                        action={
                          <Button
                            onClick={() => {
                              setGroup('all')
                              setQuery('')
                            }}
                          >
                            重置筛选
                          </Button>
                        }
                      />
                    )
                  }
                />
              )}

              <div className="fh-wb-foot">
                <Icon name="info" />
                <span>未检测目标不会推定健康或运行中；查询结果与服务运行状态需分别核对。</span>
                <span className="fh-wb-right">共 {filtered.length} 个目标</span>
              </div>
            </section>
          </>
        )}
      </div>
    </>
  )
}
