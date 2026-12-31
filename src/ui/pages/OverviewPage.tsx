/**
 * Page 1: 服务器总览 (Server Overview) — primary landing view aligned with FH-05C.
 */

import { useMemo, useState } from 'react'
import { formatSnapshotClock, formatTimezoneLabel } from '../../adapters/demo/demo-data'
import type { DataMode, LogKind, ServerSummary, WorkbenchTimezone } from '../../contracts/workbench'
import { Button, SearchInput, SegmentedControl } from '../components/Controls'
import { DataTable, type TableColumn } from '../components/DataTable'
import { Icon } from '../components/Icons'
import { MetricTile } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { DemoNotice, EmptyState } from '../components/StateFeedback'
import { StatusDot, Tag } from '../components/StatusTag'

type FilterGroup = 'all' | 'ok' | 'missing'

export function OverviewPage({
  servers,
  dataMode,
  timezone,
  snapshotMinute,
  onNewPatrol,
  onOpenDetail,
  onOpenLogs,
}: {
  servers: readonly ServerSummary[]
  dataMode: DataMode
  timezone: WorkbenchTimezone
  snapshotMinute: string
  onNewPatrol: () => void
  onOpenDetail: (serverId: string) => void
  onOpenLogs: (serverId: string, kind: LogKind) => void
}) {
  const [group, setGroup] = useState<FilterGroup>('all')
  const [query, setQuery] = useState('')

  const okCount = useMemo(() => servers.filter((s) => s.queryOk).length, [servers])
  const failCount = servers.length - okCount

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return servers.filter((server) => {
      if (group === 'ok' && !server.queryOk) return false
      if (group === 'missing' && server.queryOk) return false
      if (!q) return true
      return `${server.id} ${server.label}`.toLowerCase().includes(q)
    })
  }, [group, query, servers])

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
            <small>{server.label}</small>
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
      header: '最近查询',
      className: 'fh-wb-optional',
      render: (server) => (server.defaultLogKind === 'error' ? '错误日志' : '访问日志'),
    },
    {
      key: 'result',
      header: '查询结果',
      render: (server) => <StatusDot label={server.outcomeLabel} tone={server.outcomeTone} />,
    },
    {
      key: 'summary',
      header: '返回记录 / 错误码',
      className: 'fh-wb-optional fh-wb-code',
      render: (server) => server.outcomeSummary,
    },
    {
      key: 'actions',
      header: '操作',
      render: (server) => (
        <div className="fh-wb-actions">
          <Button variant="link" onClick={() => onOpenDetail(server.id)}>
            详情
          </Button>
          <Button
            variant="link"
            onClick={() => onOpenLogs(server.id, server.defaultLogKind)}
          >
            {server.queryOk ? '查看日志' : '查看结果'}
          </Button>
        </div>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title="服务器总览"
        actions={
          <>
            <small>
              快照时间 12 月 30 日 {formatSnapshotClock(snapshotMinute, timezone)}{' '}
              {formatTimezoneLabel(timezone)}
            </small>
            <Button variant="primary" icon="patrol" onClick={onNewPatrol}>
              新建巡检
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        {dataMode === 'demo' ? (
          <DemoNotice>
            当前为 <b>只读演示数据</b>（源自 FH-05C 脱敏合成快照），尚未接入实时宿主桥接。真实只读{' '}
            <code>ServerRegistry</code> 数据接入将在后续阶段 FH-05E-02 完成。
          </DemoNotice>
        ) : null}

        <div className="fh-wb-grid-3">
          <MetricTile
            icon="servers"
            tone="blue"
            label="已授权"
            value={servers.length}
            unit="个目标"
            detail={`${servers.length} 个 SSH 目标，均为只读`}
          />
          <MetricTile
            icon="ok"
            tone="green"
            label="已取得日志"
            value={okCount}
            unit="个目标"
            detail="1 个目标的输出已截断"
          />
          <MetricTile
            icon="warn"
            tone="amber"
            label="未取得日志"
            value={failCount}
            unit="个目标"
            detail="读取权限不足、策略拒绝、日志源缺失各 1 个"
          />
        </div>

        <section className="fh-wb-panel">
          <div className="fh-wb-toolbar">
            <h2>服务器列表</h2>
            <div className="fh-wb-right fh-wb-flex" style={{ flexWrap: 'wrap' }}>
              <SegmentedControl<FilterGroup>
                ariaLabel="按查询结果筛选"
                value={group}
                onChange={setGroup}
                options={[
                  { value: 'all', label: `全部 ${servers.length}` },
                  { value: 'ok', label: `已取得 ${okCount}` },
                  { value: 'missing', label: `未取得 ${failCount}` },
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

          <DataTable
            columns={columns}
            rows={filtered}
            rowKey={(server) => server.id}
            className="fh-wb-table-servers"
            emptyContent={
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
            }
          />

          <div className="fh-wb-foot">
            <Icon name="info" />
            <span>结果仅反映日志查询情况，服务状态需单独核对。</span>
            <span className="fh-wb-right">共 {filtered.length} 个目标</span>
          </div>
        </section>
      </div>
    </>
  )
}
