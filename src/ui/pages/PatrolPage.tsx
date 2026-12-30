/**
 * Page 2: 多机巡检 (Multi-server Inspection) — structured interactive placeholder
 * aligned with FH-05C. Real concurrent read-only orchestration lands in FH-05E-02.
 */

import { useState } from 'react'
import { formatSnapshotClock, formatTimezoneLabel, formatWindowRange } from '../../adapters/demo/demo-data'
import type {
  LogKind,
  ServerSummary,
  TimeWindowMinutes,
  WorkbenchDataPort,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import type { PatrolJobState } from '../hooks/useWorkbenchState'
import { Button, SegmentedControl, SelectField } from '../components/Controls'
import { Icon } from '../components/Icons'
import { PageHeader } from '../components/PageHeader'
import { DemoNotice } from '../components/StateFeedback'
import { StatusDot, Tag } from '../components/StatusTag'

export function PatrolPage({
  port,
  servers,
  timezone,
  selection,
  onChangeSelection,
  kind,
  onChangeKind,
  minutes,
  onChangeMinutes,
  job,
  onStart,
  onCancel,
  onReset,
  onOpenLogs,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  timezone: WorkbenchTimezone
  selection: ReadonlySet<string>
  onChangeSelection: (next: ReadonlySet<string>) => void
  kind: LogKind
  onChangeKind: (kind: LogKind) => void
  minutes: TimeWindowMinutes
  onChangeMinutes: (minutes: TimeWindowMinutes) => void
  job: PatrolJobState | null
  onStart: () => void
  onCancel: () => void
  onReset: () => void
  onOpenLogs: (serverId: string, kind: LogKind, minutes: TimeWindowMinutes) => void
}) {
  const [resultFilter, setResultFilter] = useState<'all' | 'failed'>('all')
  const allSelected = servers.length > 0 && selection.size === servers.length

  const toggleAll = (checked: boolean) => {
    onChangeSelection(checked ? new Set(servers.map((s) => s.id)) : new Set())
  }

  const toggleOne = (id: string, checked: boolean) => {
    const next = new Set(selection)
    if (checked) next.add(id)
    else next.delete(id)
    onChangeSelection(next)
  }

  if (job) {
    const completedIds = job.serverIds.slice(0, job.doneCount)
    const okCount = completedIds.filter((id) => !port.queryLogs(id, job.kind, job.minutes).problem).length
    const failCount = job.doneCount - okCount
    const pendingCount = job.serverIds.length - job.doneCount
    const statusLabel = job.running ? '巡检中（演示）' : job.cancelled ? '已取消' : '巡检完成（演示）'
    const visibleIds = job.serverIds.filter((id, index) => {
      if (resultFilter === 'all') return true
      if (index >= job.doneCount) return false
      return Boolean(port.queryLogs(id, job.kind, job.minutes).problem)
    })

    return (
      <>
        <PageHeader
          title="多机巡检"
          actions={
            job.running ? (
              <Button icon="stop" onClick={onCancel}>
                取消巡检
              </Button>
            ) : (
              <>
                <Button icon="sliders" onClick={onReset}>
                  调整范围
                </Button>
                <Button
                  variant="primary"
                  icon="patrol"
                  onClick={() => {
                    onReset()
                    onChangeSelection(new Set())
                  }}
                >
                  新建巡检
                </Button>
              </>
            )
          }
        />

        <div className="fh-wb-stack">
          <section className="fh-wb-panel fh-wb-box">
            <div className="fh-wb-row">
              <h2>{statusLabel}</h2>
              <Tag>{job.kind === 'error' ? '错误日志' : '访问日志'}</Tag>
              <small>{formatWindowRange(job.minutes, timezone)}</small>
              <b className="fh-wb-right">
                {job.doneCount} / {job.serverIds.length}
              </b>
            </div>
            <div className="fh-wb-progress">
              <div
                className="fh-wb-progress-fill"
                style={{ width: `${(100 * job.doneCount) / Math.max(1, job.serverIds.length)}%` }}
              />
            </div>
            <div className="fh-wb-row fh-wb-small" style={{ gap: 20 }}>
              <StatusDot label={`已取得日志 ${okCount}`} tone="green" />
              <StatusDot label={`未取得日志 ${failCount}`} tone="amber" />
              <StatusDot
                label={`${job.cancelled ? '已取消' : '待完成'} ${pendingCount}`}
                tone="dim"
              />
            </div>
          </section>

          <section className="fh-wb-panel">
            <div className="fh-wb-toolbar">
              <h2>逐台结果</h2>
              <div className="fh-wb-right">
                <SegmentedControl<'all' | 'failed'>
                  value={resultFilter}
                  onChange={setResultFilter}
                  options={[
                    { value: 'all', label: `全部 ${job.serverIds.length}` },
                    { value: 'failed', label: `未取得日志 ${failCount}` },
                  ]}
                />
              </div>
            </div>
            <div className="fh-wb-scroll">
              <table className="fh-wb-table fh-wb-table-servers">
                <thead>
                  <tr>
                    <th>服务器</th>
                    <th>查询状态</th>
                    <th className="fh-wb-optional">返回记录 / 错误码</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleIds.length === 0 ? (
                    <tr>
                      <td colSpan={4} style={{ textAlign: 'center', color: 'var(--fh-muted)' }}>
                        暂无此类结果
                      </td>
                    </tr>
                  ) : (
                    visibleIds.map((id) => {
                      const server = servers.find((s) => s.id === id)
                      const index = job.serverIds.indexOf(id)
                      const done = index < job.doneCount
                      const result = port.queryLogs(id, job.kind, job.minutes)
                      const summary = result.problem
                        ? result.problem.code
                        : `${result.records.length} 条${result.outputTruncated ? ' · 输出已截断' : ' · 时间覆盖不完整'}`

                      return (
                        <tr key={id}>
                          <td>
                            <div className="fh-wb-server-cell">
                              <span className="fh-wb-server-icon">
                                <Icon name="servers" />
                              </span>
                              <div>
                                <b>{id}</b>
                                <small>{server?.label ?? id}</small>
                              </div>
                            </div>
                          </td>
                          <td>
                            {done ? (
                              result.problem ? (
                                <StatusDot label={result.problem.title} tone={result.problem.tone} />
                              ) : (
                                <StatusDot label="查询成功" tone="green" />
                              )
                            ) : (
                              <StatusDot
                                label={
                                  job.cancelled
                                    ? '已取消'
                                    : index === job.doneCount
                                      ? '查询中'
                                      : '待执行'
                                }
                                tone={!job.cancelled && index === job.doneCount ? 'blue' : 'dim'}
                              />
                            )}
                          </td>
                          <td className="fh-wb-optional fh-wb-code">{done ? summary : '—'}</td>
                          <td>
                            {done ? (
                              <Button
                                variant="link"
                                onClick={() => onOpenLogs(id, job.kind, job.minutes)}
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
                {job.cancelled
                  ? '剩余目标已取消，保留已完成的演示查询结果。'
                  : '各目标独立执行。查询被拒绝时不会重试或更换目标补查。'}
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
              onClick={onStart}
            >
              开始巡检
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        <DemoNotice>
          离线演示模式：使用已保存的合成样本模拟逐台巡检进度，不会发起真实 SSH 请求。
        </DemoNotice>

        <section className="fh-wb-panel fh-wb-box">
          <div className="fh-wb-row">
            <h2>巡检项目</h2>
            <SegmentedControl<LogKind>
              value={kind}
              onChange={onChangeKind}
              options={[
                { value: 'access', label: '访问日志' },
                { value: 'error', label: '错误日志' },
              ]}
            />
            <div className="fh-wb-right fh-wb-flex">
              <Icon name="clock" />
              <SelectField<TimeWindowMinutes>
                label="时间范围"
                value={minutes}
                onChange={(val) => onChangeMinutes(Number(val) as TimeWindowMinutes)}
                options={[
                  { value: 15, label: '近 15 分钟' },
                  { value: 30, label: '近 30 分钟' },
                  { value: 60, label: '近 1 小时' },
                ]}
              />
            </div>
          </div>
          <hr />
          <p>
            逐台查询{kind === 'error' ? '错误日志' : '访问日志'}。某台服务器拒绝查询时，跳过该台并继续巡检。
          </p>
        </section>

        <section className="fh-wb-panel">
          <div className="fh-wb-toolbar">
            <h2>选择服务器</h2>
            <Tag>SSH · 只读</Tag>
            <small className="fh-wb-right">
              已选 {selection.size} / {servers.length}
            </small>
          </div>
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
                  <th className="fh-wb-optional">最近查询</th>
                  <th>上次结果</th>
                  <th className="fh-wb-optional">上次快照</th>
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
                            <small>{server.label}</small>
                          </div>
                        </div>
                      </td>
                      <td className="fh-wb-optional">
                        {server.defaultLogKind === 'error' ? '错误日志' : '访问日志'}
                      </td>
                      <td>
                        <StatusDot label={server.outcomeLabel} tone={server.outcomeTone} />
                      </td>
                      <td className="fh-wb-optional">
                        {formatSnapshotClock(server.snapshotTime, timezone)}{' '}
                        {formatTimezoneLabel(timezone)}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          <div className="fh-wb-foot">
            <Icon name="shield" />
            <span>离线模拟，使用已保存的脱敏日志样本。巡检不会连接服务器。</span>
          </div>
        </section>
      </div>
    </>
  )
}
