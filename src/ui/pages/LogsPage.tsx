/**
 * Page 3: 日志中心 (Logs Center) — structured workbench view aligned with FH-05C.
 * Real host-bridged `fast_https_logs` queries land in FH-05E-02.
 */

import { useMemo, useState } from 'react'
import {
  formatSnapshotClock,
  formatTimezoneLabel,
  formatWindowRange,
} from '../../adapters/demo/demo-data'
import type {
  LogKind,
  LogRecord,
  ServerSummary,
  TimeWindowMinutes,
  WorkbenchDataPort,
  WorkbenchPageId,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { Button, DetailList, SearchInput, SelectField } from '../components/Controls'
import { Icon } from '../components/Icons'
import { PageHeader } from '../components/PageHeader'
import { DemoNotice, EmptyState, ProblemPanel } from '../components/StateFeedback'
import { HttpStatusBadge, StatusDot, Tag } from '../components/StatusTag'
import { HTTP_STATUS_COLORS, STATUS_TONE_CLASS } from '../theme/tokens'

export function LogsPage({
  port,
  servers,
  serverId,
  onChangeServer,
  kind,
  onChangeKind,
  minutes,
  onChangeMinutes,
  timezone,
  previousPage,
  onBack,
  onOpenDetail,
  onOpenDiagnosis,
  onOpenScopeDrawer,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  serverId: string
  onChangeServer: (serverId: string) => void
  kind: LogKind
  onChangeKind: (kind: LogKind) => void
  minutes: TimeWindowMinutes
  onChangeMinutes: (minutes: TimeWindowMinutes) => void
  timezone: WorkbenchTimezone
  previousPage: WorkbenchPageId | null
  onBack: () => void
  onOpenDetail: (serverId: string) => void
  onOpenDiagnosis: (serverId: string) => void
  onOpenScopeDrawer: () => void
}) {
  const [statusFilter, setStatusFilter] = useState('')
  const [hostFilter, setHostFilter] = useState('')
  const [term, setTerm] = useState('')
  const [asc, setAsc] = useState(false)
  const [selectedRecordId, setSelectedRecordId] = useState<number>(3)

  const accessResult = useMemo(
    () => port.queryLogs(serverId, 'access', minutes),
    [port, serverId, minutes],
  )
  const errorResult = useMemo(
    () => port.queryLogs(serverId, 'error', minutes),
    [port, serverId, minutes],
  )
  const activeResult = kind === 'error' ? errorResult : accessResult

  const hostOptions = useMemo(() => {
    const hosts = Array.from(new Set(activeResult.records.map((r) => r.host.toLowerCase())))
    return [{ value: '', label: '全部域名' }, ...hosts.map((h) => ({ value: h, label: h }))]
  }, [activeResult.records])

  const filteredRecords = useMemo(() => {
    const q = term.trim().toLowerCase()
    const list = activeResult.records.filter((row) => {
      if (hostFilter && row.host.toLowerCase() !== hostFilter) return false
      if (statusFilter) {
        if (statusFilter === '5xx') {
          if (typeof row.status !== 'number' || row.status < 500) return false
        } else if (String(row.status) !== statusFilter) {
          return false
        }
      }
      if (q && !row.pathOrMessage.toLowerCase().includes(q)) return false
      return true
    })
    return asc ? [...list].reverse() : list
  }, [activeResult.records, asc, hostFilter, statusFilter, term])

  const activeRecord: LogRecord | undefined =
    filteredRecords.find((r) => r.id === selectedRecordId) ?? filteredRecords[0]

  const distribution = useMemo(() => {
    if (kind !== 'access') return []
    return Object.entries(HTTP_STATUS_COLORS)
      .map(([code, color]) => ({
        code,
        color,
        count: activeResult.records.filter((r) => String(r.status) === code).length,
      }))
      .filter((item) => item.count > 0)
  }, [activeResult.records, kind])

  const resetFilters = () => {
    setStatusFilter('')
    setHostFilter('')
    setTerm('')
    setAsc(false)
  }

  const backLabel =
    previousPage === 'overview'
      ? '返回服务器总览'
      : previousPage === 'patrol'
        ? '返回多机巡检'
        : previousPage === 'diagnosis'
          ? '返回故障诊断'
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
                onChangeServer(val)
                resetFilters()
              }}
              options={servers.map((s) => ({ value: s.id, label: s.id }))}
            />
          </>
        }
        actions={
          <>
            <div className="fh-wb-flex">
              <Icon name="clock" />
              <SelectField<TimeWindowMinutes>
                label="时间范围"
                value={minutes}
                onChange={(val) => {
                  onChangeMinutes(Number(val) as TimeWindowMinutes)
                  resetFilters()
                }}
                options={[
                  { value: 15, label: '近 15 分钟' },
                  { value: 30, label: '近 30 分钟' },
                  { value: 60, label: '近 1 小时' },
                ]}
              />
            </div>
            <Button variant="primary" icon="pulse" onClick={() => onOpenDiagnosis(serverId)}>
              故障诊断
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        <DemoNotice>
          当前日志记录与状态分布均为脱敏演示样本（<code>dataMode: demo</code>），仅筛选当前已返回样本，不代表实时服务器日志。
        </DemoNotice>

        <section className="fh-wb-panel">
          <div className="fh-wb-tabrow">
            <button
              type="button"
              className="fh-wb-tab"
              data-active={kind === 'access' ? 'true' : undefined}
              onClick={() => {
                onChangeKind('access')
                resetFilters()
              }}
            >
              <span>访问日志</span>
              {!accessResult.problem ? (
                <span className="fh-wb-counter">{accessResult.records.length}</span>
              ) : null}
            </button>
            <button
              type="button"
              className="fh-wb-tab"
              data-active={kind === 'error' ? 'true' : undefined}
              onClick={() => {
                onChangeKind('error')
                resetFilters()
              }}
            >
              <span>错误日志</span>
              {!errorResult.problem ? (
                <span className="fh-wb-counter">{errorResult.records.length}</span>
              ) : null}
            </button>
            <div className="fh-wb-right fh-wb-flex fh-wb-small">
              <span className="fh-wb-optional">
                12 月 30 日 {formatWindowRange(minutes, timezone)}
              </span>
              {!activeResult.problem ? (
                <Button
                  variant="link"
                  mini
                  icon="info"
                  className={STATUS_TONE_CLASS.amber}
                  onClick={onOpenScopeDrawer}
                >
                  {activeResult.outputTruncated ? '输出已截断' : '时间覆盖不完整'}
                </Button>
              ) : null}
            </div>
          </div>

          {activeResult.problem ? (
            <ProblemPanel
              problem={activeResult.problem}
              onViewServer={() => onOpenDetail(serverId)}
            />
          ) : kind === 'error' ? (
            <div className="fh-wb-summary-logs">
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <Icon name="log" />
                  <span>错误日志</span>
                </div>
                <div className="fh-wb-value">
                  {activeResult.records.length}
                  <small>条</small>
                </div>
              </div>
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <Icon name="clock" />
                  <span>连接超时</span>
                </div>
                <div className="fh-wb-value fh-wb-tone-red">
                  {activeResult.records.filter((r) => r.pathOrMessage.includes('timeout')).length}
                  <small>条</small>
                </div>
              </div>
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <Icon name="block" />
                  <span>连接重置</span>
                </div>
                <div className="fh-wb-value fh-wb-tone-amber">
                  {activeResult.records.filter((r) => r.pathOrMessage.includes('reset')).length}
                  <small>条</small>
                </div>
              </div>
              <div className="fh-wb-metric">
                <p>涉及域名</p>
                <div className="fh-wb-row" style={{ marginTop: 8, gap: 8 }}>
                  {Array.from(new Set(activeResult.records.map((r) => r.host))).map((h) => (
                    <Tag key={h}>{h}</Tag>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="fh-wb-summary-logs">
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <Icon name="log" />
                  <span>访问记录</span>
                </div>
                <div className="fh-wb-value">
                  {activeResult.records.length}
                  <small>条</small>
                </div>
              </div>
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <Icon name="warn" />
                  <span>5xx 请求</span>
                </div>
                <div className="fh-wb-value">
                  {activeResult.records.filter((r) => typeof r.status === 'number' && r.status >= 500).length}
                  <small>条</small>
                </div>
              </div>
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <Icon name="cross" />
                  <span>502 请求</span>
                </div>
                <div className="fh-wb-value fh-wb-tone-red">
                  {activeResult.records.filter((r) => r.status === 502).length}
                  <small>条</small>
                </div>
              </div>
              <div className="fh-wb-metric">
                <div className="fh-wb-metric-caption">
                  <span>状态码分布</span>
                  <small className="fh-wb-right">当前样本</small>
                </div>
                <div className="fh-wb-dist-bar">
                  {distribution.map((item) => (
                    <button
                      key={item.code}
                      type="button"
                      className="fh-wb-dist-seg"
                      title={`筛选 ${item.code} · ${item.count} 条`}
                      aria-label={`筛选 ${item.code}`}
                      style={{ flex: item.count, background: item.color }}
                      onClick={() => setStatusFilter((prev) => (prev === item.code ? '' : item.code))}
                    />
                  ))}
                </div>
                <div className="fh-wb-legend">
                  {distribution.map((item) => (
                    <button
                      key={item.code}
                      type="button"
                      className="fh-wb-swatch"
                      data-active={statusFilter === item.code ? 'true' : undefined}
                      onClick={() => setStatusFilter((prev) => (prev === item.code ? '' : item.code))}
                    >
                      <span className="fh-wb-swatch-box" style={{ background: item.color }} />
                      <span>
                        {item.code} <b>× {item.count}</b>
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}
        </section>

        {!activeResult.problem ? (
          <section className="fh-wb-panel">
            <div className="fh-wb-split-logs">
              <div style={{ minWidth: 0 }}>
                <div className="fh-wb-toolbar">
                  <SearchInput
                    label="搜索已返回记录"
                    placeholder={kind === 'error' ? '搜索错误信息' : '搜索请求路径'}
                    value={term}
                    onChange={setTerm}
                  />
                  {kind === 'access' ? (
                    <SelectField
                      label="状态码"
                      value={statusFilter}
                      onChange={setStatusFilter}
                      options={[
                        { value: '', label: '全部状态码' },
                        { value: '5xx', label: '5xx' },
                        { value: '502', label: '502' },
                        { value: '500', label: '500' },
                        { value: '503', label: '503' },
                        { value: '200', label: '200' },
                      ]}
                    />
                  ) : null}
                  <SelectField
                    label="域名"
                    value={hostFilter}
                    onChange={setHostFilter}
                    options={hostOptions}
                  />
                  <Button onClick={resetFilters}>重置</Button>
                  <small className="fh-wb-right">
                    显示 {filteredRecords.length} / {activeResult.records.length} 条
                  </small>
                </div>

                {filteredRecords.length === 0 ? (
                  <EmptyState
                    title="当前样本无匹配记录"
                    description={`仅筛选已返回的 ${activeResult.records.length} 条记录，未覆盖完整时间范围。`}
                    action={<Button onClick={resetFilters}>清除筛选</Button>}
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
                          <th>{kind === 'error' ? '级别' : '状态码'}</th>
                          {kind === 'access' ? <th className="fh-wb-optional">方法</th> : null}
                          <th>{kind === 'error' ? '错误信息' : '请求路径'}</th>
                          <th className="fh-wb-optional">请求主机</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredRecords.map((row) => (
                          <tr
                            key={row.id}
                            data-selected={activeRecord?.id === row.id ? 'true' : undefined}
                            onClick={() => setSelectedRecordId(row.id)}
                          >
                            <td>{formatSnapshotClock(row.time, timezone)}</td>
                            <td>
                              <HttpStatusBadge status={row.status} />
                            </td>
                            {kind === 'access' ? (
                              <td className="fh-wb-optional fh-wb-code">{row.method}</td>
                            ) : null}
                            <td className="fh-wb-mono">{row.pathOrMessage}</td>
                            <td className="fh-wb-optional">
                              {row.hostRedacted ? (
                                <span className="fh-wb-tone-dim">{row.host}</span>
                              ) : (
                                row.host
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <aside className="fh-wb-side">
                {activeRecord ? (
                  <>
                    <div className="fh-wb-row">
                      <h2>记录详情</h2>
                      <span className="fh-wb-right">
                        <Tag>{kind}</Tag>
                      </span>
                    </div>
                    <DetailList
                      items={[
                        {
                          label: '时间',
                          value: (
                            <>
                              {formatSnapshotClock(activeRecord.time, timezone)}{' '}
                              <small>{formatTimezoneLabel(timezone)}</small>
                            </>
                          ),
                        },
                        {
                          label: kind === 'error' ? '级别' : '状态码',
                          value: <HttpStatusBadge status={activeRecord.status} />,
                        },
                        { label: '请求主机', value: activeRecord.host },
                        ...(kind === 'error'
                          ? [{ label: '错误信息', value: <code>{activeRecord.pathOrMessage}</code> }]
                          : [
                              { label: '请求方法', value: activeRecord.method },
                              {
                                label: '请求路径',
                                value: (
                                  <>
                                    <code>{activeRecord.pathOrMessage}</code>
                                    {activeRecord.queryStripped ? (
                                      <small> 查询串已隐藏</small>
                                    ) : null}
                                  </>
                                ),
                              },
                              {
                                label: '客户端 IP',
                                value: <span className="fh-wb-tone-dim">已脱敏</span>,
                              },
                            ]),
                      ]}
                    />
                    <hr />
                    {kind === 'error' ? (
                      <>
                        <h3>错误说明</h3>
                        <p style={{ marginTop: 8 }}>{activeRecord.errorExplanation}</p>
                      </>
                    ) : activeResult.outputTruncated ? (
                      <>
                        <h3>输出已截断</h3>
                        <p style={{ marginTop: 8 }}>
                          仅展示返回的 {activeResult.records.length} 条记录，无法据此推断全部请求的状态分布。
                        </p>
                      </>
                    ) : (
                      (() => {
                        const related = errorResult.records.find(
                          (e) => e.host.toLowerCase() === activeRecord.host.toLowerCase(),
                        )
                        return (
                          <>
                            <div className="fh-wb-row">
                              <h3>同域名错误日志</h3>
                              <small className="fh-wb-right">来自快照</small>
                            </div>
                            {related ? (
                              <>
                                <div className="fh-wb-evidence">
                                  <div className="fh-wb-flex fh-wb-small">
                                    <StatusDot
                                      label={formatSnapshotClock(related.time, timezone)}
                                      tone="red"
                                    />
                                    <span className="fh-wb-right">{related.host}</span>
                                  </div>
                                  <p className="fh-wb-mono" style={{ color: 'var(--fh-text)' }}>
                                    {related.pathOrMessage}
                                  </p>
                                </div>
                                <p style={{ marginTop: 8 }}>
                                  缺少请求 ID，无法确认两条记录属于同一次请求。
                                </p>
                              </>
                            ) : (
                              <p style={{ marginTop: 8 }}>
                                {activeRecord.hostRedacted
                                  ? '请求主机已脱敏，无法按域名关联错误日志。'
                                  : '当前错误日志样本中未找到同域记录。'}
                              </p>
                            )}
                          </>
                        )
                      })()
                    )}
                  </>
                ) : (
                  <p>选择一条记录查看详情</p>
                )}
              </aside>
            </div>

            <div className="fh-wb-foot">
              <Icon name="shield" />
              <span>
                已脱敏 · 仅活动文件
                {activeResult.skippedNonJsonLines
                  ? ` · 跳过 ${activeResult.skippedNonJsonLines} 行非 JSON 记录`
                  : ''}
                {' · '}筛选仅作用于当前样本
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
