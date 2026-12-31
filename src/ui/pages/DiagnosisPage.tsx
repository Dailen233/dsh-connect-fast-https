/**
 * Page 4: 故障诊断 (Diagnosis) — structured timeline and evidence view aligned with FH-05C.
 */

import { useMemo, useState } from 'react'
import {
  formatSnapshotClock,
  formatTimezoneLabel,
  formatWindowRange,
} from '../../adapters/demo/demo-data'
import type {
  LogKind,
  ServerSummary,
  WorkbenchDataPort,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { Button, KeyValueList, SelectField } from '../components/Controls'
import { MetricStrip } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { DemoNotice } from '../components/StateFeedback'
import { HttpStatusBadge, StatusDot } from '../components/StatusTag'
import { STATUS_TONE_CLASS } from '../theme/tokens'

export function DiagnosisPage({
  port,
  servers,
  serverId,
  onChangeServer,
  timezone,
  onOpenDetail,
  onOpenLogs,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  serverId: string
  onChangeServer: (serverId: string) => void
  timezone: WorkbenchTimezone
  onOpenDetail: (serverId: string) => void
  onOpenLogs: (serverId: string, kind: LogKind) => void
}) {
  const [selectedEventId, setSelectedEventId] = useState<number>(2)

  const server = servers.find((s) => s.id === serverId) ?? servers[0]
  const diagnosis = useMemo(() => port.getDiagnosis(serverId), [port, serverId])
  const selectedEvent =
    diagnosis.events.find((e) => e.id === selectedEventId) ?? diagnosis.events[0]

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
              onChangeServer(val)
              setSelectedEventId(2)
            }}
            options={servers.map((s) => ({ value: s.id, label: s.id }))}
          />
        }
        actions={
          <>
            <Button icon="servers" onClick={() => onOpenDetail(serverId)}>
              服务器详情
            </Button>
            <Button
              variant="primary"
              icon="log"
              onClick={() => onOpenLogs(serverId, server?.defaultLogKind ?? 'access')}
            >
              查看日志
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        <DemoNotice>
          诊断时间线与关联证据为离线示例（<code>dataMode: demo</code>），仅展示分析结构，未连接实时服务或模型。
        </DemoNotice>

        {diagnosis.events.length === 0 ? (
          <div className="fh-wb-split">
            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>最近查询</h2>
                <small>
                  {formatSnapshotClock(server?.snapshotTime ?? '32', timezone)}{' '}
                  {formatTimezoneLabel(timezone)}
                </small>
              </div>
              <div className="fh-wb-box">
                <KeyValueList
                  items={[
                    {
                      key: '查询项目',
                      value: server?.defaultLogKind === 'error' ? '错误日志' : '访问日志',
                    },
                    {
                      key: '结果',
                      value: (
                        <StatusDot
                          label={server?.outcomeLabel ?? '未知'}
                          tone={server?.outcomeTone ?? 'dim'}
                        />
                      ),
                    },
                    { key: '返回信息', value: server?.outcomeSummary ?? '—' },
                  ]}
                />
                <p style={{ marginTop: 10 }}>{server?.outcomeExplain}</p>
                <hr />
                <Button
                  variant="link"
                  icon="log"
                  onClick={() => onOpenLogs(serverId, server?.defaultLogKind ?? 'access')}
                >
                  查看查询结果
                </Button>
              </div>
            </section>

            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>诊断范围</h2>
              </div>
              <div className="fh-wb-box">
                <h2>{diagnosis.adviceTitle}</h2>
                <p style={{ marginTop: 8 }}>{diagnosis.adviceBody}</p>
              </div>
            </section>
          </div>
        ) : (
          <>
            <MetricStrip
              items={[
                { icon: 'log', label: '访问记录', value: diagnosis.accessCount, unit: '条' },
                {
                  icon: 'warn',
                  label: '502 请求',
                  value: diagnosis.error502Count,
                  unit: '条',
                  tone: 'red',
                },
                {
                  icon: 'pulse',
                  label: '上游连接错误',
                  value: diagnosis.upstreamErrorCount,
                  unit: '条',
                  tone: 'amber',
                },
                {
                  icon: 'clock',
                  label: '时间覆盖',
                  value: diagnosis.rangeComplete ? '完整' : '不完整',
                  tone: diagnosis.rangeComplete ? 'green' : 'amber',
                },
              ]}
            />

            <div className="fh-wb-split">
              <section className="fh-wb-panel">
                <div className="fh-wb-bar">
                  <h2>事件时间线</h2>
                  <small>{formatWindowRange(30, timezone)}</small>
                </div>
                <div>
                  {diagnosis.events.map((event) => {
                    const active = selectedEvent?.id === event.id
                    return (
                      <button
                        key={event.id}
                        type="button"
                        className="fh-wb-line-item"
                        data-active={active ? 'true' : undefined}
                        aria-pressed={active}
                        onClick={() => setSelectedEventId(event.id)}
                      >
                        <span>{formatSnapshotClock(event.time, timezone)}</span>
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
                          <HttpStatusBadge status={502} />
                        )}
                      </button>
                    )
                  })}
                </div>
              </section>

              <div className="fh-wb-stack">
                {selectedEvent ? (
                  <section className="fh-wb-panel">
                    <div className="fh-wb-bar">
                      <h2>事件详情</h2>
                      <small>{selectedEvent.kind === 'error' ? '错误日志' : '访问日志'}</small>
                    </div>
                    <div className="fh-wb-box">
                      <h2>{selectedEvent.detailTitle}</h2>
                      <KeyValueList
                        items={[
                          {
                            key: '时间',
                            value: `${formatSnapshotClock(selectedEvent.time, timezone)} ${formatTimezoneLabel(timezone)}`,
                          },
                          { key: '请求主机', value: selectedEvent.host },
                          {
                            key: selectedEvent.kind === 'error' ? '错误信息' : '请求路径',
                            value: selectedEvent.title,
                          },
                        ]}
                      />
                      <div className="fh-wb-evidence">
                        <p>{selectedEvent.evidenceNote}</p>
                      </div>
                      <hr />
                      <Button
                        variant="link"
                        icon="log"
                        onClick={() => onOpenLogs(serverId, selectedEvent.kind)}
                      >
                        查看脱敏记录
                      </Button>
                    </div>
                  </section>
                ) : null}

                <section className="fh-wb-panel">
                  <div className="fh-wb-bar">
                    <h2>排查建议</h2>
                  </div>
                  <div className="fh-wb-box">
                    <b>{diagnosis.adviceTitle}</b>
                    <p style={{ marginTop: 8 }}>{diagnosis.adviceBody}</p>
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
