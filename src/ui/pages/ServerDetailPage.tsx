/**
 * Page 5: 服务器详情 (Server Detail) — entered from overview rows, logs, or settings.
 */

import { useMemo, useState } from 'react'
import { formatSnapshotClock, formatTimezoneLabel } from '../../adapters/demo/demo-data'
import type {
  LogKind,
  ServerSummary,
  WorkbenchDataPort,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { Button, KeyValueList, SegmentedControl, SelectField } from '../components/Controls'
import { MetricStrip } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { DemoNotice } from '../components/StateFeedback'
import { StatusDot } from '../components/StatusTag'

type DetailTab = 'metrics' | 'sites' | 'certs'

export function ServerDetailPage({
  port,
  servers,
  serverId,
  onChangeServer,
  timezone,
  onBackOverview,
  onOpenDiagnosis,
  onOpenLogs,
  onOpenSettings,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  serverId: string
  onChangeServer: (serverId: string) => void
  timezone: WorkbenchTimezone
  onBackOverview: () => void
  onOpenDiagnosis: (serverId: string) => void
  onOpenLogs: (serverId: string, kind: LogKind) => void
  onOpenSettings: (serverId: string) => void
}) {
  const [tab, setTab] = useState<DetailTab>('metrics')
  const server = servers.find((s) => s.id === serverId) ?? servers[0]
  const detail = useMemo(() => port.getServerDetail(serverId), [port, serverId])

  const recentQueryCard = (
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
  )

  return (
    <>
      <PageHeader
        title="服务器详情"
        context={
          <SelectField
            label="目标服务器"
            plain
            value={serverId}
            onChange={(val) => {
              onChangeServer(val)
              setTab('metrics')
            }}
            options={servers.map((s) => ({ value: s.id, label: s.id }))}
          />
        }
        actions={
          <>
            <Button onClick={onBackOverview}>返回总览</Button>
            <Button variant="primary" icon="pulse" onClick={() => onOpenDiagnosis(serverId)}>
              故障诊断
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        <DemoNotice>
          当前详情信息为 FH-05C 演示快照，真实 <code>service</code>、<code>runtime</code>、
          <code>config</code>、<code>site</code>、<code>cert</code> 只读查询将在后续阶段接入。
        </DemoNotice>

        {detail.hasExtendedSnapshot ? (
          <MetricStrip
            items={[
              {
                icon: 'pulse',
                label: '运行时',
                value: detail.runtimeStatus?.label ?? '未知',
                tone: detail.runtimeStatus?.tone,
              },
              {
                icon: 'shield',
                label: '服务状态',
                value: detail.serviceStatus?.label ?? '未知',
              },
              {
                icon: 'ok',
                label: '配置校验',
                value: detail.configValidation?.label ?? '未知',
                tone: detail.configValidation?.tone,
              },
              {
                icon: 'servers',
                label: '返回站点',
                value: detail.siteCount ?? 0,
                unit: '个',
              },
            ]}
          />
        ) : null}

        <div className="fh-wb-split">
          <div className="fh-wb-stack">
            {detail.hasExtendedSnapshot ? (
              <>
                <section className="fh-wb-panel">
                  <div className="fh-wb-bar">
                    <h2>服务器信息</h2>
                    <small>{detail.cliVersion}</small>
                  </div>
                  <div className="fh-wb-box">
                    <div style={{ marginBottom: 14 }}>
                      <SegmentedControl<DetailTab>
                        value={tab}
                        onChange={setTab}
                        options={[
                          { value: 'metrics', label: '运行指标' },
                          { value: 'sites', label: '站点' },
                          { value: 'certs', label: '证书' },
                        ]}
                      />
                    </div>
                    {tab === 'metrics' && detail.metrics ? (
                      <>
                        <KeyValueList
                          items={[
                            { key: '进程 ID', value: String(detail.metrics.pid) },
                            {
                              key: '启动时间',
                              value: formatSnapshotClock(
                                detail.metrics.startedAt,
                                timezone,
                                16,
                                8,
                              ),
                            },
                            { key: '累计请求', value: String(detail.metrics.totalRequests) },
                            { key: '累计接入连接', value: String(detail.metrics.totalAccepted) },
                          ]}
                        />
                        <p style={{ marginTop: 10 }}>{detail.metrics.note}</p>
                      </>
                    ) : tab === 'sites' && detail.sites ? (
                      detail.sites.map((site) => (
                        <div key={site.name}>
                          <KeyValueList
                            items={[
                              { key: '站点', value: site.name },
                              { key: '域名', value: site.serverName },
                              { key: '监听端口', value: String(site.port) },
                              {
                                key: '状态',
                                value: (
                                  <StatusDot
                                    label={site.enabled ? '已启用' : '未启用'}
                                    tone={site.enabled ? 'green' : 'dim'}
                                  />
                                ),
                              },
                            ]}
                          />
                          <p style={{ marginTop: 10 }}>{site.note}</p>
                        </div>
                      ))
                    ) : (
                      <div>
                        <h3>暂无证书快照</h3>
                        <p style={{ marginTop: 8 }}>{detail.certNote}</p>
                      </div>
                    )}
                  </div>
                </section>

                {detail.serviceStatus ? (
                  <section className="fh-wb-panel">
                    <div className="fh-wb-bar">
                      <h2>服务状态</h2>
                    </div>
                    <div className="fh-wb-box">
                      <div className="fh-wb-row">
                        <StatusDot label="命令被拒绝" tone="amber" />
                        <code>{detail.serviceStatus.problemCode}</code>
                      </div>
                      <p style={{ marginTop: 10 }}>{detail.serviceStatus.explanation}</p>
                    </div>
                  </section>
                ) : null}
              </>
            ) : (
              recentQueryCard
            )}
          </div>

          <div className="fh-wb-stack">
            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>连接信息</h2>
              </div>
              <div className="fh-wb-box">
                <KeyValueList
                  items={[
                    { key: '名称', value: server?.label ?? serverId },
                    { key: '连接方式', value: server?.mode === 'local' ? '本机' : 'SSH' },
                    { key: '授权范围', value: '只读' },
                    {
                      key: '快照时间',
                      value: `${formatSnapshotClock(server?.snapshotTime ?? '32', timezone)} ${formatTimezoneLabel(timezone)}`,
                    },
                  ]}
                />
                <hr />
                <Button variant="link" onClick={() => onOpenSettings(serverId)}>
                  查看连接设置
                </Button>
              </div>
            </section>
            {detail.hasExtendedSnapshot ? recentQueryCard : null}
          </div>
        </div>
      </div>
    </>
  )
}
