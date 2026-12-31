/**
 * Page 5: 服务器详情 (Server Detail) — six independent read-only dimensions
 * (probe, service, runtime, configTest, siteList, certList).
 * Failure in one dimension never erases data returned by other authorized checks.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import {
  createIdleState,
  isAbortError,
  type AsyncState,
  type CertListData,
  type ConfigTestData,
  type LogKind,
  type OperationResult,
  type ProbeData,
  type RuntimeStatusData,
  type ServerObservation,
  type ServerSummary,
  type ServiceStatusData,
  type SiteListData,
  type WorkbenchDataPort,
  type WorkbenchTimezone,
} from '../../contracts/workbench'
import { describeError, formatTimestamp, formatTimezoneLabel } from '../utils/format'
import { Button, KeyValueList, SegmentedControl, SelectField } from '../components/Controls'
import { MetricStrip } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { EmptyState, InfoBanner, ProblemPanel, SkeletonLines } from '../components/StateFeedback'
import { StatusDot } from '../components/StatusTag'

type DetailTab = 'metrics' | 'sites' | 'certs'

interface DetailStates {
  serverId: string
  probe: AsyncState<OperationResult<ProbeData>>
  service: AsyncState<OperationResult<ServiceStatusData>>
  runtime: AsyncState<OperationResult<RuntimeStatusData>>
  configTest: AsyncState<OperationResult<ConfigTestData>>
  sites: AsyncState<OperationResult<SiteListData>>
  certs: AsyncState<OperationResult<CertListData>>
}

function emptyDetailStates(serverId: string): DetailStates {
  return {
    serverId,
    probe: createIdleState(),
    service: createIdleState(),
    runtime: createIdleState(),
    configTest: createIdleState(),
    sites: createIdleState(),
    certs: createIdleState(),
  }
}

const DETAIL_KEYS = ['probe', 'service', 'runtime', 'configTest', 'sites', 'certs'] as const
type DetailDimensionKey = (typeof DETAIL_KEYS)[number]

function summarizeDetailObservation(
  targetId: string,
  detailStates: DetailStates,
  observedAt: string,
): ServerObservation {
  let okCount = 0
  let errCount = 0
  let cancelCount = 0
  let firstErrorCode: string | undefined
  for (const key of DETAIL_KEYS) {
    const st = detailStates[key]
    if (st.phase === 'success') okCount++
    else if (st.phase === 'error') {
      errCount++
      if (!firstErrorCode && st.error?.code) firstErrorCode = st.error.code
    } else if (st.phase === 'cancelled') {
      cancelCount++
    }
  }

  if (okCount === DETAIL_KEYS.length) {
    return {
      serverId: targetId,
      source: 'detail',
      label: '服务器详情',
      status: 'ok',
      tone: 'green',
      summary: `六维查询全部完成（${okCount}/6）`,
      observedAt,
    }
  }
  if (okCount === 0 && errCount > 0) {
    return {
      serverId: targetId,
      source: 'detail',
      label: '服务器详情',
      status: 'error',
      tone: 'red',
      summary: `六维查询全部失败（0/6，失败 ${errCount}${cancelCount > 0 ? ` / 取消 ${cancelCount}` : ''}）`,
      errorCode: firstErrorCode,
      observedAt,
    }
  }
  if (okCount === 0 && errCount === 0 && cancelCount > 0) {
    return {
      serverId: targetId,
      source: 'detail',
      label: '服务器详情',
      status: 'cancelled',
      tone: 'dim',
      summary: `六维刷新已取消（取消 ${cancelCount}/6）`,
      observedAt,
    }
  }
  const parts = [`成功 ${okCount}`]
  if (errCount > 0) parts.push(`失败 ${errCount}`)
  if (cancelCount > 0) parts.push(`取消 ${cancelCount}`)
  const pending = DETAIL_KEYS.length - okCount - errCount - cancelCount
  if (pending > 0) parts.push(`未完成 ${pending}`)
  return {
    serverId: targetId,
    source: 'detail',
    label: '服务器详情',
    status: 'partial',
    tone: 'amber',
    summary: `部分完成（${parts.join(' / ')}）`,
    errorCode: firstErrorCode,
    observedAt,
  }
}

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
  onRecordObservation,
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
  onRecordObservation: (obs: ServerObservation) => void
}) {
  const [tab, setTab] = useState<DetailTab>('metrics')
  const [states, setStates] = useState<DetailStates>(() => emptyDetailStates(serverId))

  const abortRef = useRef<AbortController | null>(null)
  const seqRef = useRef(0)
  const statesRef = useRef<DetailStates>(emptyDetailStates(serverId))

  const commitDimension = useCallback(
    (
      targetId: string,
      key: DetailDimensionKey,
      nextState: AsyncState<OperationResult<unknown>>,
    ) => {
      const base = statesRef.current.serverId === targetId ? statesRef.current : emptyDetailStates(targetId)
      const next = { ...base, [key]: nextState } as DetailStates
      statesRef.current = next
      setStates(next)
      return next
    },
    [],
  )

  const runDimension = useCallback(
    async <T,>(
      targetId: string,
      seq: number,
      signal: AbortSignal,
      key: DetailDimensionKey,
      invoke: () => Promise<OperationResult<T>>,
      reportAggregate = false,
    ) => {
      const prevDim =
        statesRef.current.serverId === targetId
          ? (statesRef.current[key] as AsyncState<OperationResult<unknown>>)
          : createIdleState<OperationResult<unknown>>()
      commitDimension(targetId, key, {
        phase: 'loading',
        data: prevDim.data,
        error: null,
        updatedAt: prevDim.updatedAt,
      })
      try {
        const res = await invoke()
        if (signal.aborted || seq !== seqRef.current) return
        const next = commitDimension(targetId, key, {
          phase: res.success ? 'success' : 'error',
          data: res,
          error: res.success ? null : res.error,
          updatedAt: res.observedAt,
        })
        if (reportAggregate) {
          onRecordObservation(summarizeDetailObservation(targetId, next, res.observedAt))
        }
      } catch (error) {
        if (signal.aborted || seq !== seqRef.current) return
        if (isAbortError(error, signal)) {
          const prev =
            statesRef.current.serverId === targetId
              ? (statesRef.current[key] as AsyncState<OperationResult<unknown>>)
              : createIdleState<OperationResult<unknown>>()
          const next = commitDimension(targetId, key, { ...prev, phase: 'cancelled' })
          if (reportAggregate) {
            onRecordObservation(summarizeDetailObservation(targetId, next, new Date().toISOString()))
          }
          return
        }
        const message = error instanceof Error ? error.message : '查询失败'
        const now = new Date().toISOString()
        const next = commitDimension(targetId, key, {
          phase: 'error',
          data: null,
          error: { code: 'CONNECTION_FAILED', message },
          updatedAt: now,
        })
        if (reportAggregate) {
          onRecordObservation(summarizeDetailObservation(targetId, next, now))
        }
      }
    },
    [commitDimension, onRecordObservation],
  )

  const loadAll = useCallback(
    async (targetId: string) => {
      if (!targetId) return
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      const seq = ++seqRef.current

      const fresh = emptyDetailStates(targetId)
      statesRef.current = fresh
      setStates(fresh)

      await Promise.allSettled([
        runDimension(targetId, seq, controller.signal, 'probe', () =>
          port.probeServer(targetId, controller.signal),
        ),
        runDimension(targetId, seq, controller.signal, 'service', () =>
          port.getServiceStatus(targetId, controller.signal),
        ),
        runDimension(targetId, seq, controller.signal, 'runtime', () =>
          port.getRuntimeStatus(targetId, controller.signal),
        ),
        runDimension(targetId, seq, controller.signal, 'configTest', () =>
          port.getConfigTest(targetId, controller.signal),
        ),
        runDimension(targetId, seq, controller.signal, 'sites', () =>
          port.getSiteList(targetId, controller.signal),
        ),
        runDimension(targetId, seq, controller.signal, 'certs', () =>
          port.getCertList(targetId, controller.signal),
        ),
      ])

      if (!controller.signal.aborted && seq === seqRef.current) {
        onRecordObservation(
          summarizeDetailObservation(targetId, statesRef.current, new Date().toISOString()),
        )
      }
    },
    [onRecordObservation, port, runDimension],
  )

  const cancelRefresh = useCallback(() => {
    abortRef.current?.abort()
    const base = statesRef.current
    if (base.serverId !== serverId) return
    const mark = <T,>(dim: AsyncState<T>): AsyncState<T> =>
      dim.phase === 'loading' || dim.phase === 'idle' ? { ...dim, phase: 'cancelled' } : dim
    const next: DetailStates = {
      serverId: base.serverId,
      probe: mark(base.probe),
      service: mark(base.service),
      runtime: mark(base.runtime),
      configTest: mark(base.configTest),
      sites: mark(base.sites),
      certs: mark(base.certs),
    }
    statesRef.current = next
    setStates(next)
    onRecordObservation(summarizeDetailObservation(serverId, next, new Date().toISOString()))
  }, [onRecordObservation, serverId])

  useEffect(() => {
    if (!serverId) return
    void loadAll(serverId)
    return () => {
      abortRef.current?.abort()
    }
  }, [loadAll, serverId])

  const retryOne = (key: DetailDimensionKey) => {
    const controller =
      abortRef.current && !abortRef.current.signal.aborted
        ? abortRef.current
        : new AbortController()
    abortRef.current = controller
    const seq = seqRef.current
    switch (key) {
      case 'probe':
        void runDimension(
          serverId,
          seq,
          controller.signal,
          'probe',
          () => port.probeServer(serverId, controller.signal),
          true,
        )
        break
      case 'service':
        void runDimension(
          serverId,
          seq,
          controller.signal,
          'service',
          () => port.getServiceStatus(serverId, controller.signal),
          true,
        )
        break
      case 'runtime':
        void runDimension(
          serverId,
          seq,
          controller.signal,
          'runtime',
          () => port.getRuntimeStatus(serverId, controller.signal),
          true,
        )
        break
      case 'configTest':
        void runDimension(
          serverId,
          seq,
          controller.signal,
          'configTest',
          () => port.getConfigTest(serverId, controller.signal),
          true,
        )
        break
      case 'sites':
        void runDimension(
          serverId,
          seq,
          controller.signal,
          'sites',
          () => port.getSiteList(serverId, controller.signal),
          true,
        )
        break
      case 'certs':
        void runDimension(
          serverId,
          seq,
          controller.signal,
          'certs',
          () => port.getCertList(serverId, controller.signal),
          true,
        )
        break
    }
  }

  const server = servers.find((s) => s.id === serverId)
  const current = states.serverId === serverId ? states : emptyDetailStates(serverId)

  const runtimeData = current.runtime.data?.success ? current.runtime.data.data : null
  const serviceData = current.service.data?.success ? current.service.data.data : null
  const configData = current.configTest.data?.success ? current.configTest.data.data : null
  const probeData = current.probe.data?.success ? current.probe.data.data : null
  const siteList = current.sites.data?.success && Array.isArray(current.sites.data.data?.sites)
    ? current.sites.data.data.sites
    : null
  const certListRaw = current.certs.data?.success ? current.certs.data.data : null
  const certList = certListRaw
    ? Array.isArray(certListRaw.certs)
      ? certListRaw.certs
      : Array.isArray(certListRaw.certificates)
        ? certListRaw.certificates
        : []
    : null

  const runtimeStateText = runtimeData
    ? typeof runtimeData.state === 'string' && runtimeData.state
      ? runtimeData.state
      : typeof runtimeData.status === 'string' && runtimeData.status
        ? runtimeData.status
        : runtimeData.running
          ? 'running'
          : 'unknown'
    : ''
  const runtimeReqTotal = runtimeData?.requests?.total ?? runtimeData?.req_total ?? null
  const runtimeReqActive = runtimeData?.requests?.active ?? null
  const runtimeConnAccepted =
    runtimeData?.connections?.accepted_total ??
    runtimeData?.conn_accepted ??
    runtimeData?.accepted_total ??
    null
  const runtimeConnActive = runtimeData?.connections?.active ?? runtimeData?.active_connections ?? null

  const runtimeStripValue =
    current.runtime.phase === 'loading'
      ? '查询中'
      : runtimeData
        ? runtimeStateText
        : current.runtime.error
          ? current.runtime.error.code
          : '未检测'

  const serviceStripValue =
    current.service.phase === 'loading'
      ? '查询中'
      : serviceData
        ? String(serviceData.status ?? (serviceData.running ? 'running' : 'unknown'))
        : current.service.error
          ? '不可用'
          : '未检测'

  const configErrorCode = current.configTest.error?.code
  const configTestFailed =
    (configData !== null && configData.valid === false) || configErrorCode === 'CONFIG_INVALID'
  const configStripValue =
    current.configTest.phase === 'loading'
      ? '查询中'
      : current.configTest.phase === 'cancelled'
        ? '已取消'
        : configData
          ? configData.valid
            ? '通过'
            : '校验未通过'
          : configErrorCode === 'CONFIG_INVALID'
            ? '校验未通过'
            : current.configTest.error
              ? '无法执行'
              : '未检测'

  const anyLoading =
    current.probe.phase === 'loading' ||
    current.service.phase === 'loading' ||
    current.runtime.phase === 'loading' ||
    current.configTest.phase === 'loading' ||
    current.sites.phase === 'loading' ||
    current.certs.phase === 'loading'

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
            {anyLoading ? (
              <Button icon="stop" onClick={cancelRefresh}>
                取消刷新
              </Button>
            ) : (
              <Button disabled={!serverId} onClick={() => void loadAll(serverId)}>
                刷新全部
              </Button>
            )}
            <Button variant="primary" icon="pulse" disabled={!serverId} onClick={() => onOpenDiagnosis(serverId)}>
              故障诊断
            </Button>
          </>
        }
      />

      <div className="fh-wb-stack">
        {port.dataMode === 'demo' ? (
          <InfoBanner tone="blue">当前为演示模式，详情快照不是真实服务器数据。</InfoBanner>
        ) : null}

        <MetricStrip
          items={[
            {
              icon: 'pulse',
              label: '运行时快照',
              value: runtimeStripValue,
              tone:
                runtimeStripValue === 'running'
                  ? 'green'
                  : current.runtime.error
                    ? 'amber'
                    : 'dim',
            },
            {
              icon: 'shield',
              label: '服务状态',
              value: serviceStripValue,
              tone:
                serviceStripValue === 'running'
                  ? 'green'
                  : serviceStripValue === 'stopped' || current.service.error
                    ? 'amber'
                    : 'dim',
            },
            {
              icon: 'ok',
              label: '配置校验',
              value: configStripValue,
              tone:
                configData?.valid
                  ? 'green'
                  : configTestFailed
                    ? 'amber'
                    : current.configTest.error
                      ? 'red'
                      : 'dim',
            },
            {
              icon: 'servers',
              label: '返回站点',
              value:
                current.sites.phase === 'loading'
                  ? '…'
                  : siteList !== null
                    ? siteList.length
                    : '未取得',
              unit: siteList !== null ? '个' : undefined,
            },
          ]}
        />

        <div className="fh-wb-split">
          <div className="fh-wb-stack">
            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>服务器信息</h2>
                <small>
                  {probeData?.cli_version
                    ? `CLI ${probeData.cli_version}`
                    : current.probe.phase === 'loading'
                      ? '探测版本中...'
                      : '版本未取得'}
                </small>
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

                {tab === 'metrics' ? (
                  current.runtime.phase === 'loading' ? (
                    <SkeletonLines rows={4} />
                  ) : current.runtime.phase === 'error' && current.runtime.error ? (
                    <ProblemPanel
                      code={current.runtime.error.code}
                      message={current.runtime.error.message}
                      onRetry={() => retryOne('runtime')}
                    />
                  ) : runtimeData ? (
                    <>
                      <KeyValueList
                        items={[
                          { key: '运行状态', value: runtimeStateText || '—' },
                          { key: '进程 ID', value: runtimeData.pid != null ? String(runtimeData.pid) : '—' },
                          {
                            key: '启动时间',
                            value: runtimeData.started_at
                              ? formatTimestamp(runtimeData.started_at, timezone, { includeDate: true })
                              : '—',
                          },
                          {
                            key: '累计请求',
                            value: runtimeReqTotal != null ? String(runtimeReqTotal) : '—',
                          },
                          ...(runtimeReqActive != null
                            ? [{ key: '当前活跃请求', value: String(runtimeReqActive) }]
                            : []),
                          {
                            key: '累计接入连接',
                            value: runtimeConnAccepted != null ? String(runtimeConnAccepted) : '—',
                          },
                          ...(runtimeConnActive != null
                            ? [{ key: '当前活跃连接', value: String(runtimeConnActive) }]
                            : []),
                        ]}
                      />
                    </>
                  ) : (
                    <EmptyState icon="pulse" title="暂无运行指标" description="点击刷新全部以获取快照。" />
                  )
                ) : tab === 'sites' ? (
                  current.sites.phase === 'loading' ? (
                    <SkeletonLines rows={4} />
                  ) : current.sites.phase === 'error' && current.sites.error ? (
                    <ProblemPanel
                      code={current.sites.error.code}
                      message={current.sites.error.message}
                      onRetry={() => retryOne('sites')}
                    />
                  ) : siteList && siteList.length > 0 ? (
                    <div className="fh-wb-stack">
                      {siteList.map((site, idx) => (
                        <div key={site.name ?? idx} className="fh-wb-evidence" style={{ marginTop: 0 }}>
                          <KeyValueList
                            items={[
                              { key: '站点名', value: site.name ?? '—' },
                              { key: '域名', value: site.server_name ?? '—' },
                              { key: '监听', value: String(site.listen ?? site.port ?? '—') },
                              {
                                key: '状态',
                                value: (
                                  <StatusDot
                                    label={site.enabled === false ? '未启用' : '已启用'}
                                    tone={site.enabled === false ? 'dim' : 'green'}
                                  />
                                ),
                              },
                            ]}
                          />
                        </div>
                      ))}
                    </div>
                  ) : (
                    <EmptyState icon="servers" title="站点列表为空" description="远端合法返回 0 个站点。" />
                  )
                ) : current.certs.phase === 'loading' ? (
                  <SkeletonLines rows={4} />
                ) : current.certs.phase === 'error' && current.certs.error ? (
                  <ProblemPanel
                    code={current.certs.error.code}
                    message={current.certs.error.message}
                    onRetry={() => retryOne('certs')}
                  />
                ) : certList && certList.length > 0 ? (
                  <div className="fh-wb-stack">
                    {certList.map((cert, idx) => (
                      <div key={cert.domain ?? idx} className="fh-wb-evidence" style={{ marginTop: 0 }}>
                        <KeyValueList
                          items={[
                            {
                              key: '域名',
                              value: cert.domain ?? cert.domains?.join(', ') ?? '—',
                            },
                            { key: '状态', value: cert.status ?? '—' },
                            {
                              key: '到期时间',
                              value: cert.expires_at ?? cert.not_after ?? '—',
                            },
                            {
                              key: '剩余天数',
                              value: cert.days_left != null ? `${cert.days_left} 天` : '—',
                            },
                          ]}
                        />
                      </div>
                    ))}
                  </div>
                ) : (
                  <EmptyState
                    icon="shield"
                    title="未返回证书"
                    description="当前目标返回空证书列表（例如纯 HTTP 配置），不代表 TLS 已禁用。"
                  />
                )}
              </div>
            </section>

            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>服务状态（独立维度）</h2>
                <Button variant="link" mini onClick={() => retryOne('service')}>
                  单独重试
                </Button>
              </div>
              <div className="fh-wb-box">
                {current.service.phase === 'loading' ? (
                  <SkeletonLines rows={2} />
                ) : current.service.phase === 'error' && current.service.error ? (
                  <>
                    <div className="fh-wb-row">
                      <StatusDot
                        label={describeError(current.service.error.code).title}
                        tone={describeError(current.service.error.code).tone}
                      />
                      <code>{current.service.error.code}</code>
                    </div>
                    <p style={{ marginTop: 8 }}>
                      {current.service.error.message}。此项失败不会覆盖其他已获授权维度的查询结果。
                    </p>
                  </>
                ) : serviceData ? (
                  <KeyValueList
                    items={[
                      { key: '状态', value: String(serviceData.status ?? '—') },
                      { key: 'PID', value: serviceData.pid != null ? String(serviceData.pid) : '—' },
                      { key: '来源', value: String(serviceData.source ?? '—') },
                      ...(serviceData.stale_pid !== undefined
                        ? [{ key: 'stale_pid', value: String(serviceData.stale_pid) }]
                        : []),
                    ]}
                  />
                ) : (
                  <p>等待查询结果。</p>
                )}
              </div>
            </section>
          </div>

          <div className="fh-wb-stack">
            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>连接信息</h2>
              </div>
              <div className="fh-wb-box">
                <KeyValueList
                  items={[
                    { key: '名称', value: server?.label || serverId },
                    { key: '精确 ID', value: serverId },
                    { key: '连接方式', value: server?.mode === 'local' ? '本机' : 'SSH' },
                    { key: '授权范围', value: '只读' },
                    {
                      key: 'CLI 版本',
                      value: probeData?.cli_version ?? '—',
                    },
                    {
                      key: '服务版本',
                      value:
                        probeData?.server_version !== undefined
                          ? String(probeData.server_version ?? 'null')
                          : '—',
                    },
                    {
                      key: '更新时间',
                      value: current.probe.updatedAt
                        ? `${formatTimestamp(current.probe.updatedAt, timezone)} ${formatTimezoneLabel(timezone)}`
                        : '—',
                    },
                  ]}
                />
                <hr />
                <div className="fh-wb-row">
                  <Button variant="link" onClick={() => onOpenLogs(serverId, 'access')}>
                    打开日志中心
                  </Button>
                  <Button variant="link" onClick={() => onOpenSettings(serverId)}>
                    查看连接设置
                  </Button>
                </div>
              </div>
            </section>

            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>配置校验</h2>
                <Button variant="link" mini onClick={() => retryOne('configTest')}>
                  重试
                </Button>
              </div>
              <div className="fh-wb-box">
                {current.configTest.phase === 'loading' ? (
                  <SkeletonLines rows={2} />
                ) : current.configTest.phase === 'cancelled' ? (
                  <StatusDot label="已取消" tone="dim" />
                ) : current.configTest.phase === 'error' && current.configTest.error ? (
                  current.configTest.error.code === 'CONFIG_INVALID' ? (
                    <>
                      <StatusDot label="配置实际校验未通过" tone="amber" />
                      <p style={{ marginTop: 8 }}>
                        <code>{current.configTest.error.code}</code> · {current.configTest.error.message}
                      </p>
                    </>
                  ) : (
                    <>
                      <StatusDot
                        label={`无法执行配置校验（${describeError(current.configTest.error.code).title}）`}
                        tone={describeError(current.configTest.error.code).tone}
                      />
                      <p style={{ marginTop: 8 }}>
                        <code>{current.configTest.error.code}</code> · {current.configTest.error.message}
                        。此项表示校验命令未能执行，不代表配置文件存在语法或业务错误。
                      </p>
                    </>
                  )
                ) : configData ? (
                  <KeyValueList
                    items={[
                      {
                        key: '校验结论',
                        value: (
                          <StatusDot
                            label={configData.valid ? '通过' : '校验未通过'}
                            tone={configData.valid ? 'green' : 'amber'}
                          />
                        ),
                      },
                      {
                        key: '告警数量',
                        value: String(Array.isArray(configData.warnings) ? configData.warnings.length : 0),
                      },
                    ]}
                  />
                ) : (
                  <p>等待查询结果。</p>
                )}
              </div>
            </section>
          </div>
        </div>
      </div>
    </>
  )
}
