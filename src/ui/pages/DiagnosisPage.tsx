/**
 * Page 4: 故障诊断 (Diagnosis) — deterministic structured evidence collector
 * combining authorized read-only service, runtime, config, site, cert, and logs
 * queries with explicit separation of facts, clues, gaps, and policy denials.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import {
  isAbortError,
  type CertListData,
  type ConfigTestData,
  type LogKind,
  type LogQueryData,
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
  isPolicyOrPermissionError,
} from '../utils/format'
import { Button, KeyValueList, SelectField } from '../components/Controls'
import { Icon } from '../components/Icons'
import { MetricStrip } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { EmptyState, InfoBanner, LoadingState } from '../components/StateFeedback'
import { HttpStatusBadge, StatusDot, Tag } from '../components/StatusTag'
import { STATUS_TONE_CLASS } from '../theme/tokens'

type CheckKey = 'service' | 'runtime' | 'config' | 'accessLogs' | 'errorLogs' | 'sites' | 'certs'

const CHECK_OPTIONS: readonly { key: CheckKey; label: string; defaultOn: boolean }[] = [
  { key: 'service', label: '服务状态', defaultOn: true },
  { key: 'runtime', label: '运行时快照', defaultOn: true },
  { key: 'config', label: '配置校验', defaultOn: true },
  { key: 'accessLogs', label: '访问日志 (5xx)', defaultOn: true },
  { key: 'errorLogs', label: '错误日志', defaultOn: true },
  { key: 'sites', label: '站点列表', defaultOn: false },
  { key: 'certs', label: '证书列表', defaultOn: false },
]

interface TimelineItem {
  id: string
  time: string
  kind: LogKind
  title: string
  host: string
  badge: string
  tone: StatusTone
  clueNote: string
}

interface FactItem {
  label: string
  value: string
  tone: StatusTone
}

interface DenialItem {
  dimension: string
  code: string
  message: string
}

interface DiagnosisBundle {
  serverId: string
  since: LogSince
  completedAt: string
  checkedKeys: CheckKey[]
  facts: FactItem[]
  denials: DenialItem[]
  gaps: string[]
  timeline: TimelineItem[]
  accessCount: number
  error502Count: number
  upstreamErrorCount: number
  rangeComplete: boolean | null
}

function labelForCheck(key: CheckKey): string {
  return CHECK_OPTIONS.find((c) => c.key === key)?.label ?? key
}

export function DiagnosisPage({
  port,
  servers,
  serverId,
  onChangeServer,
  timezone,
  onOpenDetail,
  onOpenLogs,
  onRecordObservation,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  serverId: string
  onChangeServer: (serverId: string) => void
  timezone: WorkbenchTimezone
  onOpenDetail: (serverId: string) => void
  onOpenLogs: (serverId: string, kind: LogKind, since?: LogSince) => void
  onRecordObservation: (obs: ServerObservation) => void
}) {
  const [since, setSince] = useState<LogSince>('30m')
  const [selectedChecks, setSelectedChecks] = useState<ReadonlySet<CheckKey>>(
    () => new Set(CHECK_OPTIONS.filter((c) => c.defaultOn).map((c) => c.key)),
  )
  const [running, setRunning] = useState(false)
  const [cancelled, setCancelled] = useState(false)
  const [bundle, setBundle] = useState<DiagnosisBundle | null>(null)
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null)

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
    const denials: DenialItem[] = []
    const gaps: string[] = []
    let accessData: LogQueryData | null = null
    let errorData: LogQueryData | null = null
    let serviceRunning: string | null = null
    let runtimeRunning = false

    const safeCall = async <T,>(
      key: CheckKey,
      fn: () => Promise<OperationResult<T>>,
    ): Promise<OperationResult<T> | null> => {
      try {
        return await fn()
      } catch (error) {
        if (isAbortError(error, controller.signal)) return null
        denials.push({
          dimension: labelForCheck(key),
          code: 'CONNECTION_FAILED',
          message: error instanceof Error ? error.message : '请求异常',
        })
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
            if (isPolicyOrPermissionError(code)) {
              denials.push({ dimension: '服务状态', code, message: res.error?.message || '' })
            } else {
              gaps.push(`服务状态查询失败（${code}）：无法确认服务进程状态。`)
            }
            return
          }
          const st = typeof res.data.status === 'string' ? res.data.status : res.data.running ? 'running' : 'unknown'
          serviceRunning = st
          facts.push({
            label: '服务状态',
            value: `${st}${res.data.stale_pid ? ' (stale_pid=true)' : ''}`,
            tone: st === 'running' ? 'green' : st === 'stopped' ? 'amber' : 'dim',
          })
          if (st === 'unknown') {
            gaps.push('service status 返回 unknown（在官方 V1.7.1 跨 UID 场景下可能受 EPERM 误判影响）。')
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
            if (isPolicyOrPermissionError(code)) {
              denials.push({ dimension: '运行时快照', code, message: res.error?.message || '' })
            } else {
              gaps.push(`运行时快照不可达（${code}）：可能处于停机态或接口不可访问。`)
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
            if (isPolicyOrPermissionError(code)) {
              denials.push({ dimension: '配置校验', code, message: res.error?.message || '' })
            } else {
              facts.push({ label: '配置校验', value: `未通过 (${code})`, tone: 'amber' })
            }
            return
          }
          const valid = res.data.valid === true
          facts.push({
            label: '配置校验',
            value: valid ? '通过 (valid=true)' : '未通过 (valid=false)',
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
              if (isPolicyOrPermissionError(code)) {
                denials.push({ dimension: '站点列表', code, message: res.error?.message || '' })
              } else {
                gaps.push(`站点列表查询失败（${code}）。`)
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
              if (isPolicyOrPermissionError(code)) {
                denials.push({ dimension: '证书列表', code, message: res.error?.message || '' })
              } else {
                gaps.push(`证书列表查询失败（${code}）：不能假定证书数量为 0。`)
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
          if (!res) return
          if (!res.success || !res.data) {
            const code = res.error?.code || 'ERROR'
            if (isPolicyOrPermissionError(code)) {
              denials.push({ dimension: '访问日志 (5xx)', code, message: res.error?.message || '' })
            } else {
              gaps.push(`访问日志查询失败（${code}）。`)
            }
            return
          }
          accessData = res.data
          facts.push({
            label: '访问日志 (5xx)',
            value: `${res.data.records.length} 条 · source_state=${res.data.source_state}`,
            tone: res.data.records.length > 0 ? 'amber' : 'dim',
          })
          if (res.data.source_state === 'missing') {
            gaps.push('访问日志活动文件缺失（missing），无法据此判断是否存在 5xx。')
          } else if (res.data.source_state === 'empty') {
            gaps.push('访问日志扫描范围内无 5xx 匹配，不代表完整时间窗口无异常。')
          }
          if (!res.data.range_complete) gaps.push('访问日志 time range 不完整，轮转文件未纳入。')
          if (res.data.limit_truncated || res.data.output_truncated || res.data.context_truncated) {
            gaps.push('访问日志发生截断，汇总数量仅为已返回样本下界。')
          }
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
            if (isPolicyOrPermissionError(code)) {
              denials.push({ dimension: '错误日志', code, message: res.error?.message || '' })
            } else {
              gaps.push(`错误日志查询失败（${code}）。`)
            }
            return
          }
          errorData = res.data
          facts.push({
            label: '错误日志',
            value: `${res.data.records.length} 条 · source_state=${res.data.source_state}`,
            tone: res.data.records.length > 0 ? 'amber' : 'dim',
          })
          if (res.data.source_state === 'missing') {
            gaps.push('错误日志活动文件缺失（missing），无法据此确认无上游错误。')
          }
          if (!res.data.range_complete) gaps.push('错误日志 time range 不完整，轮转文件未纳入。')
          if (res.data.limit_truncated || res.data.output_truncated || res.data.context_truncated) {
            gaps.push('错误日志发生截断，汇总数量仅为已返回样本下界。')
          }
        }),
      )
    }

    await Promise.allSettled(tasks)
    if (seq !== seqRef.current) return
    if (controller.signal.aborted) {
      setRunning(false)
      setCancelled(true)
      return
    }

    // Cross-dimension evidence checks.
    if (runtimeRunning && serviceRunning === 'unknown') {
      gaps.push('运行时快照显示运行中，但服务状态返回 unknown；请勿仅据此执行重启。')
    }
    const unchecked = CHECK_OPTIONS.filter((c) => !keys.includes(c.key)).map((c) => c.label)
    if (unchecked.length > 0) {
      gaps.push(`以下维度本次未勾选查询：${unchecked.join('、')}。`)
    }

    const timeline: TimelineItem[] = []
    const accessRecords = (accessData as LogQueryData | null)?.records ?? []
    const errorRecords = (errorData as LogQueryData | null)?.records ?? []

    for (let i = 0; i < accessRecords.length; i++) {
      const r = accessRecords[i]!
      const host = getRecordHost(r)
      const hasSameHostErr =
        host !== '—' && errorRecords.some((e) => getRecordHost(e).toLowerCase() === host.toLowerCase())
      timeline.push({
        id: `access-${i}`,
        time: getRecordTime(r),
        kind: 'access',
        title: `${typeof r.method === 'string' ? r.method : 'HTTP'} ${getRecordText(r, 'access')}`,
        host,
        badge: String(r.status ?? '5xx'),
        tone: r.status === 502 ? 'red' : 'amber',
        clueNote: hasSameHostErr
          ? '同域错误日志样本中存在记录；缺少请求 ID，时间接近仅作为相关性线索，无法直接归因。'
          : '当前错误日志样本未见同域记录，或主机已脱敏无法关联。',
      })
    }

    for (let i = 0; i < errorRecords.length; i++) {
      const r = errorRecords[i]!
      const host = getRecordHost(r)
      const hasSameHostAccess =
        host !== '—' &&
        accessRecords.some((a) => getRecordHost(a).toLowerCase() === host.toLowerCase())
      timeline.push({
        id: `error-${i}`,
        time: getRecordTime(r),
        kind: 'error',
        title: getRecordText(r, 'error'),
        host,
        badge: '错误日志',
        tone: 'amber',
        clueNote: hasSameHostAccess
          ? '同域 5xx 访问样本中存在记录；缺少请求 ID，不能确认属于同一次请求。'
          : '当前 5xx 访问样本中未见同域记录。',
      })
    }

    timeline.sort((a, b) => a.time.localeCompare(b.time))

    const completedAt = new Date().toISOString()
    const nextBundle: DiagnosisBundle = {
      serverId,
      since,
      completedAt,
      checkedKeys: keys,
      facts,
      denials,
      gaps,
      timeline,
      accessCount: accessRecords.length,
      error502Count: accessRecords.filter((r) => r.status === 502).length,
      upstreamErrorCount: errorRecords.length,
      rangeComplete:
        accessData || errorData
          ? (accessData ? (accessData as LogQueryData).range_complete : true) &&
            (errorData ? (errorData as LogQueryData).range_complete : true)
          : null,
    }
    setBundle(nextBundle)
    setSelectedEventId(timeline[0]?.id ?? null)
    setRunning(false)

    onRecordObservation({
      serverId,
      source: 'diagnosis',
      label: '故障诊断',
      status: denials.length > 0 && facts.length === 0 ? 'error' : 'ok',
      tone: denials.length > 0 ? 'amber' : 'green',
      summary: `事实 ${facts.length} · 拒绝 ${denials.length} · 缺口 ${gaps.length}`,
      observedAt: completedAt,
    })
  }, [onRecordObservation, port, selectedChecks, serverId, since])

  const activeBundle = bundle && bundle.serverId === serverId ? bundle : null
  const selectedEvent =
    activeBundle?.timeline.find((item) => item.id === selectedEventId) ??
    activeBundle?.timeline[0] ??
    null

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
              <Button
                icon="stop"
                onClick={() => {
                  abortRef.current?.abort()
                  setRunning(false)
                  setCancelled(true)
                }}
              >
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
              onCancel={() => {
                abortRef.current?.abort()
                setRunning(false)
                setCancelled(true)
              }}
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
              description="勾选需要采集的只读维度并点击“开始诊断”。结果将严格区分已确认事实、权限/策略拒绝、相关性线索与证据缺口，不依赖模型且不伪造根因结论。"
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
            <MetricStrip
              items={[
                { icon: 'ok', label: '已确认事实', value: activeBundle.facts.length, unit: '项', tone: 'green' },
                {
                  icon: 'warn',
                  label: '502 请求 (样本)',
                  value: activeBundle.error502Count,
                  unit: '条',
                  tone: activeBundle.error502Count > 0 ? 'red' : 'dim',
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
                  value:
                    activeBundle.rangeComplete === null
                      ? '未查询'
                      : activeBundle.rangeComplete
                        ? '完整'
                        : '不完整',
                  tone:
                    activeBundle.rangeComplete === true
                      ? 'green'
                      : activeBundle.rangeComplete === false
                        ? 'amber'
                        : 'dim',
                },
              ]}
            />

            <div className="fh-wb-split">
              <div className="fh-wb-stack">
                <section className="fh-wb-panel">
                  <div className="fh-wb-bar">
                    <h2>已确认事实</h2>
                    <small>
                      {formatTimestamp(activeBundle.completedAt, timezone)}{' '}
                      {formatTimezoneLabel(timezone)}
                    </small>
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
                    <h2>事件时间线与相关性线索</h2>
                    <small>{formatSinceLabel(activeBundle.since)}</small>
                  </div>
                  {activeBundle.timeline.length === 0 ? (
                    <div className="fh-wb-box">
                      <p>本次返回的 5xx 访问日志与错误日志中无时间线事件。</p>
                    </div>
                  ) : (
                    <div>
                      {activeBundle.timeline.slice(0, 40).map((event) => {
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
                      <h2>线索详情</h2>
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
                  <section className="fh-wb-panel">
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

                <section className="fh-wb-panel">
                  <div className="fh-wb-bar">
                    <h2>证据缺口与未确认事项</h2>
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
