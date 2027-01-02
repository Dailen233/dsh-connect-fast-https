/**
 * Page 5: 服务器详情 (Server Detail) — Tasks A/B/C/D.
 *
 * Six independent read-only dimensions (probe, service, runtime, configTest,
 * siteList, certList) plus on-demand `site/show` drawer, `cert/check` drawer,
 * and `config/show` sanitized read-only viewer.
 *
 * Missing metrics are rendered as `未获取` — never fabricated as `0`.
 * Failure in one dimension never wipes data returned by other authorized checks.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import {
  createIdleState,
  isAbortError,
  type AsyncState,
  type CertCheckData,
  type CertItem,
  type CertListData,
  type ConfigShowData,
  type ConfigTestData,
  type LogKind,
  type OperationResult,
  type ProbeData,
  type RuntimeStatusData,
  type ServerDetailTab,
  type ServerObservation,
  type ServerSummary,
  type ServiceStatusData,
  type SiteDetailData,
  type SiteItem,
  type SiteListData,
  type WorkbenchDataPort,
  type WorkbenchTimezone,
} from '../../contracts/workbench'
import {
  computeCertMeta,
  describeError,
  formatDuration,
  formatTimestamp,
  formatTimezoneLabel,
} from '../utils/format'
import { CertDetailDrawer } from '../components/CertDetailDrawer'
import { ConfigViewer } from '../components/ConfigViewer'
import { Button, KeyValueList, SegmentedControl, SelectField } from '../components/Controls'
import { MetricStrip } from '../components/MetricCard'
import { PageHeader } from '../components/PageHeader'
import { SiteDetailDrawer } from '../components/SiteDetailDrawer'
import { CompactAlert, EmptyState, InfoBanner, LoadingState, SkeletonLines } from '../components/StateFeedback'
import { StatusDot, Tag } from '../components/StatusTag'

const DETAIL_KEYS = ['probe', 'service', 'runtime', 'configTest', 'sites', 'certs'] as const
type DetailDimensionKey = (typeof DETAIL_KEYS)[number]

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

function metricValue(val: number | null | undefined): string {
  return typeof val === 'number' && Number.isFinite(val) ? String(val) : '未获取'
}

/**
 * Transitions in-flight (`phase === 'loading'`) entries to `'cancelled'`
 * without discarding any completed cache (`success` / `error` / `idle`) or
 * previously fetched `data`.
 */
function settleLoadingMapEntries<T>(
  prev: Record<string, AsyncState<T>>,
  targetKey?: string,
): Record<string, AsyncState<T>> {
  let changed = false
  let next: Record<string, AsyncState<T>> | null = null
  const keys = targetKey !== undefined ? [targetKey] : Object.keys(prev)
  for (const key of keys) {
    const entry = prev[key]
    if (entry && entry.phase === 'loading') {
      if (!next) next = { ...prev }
      next[key] = { ...entry, phase: 'cancelled' }
      changed = true
    }
  }
  return changed && next ? next : prev
}

export function ServerDetailPage({
  port,
  servers,
  serverId,
  onChangeServer,
  activeTab,
  onChangeTab,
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
  activeTab: ServerDetailTab
  onChangeTab: (tab: ServerDetailTab) => void
  timezone: WorkbenchTimezone
  onBackOverview: () => void
  onOpenDiagnosis: (serverId: string) => void
  onOpenLogs: (serverId: string, kind: LogKind) => void
  onOpenSettings: (serverId: string) => void
  onRecordObservation: (obs: ServerObservation) => void
}) {
  const [states, setStates] = useState<DetailStates>(() => emptyDetailStates(serverId))

  // On-demand Site detail drawer state & cache (zero prefetch).
  const [selectedSiteName, setSelectedSiteName] = useState<string | null>(null)
  const [siteCache, setSiteCache] = useState<Record<string, AsyncState<OperationResult<SiteDetailData>>>>({})
  const siteAbortRef = useRef<AbortController | null>(null)
  const siteSeqRef = useRef(0)

  // On-demand Cert detail drawer & manual cert/check state.
  const [selectedCert, setSelectedCert] = useState<CertItem | null>(null)
  const [certCheckInput, setCertCheckInput] = useState('')
  const [certCheckMap, setCertCheckMap] = useState<Record<string, AsyncState<OperationResult<CertCheckData>>>>({})
  const certAbortRef = useRef<AbortController | null>(null)
  const certSeqRef = useRef(0)

  // On-demand Config viewer (`config/show`) state, keyed per server.
  const [configShowMap, setConfigShowMap] = useState<Record<string, AsyncState<OperationResult<ConfigShowData>>>>({})
  const configAbortRef = useRef<AbortController | null>(null)
  const configSeqRef = useRef(0)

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

  const cancelInFlightSiteDetail = useCallback(() => {
    siteAbortRef.current?.abort()
    siteAbortRef.current = null
    siteSeqRef.current += 1
    setSiteCache((prev) => settleLoadingMapEntries(prev))
  }, [])

  const cancelInFlightCertCheck = useCallback(() => {
    certAbortRef.current?.abort()
    certAbortRef.current = null
    certSeqRef.current += 1
    setCertCheckMap((prev) => settleLoadingMapEntries(prev))
  }, [])

  const cancelInFlightConfigShow = useCallback(() => {
    configAbortRef.current?.abort()
    configAbortRef.current = null
    configSeqRef.current += 1
    setConfigShowMap((prev) => settleLoadingMapEntries(prev))
  }, [])

  useEffect(() => {
    setSelectedSiteName(null)
    setSelectedCert(null)
    cancelInFlightSiteDetail()
    cancelInFlightCertCheck()
    cancelInFlightConfigShow()
    if (!serverId) return
    void loadAll(serverId)
    return () => {
      abortRef.current?.abort()
      siteAbortRef.current?.abort()
      certAbortRef.current?.abort()
      configAbortRef.current?.abort()
    }
  }, [cancelInFlightCertCheck, cancelInFlightConfigShow, cancelInFlightSiteDetail, loadAll, serverId])

  const loadSiteDetail = useCallback(
    async (targetId: string, name: string, force = false) => {
      const cacheKey = `${targetId}::${name}`
      if (!force) {
        const existing = siteCache[cacheKey]
        if (existing && (existing.phase === 'success' || existing.phase === 'error')) return
      }
      siteAbortRef.current?.abort()
      const controller = new AbortController()
      siteAbortRef.current = controller
      const seq = ++siteSeqRef.current

      setSiteCache((prev) => {
        const settled = settleLoadingMapEntries(prev)
        return {
          ...settled,
          [cacheKey]: {
            phase: 'loading',
            data: settled[cacheKey]?.data ?? null,
            error: null,
            updatedAt: settled[cacheKey]?.updatedAt ?? null,
          },
        }
      })

      try {
        const res = await port.getSiteShow(targetId, name, controller.signal)
        if (seq !== siteSeqRef.current) return
        if (controller.signal.aborted) {
          if (siteAbortRef.current === controller) siteAbortRef.current = null
          setSiteCache((prev) => settleLoadingMapEntries(prev, cacheKey))
          return
        }
        if (siteAbortRef.current === controller) siteAbortRef.current = null
        setSiteCache((prev) => ({
          ...prev,
          [cacheKey]: {
            phase: res.success ? 'success' : 'error',
            data: res,
            error: res.success ? null : res.error,
            updatedAt: res.observedAt,
          },
        }))
      } catch (error) {
        if (seq !== siteSeqRef.current) return
        if (controller.signal.aborted || isAbortError(error, controller.signal)) {
          if (siteAbortRef.current === controller) siteAbortRef.current = null
          setSiteCache((prev) => settleLoadingMapEntries(prev, cacheKey))
          return
        }
        if (siteAbortRef.current === controller) siteAbortRef.current = null
        setSiteCache((prev) => ({
          ...prev,
          [cacheKey]: {
            phase: 'error',
            data: null,
            error: { code: 'CONNECTION_FAILED', message: error instanceof Error ? error.message : '读取站点详情失败' },
            updatedAt: new Date().toISOString(),
          },
        }))
      }
    },
    [port, siteCache],
  )

  const openSiteDrawer = useCallback(
    (name: string) => {
      setSelectedSiteName(name)
      if (serverId) void loadSiteDetail(serverId, name, false)
    },
    [loadSiteDetail, serverId],
  )

  const runCertCheck = useCallback(
    async (domainInput: string) => {
      const domain = domainInput.trim()
      if (!serverId || !domain) return
      const key = `${serverId}::${domain.toLowerCase()}`
      certAbortRef.current?.abort()
      const controller = new AbortController()
      certAbortRef.current = controller
      const seq = ++certSeqRef.current

      setCertCheckMap((prev) => {
        const settled = settleLoadingMapEntries(prev)
        return {
          ...settled,
          [key]: {
            phase: 'loading',
            data: settled[key]?.data ?? null,
            error: null,
            updatedAt: settled[key]?.updatedAt ?? null,
          },
        }
      })

      try {
        const res = await port.checkCert(serverId, domain, controller.signal)
        if (seq !== certSeqRef.current) return
        if (controller.signal.aborted) {
          if (certAbortRef.current === controller) certAbortRef.current = null
          setCertCheckMap((prev) => settleLoadingMapEntries(prev, key))
          return
        }
        if (certAbortRef.current === controller) certAbortRef.current = null
        setCertCheckMap((prev) => ({
          ...prev,
          [key]: {
            phase: res.success ? 'success' : 'error',
            data: res,
            error: res.success ? null : res.error,
            updatedAt: res.observedAt,
          },
        }))
      } catch (error) {
        if (seq !== certSeqRef.current) return
        if (controller.signal.aborted || isAbortError(error, controller.signal)) {
          if (certAbortRef.current === controller) certAbortRef.current = null
          setCertCheckMap((prev) => settleLoadingMapEntries(prev, key))
          return
        }
        if (certAbortRef.current === controller) certAbortRef.current = null
        setCertCheckMap((prev) => ({
          ...prev,
          [key]: {
            phase: 'error',
            data: null,
            error: { code: 'CONNECTION_FAILED', message: error instanceof Error ? error.message : '证书检查失败' },
            updatedAt: new Date().toISOString(),
          },
        }))
      }
    },
    [port, serverId],
  )

  const loadConfigShow = useCallback(
    async (targetId: string) => {
      if (!targetId) return
      configAbortRef.current?.abort()
      const controller = new AbortController()
      configAbortRef.current = controller
      const seq = ++configSeqRef.current

      setConfigShowMap((prev) => {
        const settled = settleLoadingMapEntries(prev)
        return {
          ...settled,
          [targetId]: {
            phase: 'loading',
            data: settled[targetId]?.data ?? null,
            error: null,
            updatedAt: settled[targetId]?.updatedAt ?? null,
          },
        }
      })

      try {
        const res = await port.getConfigShow(targetId, controller.signal)
        if (seq !== configSeqRef.current) return
        if (controller.signal.aborted) {
          if (configAbortRef.current === controller) configAbortRef.current = null
          setConfigShowMap((prev) => settleLoadingMapEntries(prev, targetId))
          return
        }
        if (configAbortRef.current === controller) configAbortRef.current = null
        setConfigShowMap((prev) => ({
          ...prev,
          [targetId]: {
            phase: res.success ? 'success' : 'error',
            data: res,
            error: res.success ? null : res.error,
            updatedAt: res.observedAt,
          },
        }))
      } catch (error) {
        if (seq !== configSeqRef.current) return
        if (controller.signal.aborted || isAbortError(error, controller.signal)) {
          if (configAbortRef.current === controller) configAbortRef.current = null
          setConfigShowMap((prev) => settleLoadingMapEntries(prev, targetId))
          return
        }
        if (configAbortRef.current === controller) configAbortRef.current = null
        setConfigShowMap((prev) => ({
          ...prev,
          [targetId]: {
            phase: 'error',
            data: null,
            error: { code: 'CONNECTION_FAILED', message: error instanceof Error ? error.message : '读取配置失败' },
            updatedAt: new Date().toISOString(),
          },
        }))
      }
    },
    [port],
  )

  const retryOne = (key: DetailDimensionKey) => {
    const controller =
      abortRef.current && !abortRef.current.signal.aborted
        ? abortRef.current
        : new AbortController()
    abortRef.current = controller
    const seq = seqRef.current
    switch (key) {
      case 'probe':
        void runDimension(serverId, seq, controller.signal, 'probe', () => port.probeServer(serverId, controller.signal), true)
        break
      case 'service':
        void runDimension(serverId, seq, controller.signal, 'service', () => port.getServiceStatus(serverId, controller.signal), true)
        break
      case 'runtime':
        void runDimension(serverId, seq, controller.signal, 'runtime', () => port.getRuntimeStatus(serverId, controller.signal), true)
        break
      case 'configTest':
        void runDimension(serverId, seq, controller.signal, 'configTest', () => port.getConfigTest(serverId, controller.signal), true)
        break
      case 'sites':
        void runDimension(serverId, seq, controller.signal, 'sites', () => port.getSiteList(serverId, controller.signal), true)
        break
      case 'certs':
        void runDimension(serverId, seq, controller.signal, 'certs', () => port.getCertList(serverId, controller.signal), true)
        break
    }
  }

  const server = servers.find((s) => s.id === serverId)
  const current = states.serverId === serverId ? states : emptyDetailStates(serverId)

  const runtimeData = current.runtime.data?.success ? current.runtime.data.data : null
  const serviceData = current.service.data?.success ? current.service.data.data : null
  const configData = current.configTest.data?.success ? current.configTest.data.data : null
  const probeData = current.probe.data?.success ? current.probe.data.data : null
  const siteList: SiteItem[] | null =
    current.sites.data?.success && Array.isArray(current.sites.data.data?.sites)
      ? current.sites.data.data.sites
      : null
  const certListRaw = current.certs.data?.success ? current.certs.data.data : null
  const renewBeforeDays =
    typeof certListRaw?.renew_before_days === 'number' && certListRaw.renew_before_days > 0
      ? certListRaw.renew_before_days
      : 30
  const certList: CertItem[] | null = certListRaw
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
    runtimeData?.connections?.accepted_total ?? runtimeData?.conn_accepted ?? runtimeData?.accepted_total ?? null
  const runtimeConnActive = runtimeData?.connections?.active ?? runtimeData?.active_connections ?? null
  const runtimeConnClosed = runtimeData?.connections?.closed_total ?? runtimeData?.conn_closed ?? null
  const runtimeConnRejected = runtimeData?.connections?.rejected_total ?? null
  const runtimeUptime = runtimeData?.uptime_seconds ?? runtimeData?.uptime_secs ?? null

  const runtimeStripValue =
    current.runtime.phase === 'loading'
      ? '查询中'
      : current.runtime.phase === 'cancelled'
        ? '已取消'
        : runtimeData
          ? runtimeStateText
          : current.runtime.error
            ? current.runtime.error.code
            : '未获取'

  const serviceStripValue =
    current.service.phase === 'loading'
      ? '查询中'
      : current.service.phase === 'cancelled'
        ? '已取消'
        : serviceData
          ? String(serviceData.status ?? (serviceData.running ? 'running' : 'unknown'))
          : current.service.error
            ? '不可用'
            : '未获取'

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
              : '未获取'

  const anyLoading = DETAIL_KEYS.some((k) => current[k].phase === 'loading')
  const latestUpdate = DETAIL_KEYS.map((k) => current[k].updatedAt)
    .filter((v): v is string => typeof v === 'string' && v.length > 0)
    .sort()
    .at(-1)

  const activeSiteItem =
    selectedSiteName && siteList ? siteList.find((s) => s.name === selectedSiteName) ?? null : null
  const activeSiteState =
    selectedSiteName && serverId
      ? siteCache[`${serverId}::${selectedSiteName}`] ?? createIdleState<OperationResult<SiteDetailData>>()
      : createIdleState<OperationResult<SiteDetailData>>()

  const activeCertDomain = selectedCert ? computeCertMeta(selectedCert, renewBeforeDays).primaryDomain : ''
  const activeCertCheckState =
    activeCertDomain && activeCertDomain !== '—' && serverId
      ? certCheckMap[`${serverId}::${activeCertDomain.toLowerCase()}`] ??
        createIdleState<OperationResult<CertCheckData>>()
      : createIdleState<OperationResult<CertCheckData>>()

  const manualCertKey = certCheckInput.trim() && serverId
    ? `${serverId}::${certCheckInput.trim().toLowerCase()}`
    : ''
  const manualCertCheckState = manualCertKey
    ? certCheckMap[manualCertKey] ?? createIdleState<OperationResult<CertCheckData>>()
    : createIdleState<OperationResult<CertCheckData>>()

  const configShowState = serverId
    ? configShowMap[serverId] ?? createIdleState<OperationResult<ConfigShowData>>()
    : createIdleState<OperationResult<ConfigShowData>>()

  const certSummaryText =
    certList === null
      ? '未获取'
      : certList.length === 0
        ? '0 张（空列表）'
        : `${certList.length} 张`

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
              onChangeTab('metrics')
            }}
            options={servers.map((s) => ({ value: s.id, label: s.id }))}
          />
        }
        actions={
          <>
            {latestUpdate ? (
              <small>
                更新 {formatTimestamp(latestUpdate, timezone)} {formatTimezoneLabel(timezone)}
              </small>
            ) : null}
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
                    : '未获取',
              unit: siteList !== null ? '个' : undefined,
            },
          ]}
        />

        <div className="fh-wb-split">
          <div className="fh-wb-stack">
            <section className="fh-wb-panel">
              <div className="fh-wb-identity-bar">
                <span className="fh-wb-identity-item">
                  <span>服务器</span>
                  <b>{server?.label || serverId}</b>
                  <code className="fh-wb-code">{serverId}</code>
                </span>
                <span className="fh-wb-identity-item">
                  <span>连接</span>
                  <b>{server?.mode === 'local' ? '本机' : 'SSH'}</b>
                  <Tag>只读</Tag>
                </span>
                <span className="fh-wb-identity-item">
                  <span>CLI</span>
                  <b>{probeData?.cli_version ?? '未获取'}</b>
                </span>
                <span className="fh-wb-identity-item">
                  <span>服务版本</span>
                  <b>
                    {probeData?.server_version !== undefined
                      ? String(probeData.server_version ?? 'null')
                      : '未获取'}
                  </b>
                </span>
                <span className="fh-wb-identity-item fh-wb-right">
                  {anyLoading ? <small>刷新中...</small> : null}
                  <Button variant="link" mini onClick={() => onOpenLogs(serverId, 'access')}>
                    日志中心
                  </Button>
                  <Button variant="link" mini onClick={() => onOpenSettings(serverId)}>
                    设置
                  </Button>
                </span>
              </div>
              <div className="fh-wb-bar">
                <h2>服务器信息</h2>
                <small>
                  {probeData?.cli_version
                    ? `CLI ${probeData.cli_version}`
                    : current.probe.phase === 'loading'
                      ? '探测版本中...'
                      : '版本未获取'}
                </small>
              </div>
              <div className="fh-wb-box">
                <div style={{ marginBottom: 16 }}>
                  <SegmentedControl<ServerDetailTab>
                    ariaLabel="服务器详情标签"
                    value={activeTab}
                    onChange={onChangeTab}
                    options={[
                      { value: 'metrics', label: '运行指标' },
                      { value: 'sites', label: `站点${siteList ? ` (${siteList.length})` : ''}` },
                      { value: 'certs', label: `证书${certList ? ` (${certList.length})` : ''}` },
                      { value: 'config', label: '配置' },
                    ]}
                  />
                </div>

                {activeTab === 'metrics' ? (
                  current.runtime.phase === 'loading' ? (
                    <SkeletonLines rows={6} />
                  ) : current.runtime.phase === 'cancelled' ? (
                    <InfoBanner tone="blue">已取消本次运行时快照查询。</InfoBanner>
                  ) : current.runtime.phase === 'error' && current.runtime.error ? (
                    <CompactAlert
                      code={current.runtime.error.code}
                      message={current.runtime.error.message}
                      onRetry={() => retryOne('runtime')}
                    />
                  ) : runtimeData ? (
                    <div className="fh-wb-metric-groups">
                      <div className="fh-wb-mgroup">
                        <div className="fh-wb-mgroup-title">进程信息</div>
                        <div className="fh-wb-mgroup-list">
                          <div className="fh-wb-mgroup-row">
                            <span>运行时状态</span>
                            <b>
                              <StatusDot
                                label={runtimeStateText || '未知'}
                                tone={runtimeStateText === 'running' ? 'green' : 'amber'}
                              />
                            </b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>进程 ID</span>
                            <b>{metricValue(runtimeData.pid)}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>运行时长</span>
                            <b>{formatDuration(runtimeUptime)}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>启动时间</span>
                            <b>
                              {runtimeData.started_at
                                ? `${formatTimestamp(runtimeData.started_at, timezone, { includeDate: true })} ${formatTimezoneLabel(timezone)}`
                                : '未获取'}
                            </b>
                          </div>
                        </div>
                      </div>

                      <div className="fh-wb-mgroup">
                        <div className="fh-wb-mgroup-title">连接指标</div>
                        <div className="fh-wb-mgroup-list">
                          <div className="fh-wb-mgroup-row">
                            <span>当前连接数</span>
                            <b>{metricValue(runtimeConnActive)}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>累计连接数</span>
                            <b>{metricValue(runtimeConnAccepted)}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>已关闭 / 拒绝</span>
                            <b>{`${metricValue(runtimeConnClosed)} / ${metricValue(runtimeConnRejected)}`}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>站点 / 证书</span>
                            <b>{`${siteList !== null ? `${siteList.length} 站` : '未获取'} · ${certSummaryText}`}</b>
                          </div>
                        </div>
                      </div>

                      <div className="fh-wb-mgroup">
                        <div className="fh-wb-mgroup-title">请求指标</div>
                        <div className="fh-wb-mgroup-list">
                          <div className="fh-wb-mgroup-row">
                            <span>当前活跃请求</span>
                            <b>{metricValue(runtimeReqActive)}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>累计请求数</span>
                            <b>{metricValue(runtimeReqTotal)}</b>
                          </div>
                          <div className="fh-wb-mgroup-row">
                            <span>观测时间</span>
                            <b>
                              {runtimeData.observed_at
                                ? `${formatTimestamp(runtimeData.observed_at, timezone, { includeDate: true })} ${formatTimezoneLabel(timezone)}`
                                : '未获取'}
                            </b>
                          </div>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <EmptyState icon="pulse" title="暂无运行指标" description="点击刷新全部以获取快照。" />
                  )
                ) : activeTab === 'sites' ? (
                  current.sites.phase === 'loading' ? (
                    <SkeletonLines rows={4} />
                  ) : current.sites.phase === 'cancelled' ? (
                    <InfoBanner tone="blue">已取消本次站点列表查询。</InfoBanner>
                  ) : current.sites.phase === 'error' && current.sites.error ? (
                    <CompactAlert
                      code={current.sites.error.code}
                      message={current.sites.error.message}
                      onRetry={() => retryOne('sites')}
                    />
                  ) : siteList && siteList.length > 0 ? (
                    <div className="fh-wb-scroll">
                      <table className="fh-wb-table fh-wb-table-clickable">
                        <thead>
                          <tr>
                            <th>站点名称</th>
                            <th>域名</th>
                            <th className="fh-wb-optional">监听</th>
                            <th>状态</th>
                            <th style={{ textAlign: 'right' }}>操作</th>
                          </tr>
                        </thead>
                        <tbody>
                          {siteList.map((site, idx) => {
                            const name = site.name ?? ''
                            return (
                              <tr
                                key={name || idx}
                                data-selected={name && selectedSiteName === name ? 'true' : undefined}
                                onClick={() => {
                                  if (name) openSiteDrawer(name)
                                }}
                              >
                                <td>
                                  <b>{name || '—'}</b>
                                </td>
                                <td className="fh-wb-mono">{site.server_name ?? '—'}</td>
                                <td className="fh-wb-optional">
                                  {Array.isArray(site.listen)
                                    ? site.listen.join(', ')
                                    : String(site.listen ?? site.port ?? '未获取')}
                                </td>
                                <td>
                                  <StatusDot
                                    label={
                                      site.enabled === false
                                        ? '未启用'
                                        : site.enabled === true
                                          ? '已启用'
                                          : '未获取'
                                    }
                                    tone={site.enabled === true ? 'green' : 'dim'}
                                  />
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  <Button
                                    variant="link"
                                    disabled={!name}
                                    onClick={(e) => {
                                      e.stopPropagation()
                                      if (name) openSiteDrawer(name)
                                    }}
                                  >
                                    查看详情
                                  </Button>
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <EmptyState
                      icon="servers"
                      title="站点列表为空"
                      description="远端合法返回 0 个站点；未自动推断存在未启用站点。"
                    />
                  )
                ) : activeTab === 'certs' ? (
                  <div className="fh-wb-stack">
                    <form
                      className="fh-wb-cert-form"
                      onSubmit={(e) => {
                        e.preventDefault()
                        void runCertCheck(certCheckInput)
                      }}
                    >
                      <input
                        type="text"
                        className="fh-wb-select fh-wb-cert-input"
                        aria-label="要检查证书的域名"
                        placeholder="输入域名主动触发 cert check（例如 lab.local）"
                        value={certCheckInput}
                        onChange={(e) => setCertCheckInput(e.target.value)}
                      />
                      <Button
                        type="submit"
                        variant="primary"
                        disabled={!certCheckInput.trim() || manualCertCheckState.phase === 'loading'}
                      >
                        {manualCertCheckState.phase === 'loading' ? '检查中...' : '检查证书'}
                      </Button>
                    </form>

                    {manualCertCheckState.phase === 'loading' ? (
                      <LoadingState
                        label={`正在检查 ${certCheckInput.trim()} 证书状态...`}
                        onCancel={cancelInFlightCertCheck}
                      />
                    ) : manualCertCheckState.phase === 'cancelled' ? (
                      <InfoBanner tone="blue">
                        已取消本次证书检查，点击「检查证书」可重新检查。
                      </InfoBanner>
                    ) : null}

                    {manualCertCheckState.phase === 'error' && manualCertCheckState.error ? (
                      <CompactAlert
                        code={manualCertCheckState.error.code}
                        message={manualCertCheckState.error.message}
                        onRetry={() => void runCertCheck(certCheckInput)}
                      />
                    ) : manualCertCheckState.data?.success && manualCertCheckState.data.data ? (
                      <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
                        <div className="fh-wb-row">
                          <h3>检查结果 · {manualCertCheckState.data.data.domain ?? certCheckInput.trim()}</h3>
                          <StatusDot
                            label={
                              manualCertCheckState.data.data.passed === true ||
                              manualCertCheckState.data.data.valid === true
                                ? '通过'
                                : manualCertCheckState.data.data.passed === false ||
                                    manualCertCheckState.data.data.valid === false
                                  ? '未通过'
                                  : String(manualCertCheckState.data.data.status ?? '已返回')
                            }
                            tone={
                              manualCertCheckState.data.data.passed === true ||
                              manualCertCheckState.data.data.valid === true
                                ? 'green'
                                : 'amber'
                            }
                          />
                        </div>
                        <p style={{ marginTop: 6 }}>
                          原始状态：<code>{manualCertCheckState.data.data.status ?? '—'}</code>
                          {typeof manualCertCheckState.data.data.days_left === 'number'
                            ? ` · 剩余 ${manualCertCheckState.data.data.days_left} 天`
                            : ''}
                        </p>
                      </div>
                    ) : null}

                    {current.certs.phase === 'loading' ? (
                      <SkeletonLines rows={4} />
                    ) : current.certs.phase === 'cancelled' ? (
                      <InfoBanner tone="blue">已取消本次证书列表查询。</InfoBanner>
                    ) : current.certs.phase === 'error' && current.certs.error ? (
                      <CompactAlert
                        code={current.certs.error.code}
                        message={current.certs.error.message}
                        onRetry={() => retryOne('certs')}
                      />
                    ) : certList && certList.length > 0 ? (
                      <div className="fh-wb-scroll">
                        <table className="fh-wb-table fh-wb-table-clickable">
                          <thead>
                            <tr>
                              <th>证书域名</th>
                              <th className="fh-wb-optional">签发机构</th>
                              <th className="fh-wb-optional">到期时间</th>
                              <th>剩余天数</th>
                              <th>状态</th>
                              <th style={{ textAlign: 'right' }}>操作</th>
                            </tr>
                          </thead>
                          <tbody>
                            {certList.map((cert, idx) => {
                              const meta = computeCertMeta(cert, renewBeforeDays)
                              return (
                                <tr
                                  key={meta.primaryDomain !== '—' ? meta.primaryDomain : idx}
                                  onClick={() => setSelectedCert(cert)}
                                >
                                  <td className="fh-wb-mono">
                                    <b>{meta.primaryDomain}</b>
                                  </td>
                                  <td className="fh-wb-optional">{cert.issuer ?? '未获取'}</td>
                                  <td className="fh-wb-optional">
                                    {meta.expiryRaw
                                      ? formatTimestamp(meta.expiryRaw, timezone, { includeDate: true })
                                      : '未获取'}
                                  </td>
                                  <td>{meta.daysLeft !== null ? `${meta.daysLeft} 天` : '未知'}</td>
                                  <td>
                                    <StatusDot label={meta.label} tone={meta.tone} />
                                  </td>
                                  <td style={{ textAlign: 'right' }}>
                                    <Button
                                      variant="link"
                                      onClick={(e) => {
                                        e.stopPropagation()
                                        setSelectedCert(cert)
                                      }}
                                    >
                                      详情
                                    </Button>
                                  </td>
                                </tr>
                              )
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <EmptyState
                        icon="shield"
                        title="未配置或未返回证书"
                        description="当前目标返回空证书列表（如纯 HTTP 站点配置），不包含私钥或敏感路径。如需核查特定域名，可在上方主动输入域名执行 cert check。"
                      />
                    )}
                    <div className="fh-wb-row">
                      <Tag icon="shield">续期提醒阈值：{renewBeforeDays} 天</Tag>
                      <Tag>零私钥展示</Tag>
                    </div>
                  </div>
                ) : (
                  <ConfigViewer
                    configTestState={current.configTest}
                    configShowState={configShowState}
                    onLoadConfig={() => void loadConfigShow(serverId)}
                    onCancelConfig={cancelInFlightConfigShow}
                    onRetryTest={() => retryOne('configTest')}
                  />
                )}
              </div>
            </section>
          </div>

          <div className="fh-wb-stack">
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
                ) : current.service.phase === 'cancelled' ? (
                  <StatusDot label="已取消" tone="dim" />
                ) : current.service.phase === 'error' && current.service.error ? (
                  <CompactAlert
                    code={current.service.error.code}
                    message={`${current.service.error.message}。此项失败不会覆盖其他已获授权维度的查询结果。`}
                    onRetry={() => retryOne('service')}
                  />
                ) : serviceData ? (
                  <KeyValueList
                    items={[
                      { key: '服务状态', value: String(serviceData.status ?? '未知') },
                      { key: 'PID', value: metricValue(serviceData.pid) },
                      { key: '来源', value: String(serviceData.source ?? '未获取') },
                      { key: '服务版本', value: serviceData.version ? String(serviceData.version) : '未获取' },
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

            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>配置校验摘要</h2>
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
                <hr />
                <Button variant="link" mini onClick={() => onChangeTab('config')}>
                  打开只读配置查看
                </Button>
              </div>
            </section>
          </div>
        </div>
      </div>

      <SiteDetailDrawer
        open={selectedSiteName !== null}
        siteName={selectedSiteName}
        listItem={activeSiteItem}
        state={activeSiteState}
        onClose={() => {
          cancelInFlightSiteDetail()
          setSelectedSiteName(null)
        }}
        onRefresh={() => {
          if (serverId && selectedSiteName) void loadSiteDetail(serverId, selectedSiteName, true)
        }}
        onCancel={cancelInFlightSiteDetail}
      />

      <CertDetailDrawer
        open={selectedCert !== null}
        cert={selectedCert}
        renewBeforeDays={renewBeforeDays}
        timezone={timezone}
        checkState={activeCertCheckState}
        onClose={() => {
          cancelInFlightCertCheck()
          setSelectedCert(null)
        }}
        onCheckDomain={(domain) => void runCertCheck(domain)}
        onCancelCheck={cancelInFlightCertCheck}
      />
    </>
  )
}
