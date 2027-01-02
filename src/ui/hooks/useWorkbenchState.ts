/**
 * Root state controller for the Fast-Https workbench.
 *
 * Strictly separates display state (theme, density, timezone, drawers) from
 * async RPC state so visual toggles and re-renders never trigger extra host
 * requests. Holds the latest real `ServerObservation` per target and the active
 * log query snapshot so drawers read cached state with zero extra calls.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import {
  createIdleState,
  isAbortError,
  type AsyncState,
  type DiagnosisBundle,
  type LogKind,
  type LogQuerySnapshot,
  type LogSince,
  type LogsNavIntent,
  type PatrolItemState,
  type PatrolRun,
  type ServerDetailTab,
  type ServerListSnapshot,
  type ServerObservation,
  type WorkbenchDataPort,
  type WorkbenchDisplayPrefs,
  type WorkbenchPageId,
  type WorkbenchThemeMode,
} from '../../contracts/workbench'

export type { LogsNavIntent }

export interface DrawerContentState {
  kind: 'prefs' | 'scope'
}

const DEFAULT_PREFS: WorkbenchDisplayPrefs = {
  themePreference: 'host',
  accent: 'blue',
  density: 'normal',
  timezone: 'cst',
}

export function useWorkbenchState(port: WorkbenchDataPort, hostTheme: WorkbenchThemeMode) {
  const [page, setPage] = useState<WorkbenchPageId>('overview')
  const [previousPage, setPreviousPage] = useState<WorkbenchPageId | null>(null)
  const [serverId, setServerId] = useState<string>('')
  const [logsIntent, setLogsIntent] = useState<LogsNavIntent | null>(null)
  const [prefs, setPrefs] = useState<WorkbenchDisplayPrefs>(DEFAULT_PREFS)
  const [drawer, setDrawer] = useState<DrawerContentState | null>(null)
  const [selectedSettingsId, setSelectedSettingsId] = useState<string>('')
  const [serversState, setServersState] = useState<AsyncState<ServerListSnapshot>>(
    () => createIdleState<ServerListSnapshot>(),
  )
  const [observations, setObservations] = useState<Record<string, ServerObservation>>({})
  const [activeLogSnapshot, setActiveLogSnapshot] = useState<LogQuerySnapshot | null>(null)

  // Persisted Patrol state across page transitions (e.g. viewing a snapshot in Logs and returning).
  const [patrolSelection, setPatrolSelection] = useState<ReadonlySet<string>>(() => new Set())
  const [patrolKind, setPatrolKind] = useState<LogKind>('access')
  const [patrolSince, setPatrolSince] = useState<LogSince>('30m')
  const [patrolLimit, setPatrolLimit] = useState<number>(50)
  const [patrolConcurrency, setPatrolConcurrency] = useState<number>(2)
  const [patrolRun, setPatrolRun] = useState<PatrolRun | null>(null)
  const [detailTab, setDetailTab] = useState<ServerDetailTab>('metrics')
  const [diagnosisBundles, setDiagnosisBundles] = useState<Record<string, DiagnosisBundle>>({})

  const serversAbortRef = useRef<AbortController | null>(null)
  const serversSeqRef = useRef(0)
  const intentNonceRef = useRef(0)
  const patrolAbortRef = useRef<AbortController | null>(null)
  const patrolRunIdRef = useRef(0)

  const refreshServers = useCallback(async () => {
    serversAbortRef.current?.abort()
    const controller = new AbortController()
    serversAbortRef.current = controller
    const seq = ++serversSeqRef.current

    setServersState((prev) => ({
      phase: 'loading',
      data: prev.data,
      error: null,
      updatedAt: prev.updatedAt,
    }))

    try {
      const snapshot = await port.listServers(controller.signal)
      if (controller.signal.aborted || seq !== serversSeqRef.current) return
      const now = new Date().toISOString()
      setServersState({
        phase: snapshot.servers.length > 0 ? 'success' : 'empty',
        data: snapshot,
        error: null,
        updatedAt: now,
      })
      const firstId = snapshot.servers[0]?.id ?? ''
      setServerId((prev) => (prev && snapshot.servers.some((s) => s.id === prev) ? prev : firstId))
      setSelectedSettingsId((prev) =>
        prev && snapshot.servers.some((s) => s.id === prev) ? prev : firstId,
      )
    } catch (error) {
      if (controller.signal.aborted || seq !== serversSeqRef.current) return
      if (isAbortError(error, controller.signal)) {
        setServersState((prev) => ({ ...prev, phase: 'cancelled' }))
        return
      }
      const code =
        typeof error === 'object' && error !== null && typeof (error as { code?: unknown }).code === 'string'
          ? (error as { code: string }).code
          : 'CONNECTION_FAILED'
      const message = error instanceof Error ? error.message : '加载服务器列表失败'
      setServersState((prev) => ({
        phase: 'error',
        data: prev.data,
        error: { code, message },
        updatedAt: prev.updatedAt,
      }))
    }
  }, [port])

  useEffect(() => {
    void refreshServers()
    return () => {
      serversAbortRef.current?.abort()
      patrolAbortRef.current?.abort()
    }
  }, [refreshServers])

  const recordObservation = useCallback((obs: ServerObservation) => {
    setObservations((prev) => ({ ...prev, [obs.serverId]: obs }))
  }, [])

  const resolvedTheme: WorkbenchThemeMode =
    prefs.themePreference === 'host' ? hostTheme : prefs.themePreference

  const consumeLogsIntent = useCallback((nonce: number) => {
    setLogsIntent((prev) => (prev && prev.nonce === nonce ? null : prev))
  }, [])

  const navigate = useCallback((nextPage: WorkbenchPageId, fromPage?: WorkbenchPageId) => {
    setDrawer(null)
    setLogsIntent(null)
    setPreviousPage(fromPage ?? null)
    setPage(nextPage)
  }, [])

  const openLogs = useCallback(
    (targetId: string, kind: LogKind = 'access', fromPage?: WorkbenchPageId, since: LogSince = '30m') => {
      setDrawer(null)
      setServerId(targetId)
      setPreviousPage(fromPage ?? null)
      setLogsIntent({
        mode: 'query',
        serverId: targetId,
        kind,
        since,
        nonce: ++intentNonceRef.current,
      })
      setPage('logs')
    },
    [],
  )

  const openPatrolResult = useCallback((item: PatrolItemState) => {
    setDrawer(null)
    setServerId(item.serverId)
    setPreviousPage('patrol')
    const snapshot: LogQuerySnapshot | null = item.result
      ? { params: item.params, result: item.result }
      : null
    setActiveLogSnapshot(snapshot)
    setLogsIntent({
      mode: 'snapshot',
      serverId: item.serverId,
      kind: item.params.action,
      since: item.params.since,
      limit: item.params.limit,
      snapshot,
      cancelled: item.phase === 'cancelled',
      nonce: ++intentNonceRef.current,
    })
    setPage('logs')
  }, [])

  const openServerDetail = useCallback(
    (targetId: string, fromPage?: WorkbenchPageId, tab: ServerDetailTab = 'metrics') => {
      setDrawer(null)
      setLogsIntent(null)
      setServerId(targetId)
      setDetailTab(tab)
      setPreviousPage(fromPage ?? 'overview')
      setPage('detail')
    },
    [],
  )

  const recordDiagnosisBundle = useCallback((bundle: DiagnosisBundle) => {
    setDiagnosisBundles((prev) => ({ ...prev, [bundle.serverId]: bundle }))
  }, [])

  const openDiagnosis = useCallback((targetId: string, fromPage?: WorkbenchPageId) => {
    setDrawer(null)
    setLogsIntent(null)
    setServerId(targetId)
    setPreviousPage(fromPage ?? 'overview')
    setPage('diagnosis')
  }, [])

  const openSettings = useCallback((focusServerId?: string) => {
    setDrawer(null)
    setLogsIntent(null)
    if (focusServerId) setSelectedSettingsId(focusServerId)
    setPage('settings')
  }, [])

  const toggleTheme = useCallback(() => {
    setPrefs((prev) => {
      const current = prev.themePreference === 'host' ? hostTheme : prev.themePreference
      return { ...prev, themePreference: current === 'dark' ? 'light' : 'dark' }
    })
  }, [hostTheme])

  const updatePrefs = useCallback((patch: Partial<WorkbenchDisplayPrefs>) => {
    setPrefs((prev) => ({ ...prev, ...patch }))
  }, [])

  return {
    servers: serversState.data?.servers ?? [],
    hostInfo: serversState.data?.host ?? null,
    serversState,
    refreshServers,
    observations,
    recordObservation,
    activeLogSnapshot,
    setActiveLogSnapshot,
    patrolSelection,
    setPatrolSelection,
    patrolKind,
    setPatrolKind,
    patrolSince,
    setPatrolSince,
    patrolLimit,
    setPatrolLimit,
    patrolConcurrency,
    setPatrolConcurrency,
    patrolRun,
    setPatrolRun,
    patrolAbortRef,
    patrolRunIdRef,
    detailTab,
    setDetailTab,
    diagnosisBundles,
    recordDiagnosisBundle,
    page,
    previousPage,
    serverId,
    setServerId,
    logsIntent,
    consumeLogsIntent,
    prefs,
    resolvedTheme,
    drawer,
    setDrawer,
    selectedSettingsId,
    setSelectedSettingsId,
    navigate,
    openLogs,
    openPatrolResult,
    openServerDetail,
    openDiagnosis,
    openSettings,
    toggleTheme,
    updatePrefs,
  }
}
