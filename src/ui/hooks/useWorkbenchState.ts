/**
 * State controller hook for the Fast-Https workbench.
 *
 * Keeps navigation, display preferences, log filters, and demo patrol state
 * isolated inside React without touching global browser state.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type {
  LogKind,
  ServerSummary,
  TimeWindowMinutes,
  WorkbenchDataPort,
  WorkbenchDisplayPrefs,
  WorkbenchPageId,
  WorkbenchThemeMode,
} from '../../contracts/workbench'

export interface PatrolJobState {
  serverIds: string[]
  kind: LogKind
  minutes: TimeWindowMinutes
  running: boolean
  doneCount: number
  cancelled: boolean
}

export interface DrawerContentState {
  kind: 'prefs' | 'scope' | 'record'
  recordId?: number
}

const DEFAULT_PREFS: WorkbenchDisplayPrefs = {
  themePreference: 'host',
  accent: 'blue',
  density: 'normal',
  timezone: 'cst',
}

export function useWorkbenchState(port: WorkbenchDataPort, hostTheme: WorkbenchThemeMode) {
  const servers: ServerSummary[] = useMemo(() => port.listServers(), [port])
  const initialServerId = servers[0]?.id ?? ''

  const [page, setPage] = useState<WorkbenchPageId>('overview')
  const [previousPage, setPreviousPage] = useState<WorkbenchPageId | null>(null)
  const [serverId, setServerId] = useState<string>(initialServerId)
  const [logKind, setLogKind] = useState<LogKind>('access')
  const [minutes, setMinutes] = useState<TimeWindowMinutes>(30)
  const [prefs, setPrefs] = useState<WorkbenchDisplayPrefs>(DEFAULT_PREFS)
  const [drawer, setDrawer] = useState<DrawerContentState | null>(null)
  const [selectedSettingsId, setSelectedSettingsId] = useState<string>(initialServerId)
  const [probedIds, setProbedIds] = useState<ReadonlySet<string>>(() => new Set())
  const [patrolSelection, setPatrolSelection] = useState<ReadonlySet<string>>(() => new Set())
  const [patrolKind, setPatrolKind] = useState<LogKind>('access')
  const [patrolMinutes, setPatrolMinutes] = useState<TimeWindowMinutes>(30)
  const [patrolJob, setPatrolJob] = useState<PatrolJobState | null>(null)

  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const clearPatrolTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearInterval(timerRef.current)
      timerRef.current = null
    }
  }, [])

  useEffect(() => clearPatrolTimer, [clearPatrolTimer])

  const resolvedTheme: WorkbenchThemeMode =
    prefs.themePreference === 'host' ? hostTheme : prefs.themePreference

  const navigate = useCallback((nextPage: WorkbenchPageId, fromPage?: WorkbenchPageId) => {
    setDrawer(null)
    setPreviousPage(fromPage ?? null)
    setPage(nextPage)
  }, [])

  const openLogs = useCallback(
    (targetId: string, kind: LogKind, fromPage?: WorkbenchPageId, nextMinutes: TimeWindowMinutes = 30) => {
      setDrawer(null)
      setServerId(targetId)
      setLogKind(kind)
      setMinutes(nextMinutes)
      setPreviousPage(fromPage ?? null)
      setPage('logs')
    },
    [],
  )

  const openServerDetail = useCallback((targetId: string, fromPage?: WorkbenchPageId) => {
    setDrawer(null)
    setServerId(targetId)
    setPreviousPage(fromPage ?? 'overview')
    setPage('detail')
  }, [])

  const openSettings = useCallback((focusServerId?: string) => {
    setDrawer(null)
    if (focusServerId) setSelectedSettingsId(focusServerId)
    setPage('settings')
  }, [])

  const openNewPatrol = useCallback(
    (preselectId?: string) => {
      setDrawer(null)
      if (!patrolJob?.running) {
        setPatrolJob(null)
        setPatrolSelection(preselectId ? new Set([preselectId]) : new Set())
        const found = servers.find((s) => s.id === preselectId)
        setPatrolKind(found?.defaultLogKind ?? 'access')
        setPatrolMinutes(30)
      }
      setPage('patrol')
    },
    [patrolJob?.running, servers],
  )

  const startPatrol = useCallback(() => {
    if (patrolSelection.size === 0 || patrolJob?.running) return
    const ids = [...patrolSelection]
    clearPatrolTimer()
    setPatrolJob({
      serverIds: ids,
      kind: patrolKind,
      minutes: patrolMinutes,
      running: true,
      doneCount: 0,
      cancelled: false,
    })
    timerRef.current = setInterval(() => {
      setPatrolJob((prev) => {
        if (!prev || !prev.running) {
          clearPatrolTimer()
          return prev
        }
        const nextDone = prev.doneCount + 1
        if (nextDone >= prev.serverIds.length) {
          clearPatrolTimer()
          return { ...prev, doneCount: prev.serverIds.length, running: false }
        }
        return { ...prev, doneCount: nextDone }
      })
    }, 650)
  }, [clearPatrolTimer, patrolJob?.running, patrolKind, patrolMinutes, patrolSelection])

  const cancelPatrol = useCallback(() => {
    clearPatrolTimer()
    setPatrolJob((prev) => (prev && prev.running ? { ...prev, running: false, cancelled: true } : prev))
  }, [clearPatrolTimer])

  const resetPatrol = useCallback(() => {
    clearPatrolTimer()
    setPatrolJob(null)
  }, [clearPatrolTimer])

  const toggleTheme = useCallback(() => {
    setPrefs((prev) => {
      const current = prev.themePreference === 'host' ? hostTheme : prev.themePreference
      return { ...prev, themePreference: current === 'dark' ? 'light' : 'dark' }
    })
  }, [hostTheme])

  const updatePrefs = useCallback((patch: Partial<WorkbenchDisplayPrefs>) => {
    setPrefs((prev) => ({ ...prev, ...patch }))
  }, [])

  const runProbe = useCallback((targetId: string) => {
    const result = port.probeConnection(targetId)
    if (result.ok) {
      setProbedIds((prev) => {
        const next = new Set(prev)
        next.add(targetId)
        return next
      })
    }
    return result
  }, [port])

  return {
    servers,
    page,
    previousPage,
    serverId,
    setServerId,
    logKind,
    setLogKind,
    minutes,
    setMinutes,
    prefs,
    resolvedTheme,
    drawer,
    setDrawer,
    selectedSettingsId,
    setSelectedSettingsId,
    probedIds,
    patrolSelection,
    setPatrolSelection,
    patrolKind,
    setPatrolKind,
    patrolMinutes,
    setPatrolMinutes,
    patrolJob,
    navigate,
    openLogs,
    openServerDetail,
    openSettings,
    openNewPatrol,
    startPatrol,
    cancelPatrol,
    resetPatrol,
    toggleTheme,
    updatePrefs,
    runProbe,
  }
}
