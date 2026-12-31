/**
 * Host-agnostic workbench data contracts for Fast-Https UI.
 *
 * UI components consume only these interfaces. Host-specific loaders, theme
 * bindings, navigation, and future MCP Apps / Windows adapters live outside
 * `src/ui/` and satisfy `WorkbenchDataPort` / `WorkbenchHostAdapter`.
 */

export type WorkbenchPageId =
  | 'overview'
  | 'patrol'
  | 'logs'
  | 'diagnosis'
  | 'detail'
  | 'settings'

export type LogKind = 'access' | 'error'

export type TimeWindowMinutes = 15 | 30 | 60

export type StatusTone = 'blue' | 'green' | 'amber' | 'red' | 'violet' | 'dim'

export type WorkbenchThemeMode = 'light' | 'dark'

export type WorkbenchThemePreference = 'host' | 'light' | 'dark'

export type WorkbenchAccent = 'blue' | 'gray'

export type WorkbenchDensity = 'normal' | 'dense'

export type WorkbenchTimezone = 'cst' | 'utc'

export type DataMode = 'demo' | 'live'

export interface WorkbenchDisplayPrefs {
  themePreference: WorkbenchThemePreference
  accent: WorkbenchAccent
  density: WorkbenchDensity
  timezone: WorkbenchTimezone
}

export type QueryProblemCode =
  | 'PERMISSION_DENIED'
  | 'COMMAND_NOT_ALLOWED'
  | 'LOG_SOURCE_UNAVAILABLE'
  | 'missing'
  | 'unknown'

export interface QueryProblem {
  title: string
  code: QueryProblemCode
  tone: StatusTone
  reason: string
  suggestion: string
}

export interface LogRecord {
  id: number
  /** Clock offset `MM:SS` within the snapshot hour for demo formatting, or ISO timestamp in live mode. */
  time: string
  status: number | 'ERROR'
  method: string
  pathOrMessage: string
  host: string
  hostRedacted?: boolean
  queryStripped?: boolean
  errorExplanation?: string
}

export interface LogQueryResult {
  serverId: string
  kind: LogKind
  minutes: TimeWindowMinutes
  dataMode: DataMode
  snapshotDate: string
  sourceState: 'scanned' | 'empty' | 'missing' | 'unknown'
  rangeComplete: boolean
  limitTruncated: boolean
  outputTruncated: boolean
  outputBytes?: number
  scannedBytes: number
  skippedNonJsonLines?: number
  warnings: string[]
  problem: QueryProblem | null
  records: LogRecord[]
}

export interface ServerPermissions {
  read: boolean
  writeConfig: false
  lifecycle: false
  commandTimeoutSecs: number
  defaultServer: boolean
}

export interface ServerSummary {
  id: string
  label: string
  mode: 'ssh' | 'local'
  readonly: true
  defaultLogKind: LogKind
  snapshotTime: string
  queryOk: boolean
  outcomeLabel: string
  outcomeTone: StatusTone
  outcomeSummary: string
  outcomeExplain: string
  errorCode?: QueryProblemCode
  permissions: ServerPermissions
}

export interface RuntimeMetricsSnapshot {
  pid: number
  startedAt: string
  totalRequests: number
  totalAccepted: number
  note: string
}

export interface SiteSummary {
  name: string
  serverName: string
  port: number
  enabled: boolean
  note: string
}

export interface ServerDetailSnapshot {
  serverId: string
  cliVersion: string
  hasExtendedSnapshot: boolean
  runtimeStatus?: { label: string; tone: StatusTone }
  serviceStatus?: { label: string; tone: StatusTone; problemCode?: string; explanation: string }
  configValidation?: { label: string; tone: StatusTone }
  siteCount?: number
  metrics?: RuntimeMetricsSnapshot
  sites?: SiteSummary[]
  certNote?: string
}

export interface DiagnosisEvent {
  id: number
  time: string
  kind: LogKind
  recordId: number
  title: string
  host: string
  badge: string
  tone: StatusTone
  detailTitle: string
  evidenceNote: string
}

export interface DiagnosisSnapshot {
  serverId: string
  dataMode: DataMode
  accessCount: number
  error502Count: number
  upstreamErrorCount: number
  rangeComplete: boolean
  events: DiagnosisEvent[]
  adviceTitle: string
  adviceBody: string
  unavailableReason?: string
}

export interface ConnectionProbeResult {
  serverId: string
  dataMode: DataMode
  ok: boolean
  message: string
}

export interface WorkbenchDataPort {
  readonly dataMode: DataMode
  readonly snapshotDate: string
  readonly snapshotHourCst: number
  readonly snapshotHourUtc: number
  readonly snapshotMinute: string
  listServers(): ServerSummary[]
  queryLogs(serverId: string, kind: LogKind, minutes: TimeWindowMinutes): LogQueryResult
  getServerDetail(serverId: string): ServerDetailSnapshot
  getDiagnosis(serverId: string): DiagnosisSnapshot
  probeConnection(serverId: string): ConnectionProbeResult
}

export interface WorkbenchHostAdapter {
  /** Resolved theme reported by the host shell. */
  hostTheme: WorkbenchThemeMode
  /** Subscribe to host theme changes. Returns unsubscribe function. */
  subscribeHostTheme?: (listener: (mode: WorkbenchThemeMode) => void) => () => void
  /** Optional host callback to return to the primary conversation surface without resetting session state. */
  onReturnToHost?: () => void
  /** Host name shown only in read-only metadata areas. */
  hostLabel?: string
}
