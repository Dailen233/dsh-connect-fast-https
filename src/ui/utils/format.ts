/**
 * Shared formatting, error presentation, and status classification utilities.
 * Extracted out of the demo adapter so live and demo modes share exact UI copy.
 */

import type { LogRecord, LogSince, StatusTone, WorkbenchTimezone } from '../../contracts/workbench'

export interface ErrorPresentation {
  title: string
  tone: StatusTone
  suggestion: string
}

const ERROR_META: Record<string, ErrorPresentation> = {
  PERMISSION_DENIED: {
    title: '读取权限不足',
    tone: 'red',
    suggestion: '当前 SSH/系统账户无权访问目标资源，请管理员核对最小只读权限。',
  },
  COMMAND_NOT_ALLOWED: {
    title: '命令被远端策略拒绝',
    tone: 'red',
    suggestion: '远端执行策略拒绝了本次只读命令。查询已停止，不会自动重试或更换方式补查。',
  },
  LOG_SOURCE_UNAVAILABLE: {
    title: '日志源不可用',
    tone: 'red',
    suggestion: '目标日志文件无法读取或属于受限/软链来源，请管理员核对日志源状态。',
  },
  REMOTE_COMMAND_FAILED: {
    title: '远端命令执行失败',
    tone: 'red',
    suggestion: '远端返回非零退出码且无合法业务 JSON，可能是 ForceCommand 拒绝或远端环境异常。',
  },
  CONNECTION_FAILED: {
    title: '连接或主机指纹校验失败',
    tone: 'red',
    suggestion: '请检查网络连通性、SSH 端口与专用 known_hosts 主机指纹配置。',
  },
  OPERATION_TIMEOUT: {
    title: '查询超时',
    tone: 'amber',
    suggestion: '命令超过超时上限被中止。本地超时无法确认远端命令是否已结束，请核对目标负载后重试。',
  },
  CLI_NOT_FOUND: {
    title: '未找到 Fast-Https CLI',
    tone: 'red',
    suggestion: '请管理员核对目标服务器上的 cliPath 配置与安装状态。',
  },
  CAPABILITY_UNAVAILABLE: {
    title: 'CLI 不支持该命令',
    tone: 'amber',
    suggestion: '请核对目标服务器 Fast-Https CLI 版本是否支持该只读子命令。',
  },
  SERVICE_UNREACHABLE: {
    title: '服务运行态不可达',
    tone: 'amber',
    suggestion: 'Fast-Https 服务可能处于停机态，或管理接口当前不可访问。',
  },
  CONFIG_INVALID: {
    title: '配置校验未通过',
    tone: 'amber',
    suggestion: '官方配置校验返回存在配置错误，请结合校验明细人工排查，工作台不执行写入。',
  },
  NOT_FOUND: {
    title: '未找到目标对象',
    tone: 'amber',
    suggestion: '请求的站点、证书或记录在当前目标上不存在。',
  },
  INVALID_ARGUMENT: {
    title: '参数或响应格式无效',
    tone: 'amber',
    suggestion: '请检查查询参数（如域名、状态码、时间范围）是否符合契约，或核对远端 CLI 输出。',
  },
  SERVER_UNAVAILABLE: {
    title: '服务器不可用或未授权',
    tone: 'red',
    suggestion: '目标 ID 不存在或未授予只读权限，工作台不会自动切换至其他目标。',
  },
  SERVER_REQUIRED: {
    title: '需要指定精确服务器 ID',
    tone: 'amber',
    suggestion: '多目标环境下必须显式选择一台已授权服务器。',
  },
  INVALID_SERVER: {
    title: '服务器 ID 不合法',
    tone: 'amber',
    suggestion: '不支持通配符或批量表达式，请使用精确服务器 ID。',
  },
  ABORTED: {
    title: '查询已取消',
    tone: 'dim',
    suggestion: '本次请求已由用户或页面切换取消；远端是否停止执行需视传输状态而定。',
  },
  FORBIDDEN: {
    title: '未获宿主访问授权',
    tone: 'red',
    suggestion: '仅经过认证的宿主拥有者会话允许调用 Fast-Https 只读接口。',
  },
  HOST_BRIDGE_UNAVAILABLE: {
    title: '宿主通信桥不可用',
    tone: 'red',
    suggestion: '当前宿主环境未提供受保护的 Connection RPC 服务，无法获取实时数据。',
  },
  INTERNAL_ERROR: {
    title: '宿主内部错误',
    tone: 'red',
    suggestion: '只读请求在宿主侧发生异常，请查看宿主脱敏日志。',
  },
}

export function describeError(code: string | undefined): ErrorPresentation {
  if (code && Object.hasOwn(ERROR_META, code)) {
    return ERROR_META[code] as ErrorPresentation
  }
  return {
    title: '查询失败',
    tone: 'red',
    suggestion: '请核对错误码与目标服务器状态后手动重试。',
  }
}

export function formatTimezoneLabel(timezone: WorkbenchTimezone): string {
  return timezone === 'utc' ? 'UTC' : '北京时间'
}

export function formatTimestamp(
  value: string | undefined | null,
  timezone: WorkbenchTimezone,
  options: { includeDate?: boolean } = {},
): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  const timeZone = timezone === 'utc' ? 'UTC' : 'Asia/Shanghai'
  const formatter = new Intl.DateTimeFormat('zh-CN', {
    timeZone,
    hour12: false,
    ...(options.includeDate ? { month: '2-digit', day: '2-digit' } : {}),
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
  return formatter.format(date)
}

export function formatSinceLabel(since: LogSince): string {
  switch (since) {
    case '15m':
      return '近 15 分钟'
    case '30m':
      return '近 30 分钟'
    case '1h':
      return '近 1 小时'
    case '6h':
      return '近 6 小时'
    case '24h':
      return '近 24 小时'
  }
}

export function formatBytes(bytes: number | undefined | null): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}

export function getRecordTime(record: LogRecord): string {
  if (typeof record.time === 'string' && record.time.length > 0) return record.time
  if (typeof record.timestamp === 'string' && record.timestamp.length > 0) return record.timestamp
  return ''
}

export function getRecordText(record: LogRecord, kind: 'access' | 'error'): string {
  if (kind === 'error') {
    if (typeof record.message === 'string' && record.message.length > 0) return record.message
    if (typeof record.reason === 'string' && record.reason.length > 0) return record.reason
    return '—'
  }
  return typeof record.path === 'string' && record.path.length > 0 ? record.path : '—'
}

export function getRecordHost(record: LogRecord): string {
  return typeof record.host === 'string' && record.host.length > 0 ? record.host : '—'
}

export function getRecordBadgeValue(record: LogRecord, kind: 'access' | 'error'): number | string {
  if (kind === 'error') {
    const level = typeof record.level === 'string' ? record.level.toUpperCase() : 'ERROR'
    return level
  }
  if (typeof record.status === 'number') return record.status
  if (typeof record.status === 'string' && record.status.length > 0) return record.status
  return '—'
}

export function isHostRedacted(host: string): boolean {
  const trimmed = host.trim()
  if (!trimmed) return false
  return (
    /redacted|omitted|脱敏|\*{3}/i.test(trimmed) ||
    trimmed === '[ip]' ||
    /^\[.*\]$/.test(trimmed) ||
    /^<.*>$/.test(trimmed)
  )
}

export function isAssociableHost(host: string): boolean {
  const trimmed = host.trim()
  if (!trimmed) return false
  const lower = trimmed.toLowerCase()
  if (trimmed === '—' || trimmed === '-' || lower === 'unknown') return false
  return !isHostRedacted(trimmed)
}

export function parseTimestampMs(value: string | undefined | null): number | null {
  if (!value || typeof value !== 'string' || value.trim().length === 0) return null
  const ms = Date.parse(value)
  return Number.isFinite(ms) ? ms : null
}

export function hasAnyLogTruncation(data: {
  limit_truncated?: boolean
  output_truncated?: boolean
  context_truncated?: boolean
  scan_truncated?: boolean
  record_truncated?: boolean
  truncated?: boolean
}): boolean {
  return Boolean(
    data.limit_truncated ||
      data.output_truncated ||
      data.context_truncated ||
      data.scan_truncated ||
      data.record_truncated ||
      data.truncated,
  )
}

export function isPolicyOrPermissionError(code: string | undefined): boolean {
  return (
    code === 'PERMISSION_DENIED' ||
    code === 'COMMAND_NOT_ALLOWED' ||
    code === 'FORBIDDEN' ||
    code === 'SERVER_UNAVAILABLE'
  )
}
