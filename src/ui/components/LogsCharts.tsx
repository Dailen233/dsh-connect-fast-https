/**
 * Zero-dependency SVG/CSS log analytics panel (Task E).
 *
 * Strictly derived from the active `LogQueryData` snapshot (zero extra RPC).
 * - Never fabricates continuous trends when fewer than 2 valid timestamps exist.
 * - Never zero-fills uncovered time periods.
 * - Explicitly labels partial/truncated sample scope.
 */

import { useMemo, useState } from 'react'
import type { LogQueryData, WorkbenchTimezone } from '../../contracts/workbench'
import {
  classifyErrorType,
  formatBucketLabel,
  getHttpStatusClass,
  getRecordTime,
  hasAnyLogTruncation,
  parseTimestampMs,
  type ErrorTypeKey,
} from '../utils/format'
import { HTTP_STATUS_COLORS } from '../theme/tokens'
import { Icon } from './Icons'
import { Tag } from './StatusTag'

export interface TimeBucketSelection {
  startMs: number
  endMs: number
  label: string
}

interface ChartBucket {
  index: number
  startMs: number
  endMs: number
  count: number
  errorCount: number
  label: string
}

function buildTimeBuckets(
  data: LogQueryData,
  timezone: WorkbenchTimezone,
): { buckets: ChartBucket[]; validCount: number; spanMs: number; insufficient: boolean } {
  const points: Array<{ ms: number; isErr: boolean }> = []
  for (const r of data.records) {
    const ms = parseTimestampMs(getRecordTime(r))
    if (ms === null) continue
    const isErr =
      data.action === 'error' ||
      (typeof r.status === 'number' && r.status >= 500) ||
      Number(r.status) >= 500
    points.push({ ms, isErr })
  }

  if (points.length < 2) {
    return { buckets: [], validCount: points.length, spanMs: 0, insufficient: true }
  }

  let minMs = points[0]!.ms
  let maxMs = points[0]!.ms
  for (const p of points) {
    if (p.ms < minMs) minMs = p.ms
    if (p.ms > maxMs) maxMs = p.ms
  }

  const rawSpan = maxMs - minMs
  if (rawSpan <= 0) {
    return { buckets: [], validCount: points.length, spanMs: 0, insufficient: true }
  }

  const bucketCount = Math.min(12, Math.max(4, Math.ceil(points.length / 3)))
  const stepMs = Math.max(1000, Math.ceil((rawSpan + 1) / bucketCount))
  const buckets: ChartBucket[] = Array.from({ length: bucketCount }, (_, i) => {
    const startMs = minMs + i * stepMs
    const endMs = startMs + stepMs
    return {
      index: i,
      startMs,
      endMs,
      count: 0,
      errorCount: 0,
      label: formatBucketLabel(startMs, timezone, rawSpan),
    }
  })

  for (const p of points) {
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((p.ms - minMs) / stepMs)))
    const bucket = buckets[idx]!
    bucket.count++
    if (p.isErr) bucket.errorCount++
  }

  return { buckets, validCount: points.length, spanMs: rawSpan, insufficient: false }
}

export function LogsCharts({
  data,
  timezone,
  localStatus,
  onSelectLocalStatus,
  selectedErrorType,
  onSelectErrorType,
  selectedLevel,
  onSelectLevel,
  selectedBucket,
  onSelectBucket,
}: {
  data: LogQueryData
  timezone: WorkbenchTimezone
  localStatus: string
  onSelectLocalStatus: (val: string) => void
  selectedErrorType: ErrorTypeKey | ''
  onSelectErrorType: (val: ErrorTypeKey | '') => void
  selectedLevel: string
  onSelectLevel: (val: string) => void
  selectedBucket: TimeBucketSelection | null
  onSelectBucket: (bucket: TimeBucketSelection | null) => void
}) {
  const [hoveredBucket, setHoveredBucket] = useState<ChartBucket | null>(null)
  const [hoveredCode, setHoveredCode] = useState<{ code: string; count: number } | null>(null)

  const records = data.records
  const isPartialSample = !data.range_complete || hasAnyLogTruncation(data)

  const statusClasses = useMemo(() => {
    if (data.action !== 'access') return null
    const map = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, other: 0 }
    for (const r of records) {
      map[getHttpStatusClass(r.status)]++
    }
    return map
  }, [data.action, records])

  const distribution = useMemo(() => {
    if (data.action !== 'access') return []
    const counts: Record<string, number> = {}
    for (const r of records) {
      const code = String(r.status ?? '')
      if (!code) continue
      counts[code] = (counts[code] ?? 0) + 1
    }
    return Object.entries(counts)
      .map(([code, count]) => ({
        code,
        count,
        color:
          HTTP_STATUS_COLORS[code] ??
          (code.startsWith('2')
            ? '#299e7c'
            : code.startsWith('4')
              ? '#e8a23a'
              : code.startsWith('5')
                ? '#e5625b'
                : '#7c8ba1'),
      }))
      .sort((a, b) => a.code.localeCompare(b.code))
  }, [data.action, records])

  const errorSummary = useMemo(() => {
    if (data.action !== 'error') return null
    const levelCounts: Record<string, number> = {}
    const typeCounts: Array<{ key: ErrorTypeKey; label: string; count: number }> = []
    const typeMap = new Map<ErrorTypeKey, { label: string; count: number }>()
    for (const r of records) {
      const lvl = typeof r.level === 'string' && r.level.trim() ? r.level.trim().toUpperCase() : 'ERROR'
      levelCounts[lvl] = (levelCounts[lvl] ?? 0) + 1
      const classified = classifyErrorType(r)
      const prev = typeMap.get(classified.key)
      if (prev) prev.count++
      else typeMap.set(classified.key, { label: classified.label, count: 1 })
    }
    for (const [key, info] of typeMap.entries()) {
      typeCounts.push({ key, label: info.label, count: info.count })
    }
    typeCounts.sort((a, b) => b.count - a.count)
    return {
      levels: Object.entries(levelCounts).sort((a, b) => b[1] - a[1]),
      types: typeCounts,
    }
  }, [data.action, records])

  const trend = useMemo(() => buildTimeBuckets(data, timezone), [data, timezone])
  const maxBucket = useMemo(
    () => trend.buckets.reduce((max, b) => Math.max(max, b.count), 1),
    [trend.buckets],
  )

  return (
    <div className="fh-wb-charts-wrap">
      <div className="fh-wb-summary-logs">
        <div className="fh-wb-metric">
          <div className="fh-wb-metric-caption">
            <Icon name="log" />
            <span>{data.action === 'error' ? '错误样本' : '访问样本'}</span>
          </div>
          <div className="fh-wb-value">
            {records.length}
            <small>条</small>
          </div>
        </div>

        {data.action === 'access' && statusClasses ? (
          <>
            <div className="fh-wb-metric">
              <div className="fh-wb-metric-caption">
                <span>分类统计（点击筛选）</span>
              </div>
              <div className="fh-wb-class-chips">
                {(['2xx', '4xx', '5xx'] as const).map((cls) => (
                  <button
                    key={cls}
                    type="button"
                    className={`fh-wb-class-chip fh-wb-class-${cls}`}
                    data-active={localStatus === cls ? 'true' : undefined}
                    onClick={() => onSelectLocalStatus(localStatus === cls ? '' : cls)}
                  >
                    <span>{cls}</span>
                    <b>{statusClasses[cls]}</b>
                  </button>
                ))}
              </div>
            </div>
            <div className="fh-wb-metric">
              <div className="fh-wb-metric-caption">
                <Icon name="cross" />
                <span>502 请求</span>
              </div>
              <div className="fh-wb-value fh-wb-tone-red">
                {records.filter((r) => r.status === 502).length}
                <small>条</small>
              </div>
            </div>
            <div className="fh-wb-metric">
              <div className="fh-wb-metric-caption">
                <span>HTTP 状态码分布</span>
                <small className="fh-wb-right">
                  {hoveredCode
                    ? `${hoveredCode.code}: ${hoveredCode.count} 条 (${((hoveredCode.count * 100) / Math.max(1, records.length)).toFixed(0)}%)`
                    : isPartialSample
                      ? '部分 / 截断样本'
                      : '仅当前返回样本'}
                </small>
              </div>
              <div className="fh-wb-dist-bar" role="img" aria-label="HTTP 状态码分布条">
                {distribution.map((item) => (
                  <button
                    key={item.code}
                    type="button"
                    className="fh-wb-dist-seg"
                    title={`${item.code} · ${item.count} 条（点击筛选）`}
                    aria-label={`筛选状态码 ${item.code}，共 ${item.count} 条`}
                    style={{ flex: item.count, background: item.color }}
                    onMouseEnter={() => setHoveredCode(item)}
                    onMouseLeave={() => setHoveredCode(null)}
                    onFocus={() => setHoveredCode(item)}
                    onBlur={() => setHoveredCode(null)}
                    onClick={() => onSelectLocalStatus(localStatus === item.code ? '' : item.code)}
                  />
                ))}
              </div>
              <div className="fh-wb-legend">
                {distribution.slice(0, 6).map((item) => {
                  const pct = Math.round((item.count * 100) / Math.max(1, records.length))
                  return (
                    <button
                      key={item.code}
                      type="button"
                      className="fh-wb-swatch"
                      data-active={localStatus === item.code ? 'true' : undefined}
                      onClick={() => onSelectLocalStatus(localStatus === item.code ? '' : item.code)}
                    >
                      <span className="fh-wb-swatch-box" style={{ background: item.color }} />
                      <span>
                        {item.code} <b>× {item.count}</b> <small>({pct}%)</small>
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>
          </>
        ) : errorSummary ? (
          <>
            <div className="fh-wb-metric">
              <div className="fh-wb-metric-caption">
                <span>日志级别</span>
              </div>
              <div className="fh-wb-class-chips">
                {errorSummary.levels.slice(0, 4).map(([lvl, cnt]) => (
                  <button
                    key={lvl}
                    type="button"
                    className="fh-wb-class-chip fh-wb-class-5xx"
                    data-active={selectedLevel === lvl ? 'true' : undefined}
                    onClick={() => onSelectLevel(selectedLevel === lvl ? '' : lvl)}
                  >
                    <span>{lvl}</span>
                    <b>{cnt}</b>
                  </button>
                ))}
              </div>
            </div>
            <div className="fh-wb-metric" style={{ gridColumn: 'span 2' }}>
              <div className="fh-wb-metric-caption">
                <span>错误类型摘要（点击筛选）</span>
              </div>
              <div className="fh-wb-class-chips" style={{ marginTop: 8 }}>
                {errorSummary.types.map((t) => (
                  <button
                    key={t.key}
                    type="button"
                    className="fh-wb-class-chip"
                    data-active={selectedErrorType === t.key ? 'true' : undefined}
                    onClick={() => onSelectErrorType(selectedErrorType === t.key ? '' : t.key)}
                  >
                    <span>{t.label}</span>
                    <b>{t.count}</b>
                  </button>
                ))}
              </div>
            </div>
          </>
        ) : null}
      </div>

      <div className="fh-wb-trend-panel">
        <div className="fh-wb-row" style={{ gap: 8, marginBottom: 8 }}>
          <span className="fh-wb-trend-title">
            {data.action === 'error' ? '错误分布时间桶（样本）' : '请求时间分布趋势（样本）'}
          </span>
          {isPartialSample ? (
            <Tag icon="warn">仅覆盖当前返回样本 · 未覆盖时段不补零</Tag>
          ) : (
            <Tag>仅统计当前返回样本</Tag>
          )}
          <span className="fh-wb-right fh-wb-flex fh-wb-small" aria-live="polite" style={{ gap: 8 }}>
            {hoveredBucket
              ? `${hoveredBucket.label} · 共 ${hoveredBucket.count} 条${hoveredBucket.errorCount > 0 ? `（异常 ${hoveredBucket.errorCount}）` : ''}`
              : selectedBucket
                ? `已筛选时间桶：${selectedBucket.label}`
                : '悬停查看详情，点击柱条联动筛选'}
            {selectedBucket ? (
              <button
                type="button"
                className="fh-wb-trunc-toggle"
                onClick={() => onSelectBucket(null)}
              >
                清除时间桶
              </button>
            ) : null}
          </span>
        </div>

        {trend.insufficient ? (
          <div className="fh-wb-trend-empty">
            <Icon name="info" />
            <span>
              有效时间戳样本不足（{trend.validCount} 条）或时间点完全相同，无法生成可靠趋势图，已跳过绘制以避免误导。
            </span>
          </div>
        ) : (
          <div className="fh-wb-trend-chart">
            <div className="fh-wb-trend-yaxis" aria-hidden="true">
              <span>{maxBucket}</span>
              <span>{Math.round(maxBucket / 2)}</span>
              <span>0</span>
            </div>
            <div className="fh-wb-trend-grid">
              <div className="fh-wb-trend-bars" role="group" aria-label="日志时间分布柱状图">
                {trend.buckets.map((bucket) => {
                  const isSelected =
                    selectedBucket !== null &&
                    selectedBucket.startMs === bucket.startMs &&
                    selectedBucket.endMs === bucket.endMs
                  const isEmptyBucket = bucket.count === 0
                  const heightPct = isEmptyBucket ? 0 : Math.max(12, Math.round((bucket.count / maxBucket) * 100))
                  const errPct =
                    bucket.count === 0 ? 0 : Math.round((bucket.errorCount / bucket.count) * 100)
                  return (
                    <button
                      key={bucket.index}
                      type="button"
                      className="fh-wb-trend-col"
                      data-selected={isSelected ? 'true' : undefined}
                      data-empty={isEmptyBucket ? 'true' : undefined}
                      disabled={isEmptyBucket}
                      title={
                        isEmptyBucket
                          ? `${bucket.label} · 无返回样本`
                          : `${bucket.label} · ${bucket.count} 条${bucket.errorCount > 0 ? `（异常 ${bucket.errorCount}）` : ''}`
                      }
                      aria-label={
                        isEmptyBucket
                          ? `${bucket.label} 无返回样本记录`
                          : `${bucket.label}，共 ${bucket.count} 条，其中异常 ${bucket.errorCount} 条`
                      }
                      onMouseEnter={() => setHoveredBucket(bucket)}
                      onMouseLeave={() => setHoveredBucket(null)}
                      onFocus={() => setHoveredBucket(bucket)}
                      onBlur={() => setHoveredBucket(null)}
                      onClick={() =>
                        onSelectBucket(
                          isSelected
                            ? null
                            : { startMs: bucket.startMs, endMs: bucket.endMs, label: bucket.label },
                        )
                      }
                    >
                      <span className="fh-wb-trend-track">
                        {!isEmptyBucket ? (
                          <span
                            className="fh-wb-trend-bar"
                            style={{ height: `${heightPct}%` }}
                          >
                            {errPct > 0 ? (
                              <span className="fh-wb-trend-bar-err" style={{ height: `${errPct}%` }} />
                            ) : null}
                          </span>
                        ) : null}
                      </span>
                      <span className="fh-wb-trend-axis">{bucket.label}</span>
                    </button>
                  )
                })}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
