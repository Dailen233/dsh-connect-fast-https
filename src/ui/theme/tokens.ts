/**
 * Design tokens shared across the Fast-Https workbench.
 *
 * Structured so future cross-host adapters (MCP Apps) and the Fast-Https
 * Windows GUI client can map colors, spacing, radii, typography, and status
 * copy from a single authoritative specification aligned with FH-05C.
 */

import type { StatusTone } from '../../contracts/workbench'

export const WORKBENCH_COLORS = {
  light: {
    bg: '#f4f6f9',
    card: '#ffffff',
    surfaceSubtle: '#f8fafc',
    surfaceHover: '#f1f5f9',
    text: '#141923',
    sub: '#4b5563',
    muted: '#6b7280',
    disabled: '#9ca3af',
    line: '#e2e8f0',
    lineStrong: '#cbd5e1',
    blue: '#165dff',
    fill: '#165dff',
    soft: '#eff4ff',
    red: '#cf222e',
    amber: '#9a5200',
    green: '#0a7a53',
    violet: '#6e40c9',
    info: '#165dff',
    unknown: '#64748b',
  },
  dark: {
    bg: '#0d1117',
    card: '#161b22',
    surfaceSubtle: '#1c222c',
    surfaceHover: '#212834',
    text: '#e6edf3',
    sub: '#adbac7',
    muted: '#8b949e',
    disabled: '#636e7b',
    line: '#2d3542',
    lineStrong: '#3d4756',
    blue: '#75a5ff',
    fill: '#3b82f6',
    soft: '#1b2840',
    red: '#ff8a80',
    amber: '#f2b866',
    green: '#56d39c',
    violet: '#b79cff',
    info: '#75a5ff',
    unknown: '#94a3b8',
  },
} as const

export const WORKBENCH_SPACE = {
  s1: '4px',
  s2: '8px',
  s3: '12px',
  s4: '16px',
  s5: '20px',
  s6: '24px',
  s8: '32px',
} as const

export const WORKBENCH_TYPOGRAPHY = {
  fontSans: 'Inter, "Segoe UI", system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif',
  fontMono: '"SFMono-Regular", ui-monospace, Consolas, "Liberation Mono", monospace',
  sizeTitle: '24px',
  sizeSection: '15px',
  sizeBody: '14px',
  sizeControl: '13px',
  sizeCaption: '12px',
  sizeMetricLg: '28px',
  sizeMetricMd: '24px',
} as const

export const WORKBENCH_METRICS = {
  radiusPanel: '10px',
  radiusControl: '6px',
  radiusTag: '4px',
  radiusCard: '8px',
  controlHeight: '32px',
  rowHeightNormal: '44px',
  rowHeightDense: '36px',
  serverRowHeightNormal: '58px',
  serverRowHeightDense: '46px',
  maxContentWidth: '1520px',
  stackGap: '16px',
} as const

export const STATUS_TONE_CLASS: Record<StatusTone, string> = {
  blue: 'fh-wb-tone-blue',
  green: 'fh-wb-tone-green',
  amber: 'fh-wb-tone-amber',
  red: 'fh-wb-tone-red',
  violet: 'fh-wb-tone-violet',
  dim: 'fh-wb-tone-dim',
}

export const HTTP_STATUS_COLORS: Record<string, string> = {
  '200': '#299e7c',
  '500': '#efb45c',
  '502': '#e5625b',
  '503': '#9371ca',
}
