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
    bg: '#f5f7fa',
    card: '#ffffff',
    faint: '#f8fafd',
    text: '#191f2b',
    sub: '#556172',
    muted: '#687486',
    line: '#e4e8ef',
    blue: '#145fd7',
    fill: '#1768e8',
    soft: '#edf4ff',
    red: '#c43734',
    amber: '#a45b04',
    green: '#087956',
    violet: '#7251b7',
  },
  dark: {
    bg: '#101318',
    card: '#1a1e25',
    faint: '#1e232b',
    text: '#ecf0f6',
    sub: '#b4bfce',
    muted: '#9daabc',
    line: '#303744',
    blue: '#82b3ff',
    fill: '#2f74e0',
    soft: '#223451',
    red: '#ff938a',
    amber: '#f6bc6a',
    green: '#62d3ad',
    violet: '#baa3ff',
  },
} as const

export const WORKBENCH_METRICS = {
  radiusPanel: '11px',
  radiusControl: '7px',
  radiusTag: '5px',
  rowHeightNormal: '48px',
  rowHeightDense: '39px',
  serverRowHeightNormal: '65px',
  serverRowHeightDense: '50px',
  maxContentWidth: '1328px',
  stackGap: '18px',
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
