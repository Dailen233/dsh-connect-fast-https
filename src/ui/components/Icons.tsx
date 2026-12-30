/**
 * Lightweight inline SVG icon library aligned with FH-05C and icon.svg.
 * Zero external icon package dependencies.
 */

export type IconName =
  | 'servers'
  | 'patrol'
  | 'log'
  | 'moon'
  | 'sun'
  | 'sliders'
  | 'shield'
  | 'clock'
  | 'pulse'
  | 'search'
  | 'warn'
  | 'arrow'
  | 'down'
  | 'up'
  | 'x'
  | 'ok'
  | 'block'
  | 'play'
  | 'stop'
  | 'info'
  | 'cross'
  | 'back'

const ICON_PATHS: Record<IconName, string> = {
  servers: 'M4 3h16q2 0 2 2v4q0 2-2 2H4q-2 0-2-2V5q0-2 2-2Zm0 10h16q2 0 2 2v4q0 2-2 2H4q-2 0-2-2v-4q0-2 2-2ZM6 7h.1M6 17h.1M10 7h1m-1 10h1',
  patrol: 'M9 5H6Q4 5 4 7v13q0 2 2 2h12q2 0 2-2V7q0-2-2-2h-3M9 3h6v4H9zM8 14l3 3 5-6',
  log: 'M5 2h10l5 5v14q0 1-1 1H5q-1 0-1-1V3q0-1 1-1Zm9 0v6h6M8 12h8m-8 4h7',
  moon: 'M20.9 13.4A9 9 0 0 1 10.6 3.1a9 9 0 1 0 10.3 10.3Z',
  sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1.5 1.5m13 13L20 20M4 20l1.5-1.5m13-13L20 4',
  sliders: 'M3 5h4m4 0h10M3 12h10m4 0h4M3 19h6m4 0h8M7 5a2 2 0 1 0 4 0 2 2 0 1 0-4 0m6 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0m-4 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
  shield: 'M12 2 3.8 5v6q0 7 8.2 11 8.2-4 8.2-11V5L12 2Zm-4 10 3 3 5-6',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 6v6l4 2',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  search: 'M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0Zm-2 6 6 6',
  warn: 'M10.3 4a2 2 0 0 1 3.4 0l8 14a2 2 0 0 1-1.7 3H4a2 2 0 0 1-1.7-3ZM12 9v5m0 3v.1',
  arrow: 'M9 6l6 6-6 6',
  down: 'M12 4v16m-6-6 6 6 6-6',
  up: 'M12 20V4m-6 6 6-6 6 6',
  x: 'M6 6l12 12M6 18 18 6',
  ok: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7.5 12l3 3 6-6',
  block: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M5 5l14 14',
  play: 'm6 4 13 8-13 8Z',
  stop: 'M5 5h14v14H5z',
  info: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v5m0-9v.1',
  cross: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 1v5m0 12v5M1 12h5m12 0h5',
  back: 'M15 18l-6-6 6-6',
}

export function Icon({ name, className }: { name: IconName; className?: string }) {
  return (
    <svg
      aria-hidden="true"
      className={className ? `fh-wb-icon ${className}` : 'fh-wb-icon'}
      viewBox="0 0 24 24"
    >
      <path d={ICON_PATHS[name]} />
    </svg>
  )
}

export function BrandMark({ size = 32 }: { size?: number }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      aria-hidden="true"
    >
      <rect x="8" y="12" width="48" height="12" rx="3" fill="#247bbf" />
      <rect x="8" y="26" width="48" height="12" rx="3" fill="#2f96d8" />
      <rect x="8" y="40" width="48" height="12" rx="3" fill="#57b4e8" />
      <circle cx="17" cy="18" r="3" fill="#ffffff" />
      <circle cx="17" cy="32" r="3" fill="#ffffff" />
      <circle cx="17" cy="46" r="3" fill="#ffffff" />
      <path d="M47 18 l4 8 h-3 v6 h-2 v-6 h-3z" fill="#ffffff" />
      <path d="M44 32 l6 6 -6 6 v-4 h-5 v-4 h5z" fill="#ffffff" />
    </svg>
  )
}
