/**
 * Sidebar entry icon rendered inside DSH's `sidebar.panellist` row.
 * Adapts to the size requested by DSH SidebarRoot (16px expanded, 18px rail).
 */

export interface FastHttpsPanelIconProps {
  size?: number
  active?: boolean
}

export function FastHttpsPanelIcon({ size = 16, active = false }: FastHttpsPanelIconProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      aria-hidden="true"
      style={{ display: 'block', opacity: active ? 1 : 0.9 }}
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
