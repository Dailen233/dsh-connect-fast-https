/**
 * Scoped slide-over detail drawer rendered inside the `.fh-wb` root container
 * so theme variables and styles remain completely isolated from the host DOM.
 */

import { useEffect, type ReactNode } from 'react'
import { Button } from './Controls'

export function DetailDrawer({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean
  title: string
  onClose: () => void
  children: ReactNode
}) {
  useEffect(() => {
    if (!open || typeof window === 'undefined') return
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div
      className="fh-wb-drawer-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div className="fh-wb-drawer">
        <div className="fh-wb-drawer-head">
          <h2>{title}</h2>
          <Button
            variant="icon"
            icon="x"
            className="fh-wb-right"
            aria-label="关闭"
            onClick={onClose}
          />
        </div>
        <div className="fh-wb-drawer-body">{children}</div>
      </div>
    </div>
  )
}
