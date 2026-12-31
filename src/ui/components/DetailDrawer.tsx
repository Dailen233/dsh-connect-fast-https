/**
 * Scoped slide-over detail drawer rendered inside the `.fh-wb` root container
 * so theme variables and styles remain completely isolated from the host DOM.
 * Supports width variants, Escape-to-close, focus trap entry, and focus restore.
 */

import { useEffect, useRef, type ReactNode } from 'react'
import { Button } from './Controls'

export function DetailDrawer({
  open,
  title,
  size = 'md',
  onClose,
  children,
}: {
  open: boolean
  title: string
  size?: 'sm' | 'md' | 'lg'
  onClose: () => void
  children: ReactNode
}) {
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)
  const prevFocusRef = useRef<HTMLElement | null>(null)

  useEffect(() => {
    if (!open || typeof window === 'undefined') return
    if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      prevFocusRef.current = document.activeElement
    }
    closeBtnRef.current?.focus?.()

    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKey)
    return () => {
      window.removeEventListener('keydown', handleKey)
      const prev = prevFocusRef.current
      prevFocusRef.current = null
      if (prev && prev.isConnected) {
        prev.focus?.()
      }
    }
  }, [open, onClose])

  if (!open) return null

  const drawerClass = size === 'lg' ? 'fh-wb-drawer fh-wb-drawer-lg' : 'fh-wb-drawer'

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
      <div className={drawerClass}>
        <div className="fh-wb-drawer-head">
          <h2>{title}</h2>
          <Button
            ref={closeBtnRef}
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
