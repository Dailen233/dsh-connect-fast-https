/**
 * Shared page title bar with optional back link, target switcher, and action group.
 */

import type { ReactNode } from 'react'
import { Button } from './Controls'

export function PageHeader({
  title,
  backLabel,
  onBack,
  context,
  actions,
}: {
  title: string
  backLabel?: string
  onBack?: () => void
  context?: ReactNode
  actions?: ReactNode
}) {
  return (
    <>
      {backLabel && onBack ? (
        <div className="fh-wb-title-back">
          <Button variant="link" mini icon="back" onClick={onBack}>
            {backLabel}
          </Button>
        </div>
      ) : null}
      <div className="fh-wb-title">
        <h1>{title}</h1>
        {context ? (
          <>
            <span className="fh-wb-sep" aria-hidden="true" />
            <div className="fh-wb-flex">{context}</div>
          </>
        ) : null}
        {actions ? <div className="fh-wb-right fh-wb-row">{actions}</div> : null}
      </div>
    </>
  )
}
