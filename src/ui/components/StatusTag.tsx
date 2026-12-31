/**
 * Status dot labels, semantic tags, and HTTP status code badges.
 */

import type { ReactNode } from 'react'
import type { StatusTone } from '../../contracts/workbench'
import { STATUS_TONE_CLASS } from '../theme/tokens'
import { Icon, type IconName } from './Icons'

export function Tag({
  children,
  icon,
  demo = false,
}: {
  children: ReactNode
  icon?: IconName
  demo?: boolean
}) {
  return (
    <span className={demo ? 'fh-wb-tag fh-wb-tag-demo' : 'fh-wb-tag'}>
      {icon ? <Icon name={icon} /> : null}
      {children}
    </span>
  )
}

export function StatusDot({
  label,
  tone = 'dim',
}: {
  label: string
  tone?: StatusTone
}) {
  return (
    <span className={`fh-wb-dot-label ${STATUS_TONE_CLASS[tone]}`}>
      <i className="fh-wb-dot" aria-hidden="true" />
      <span>{label}</span>
    </span>
  )
}

export function HttpStatusBadge({ status }: { status: number | 'ERROR' }) {
  const tone: StatusTone =
    status === 200
      ? 'green'
      : status === 502 || status === 'ERROR'
        ? 'red'
        : status === 503
          ? 'violet'
          : 'amber'
  return <span className={`fh-wb-http-status ${STATUS_TONE_CLASS[tone]}`}>{status}</span>
}
