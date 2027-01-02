/**
 * Loading, skeleton, empty, error/problem, cancelled, and notice states.
 */

import type { ReactNode } from 'react'
import { STATUS_TONE_CLASS } from '../theme/tokens'
import { describeError } from '../utils/format'
import { Button } from './Controls'
import { Icon, type IconName } from './Icons'

export function LoadingState({
  label = '正在查询...',
  onCancel,
}: {
  label?: string
  onCancel?: () => void
}) {
  return (
    <div className="fh-wb-empty fh-wb-tone-dim" role="status" aria-live="polite">
      <div className="fh-wb-spinner" aria-hidden="true" />
      <p>{label}</p>
      {onCancel ? (
        <div className="fh-wb-empty-actions">
          <Button icon="stop" onClick={onCancel}>
            取消查询
          </Button>
        </div>
      ) : null}
    </div>
  )
}

export function SkeletonLines({ rows = 4 }: { rows?: number }) {
  return (
    <div className="fh-wb-skeleton-wrap" role="status" aria-label="正在加载">
      {Array.from({ length: rows }, (_, i) => (
        <div
          key={i}
          className="fh-wb-skeleton-line"
          style={{ width: i === rows - 1 ? '62%' : i % 2 === 0 ? '92%' : '80%' }}
        />
      ))}
    </div>
  )
}

export function EmptyState({
  icon = 'search',
  title,
  description,
  action,
  tone = 'dim',
}: {
  icon?: IconName
  title: string
  description: string
  action?: ReactNode
  tone?: 'dim' | 'amber' | 'red'
}) {
  return (
    <div className={`fh-wb-empty ${STATUS_TONE_CLASS[tone]}`}>
      <Icon name={icon} />
      <h2 style={{ color: 'var(--fh-text)' }}>{title}</h2>
      <p>{description}</p>
      {action ? <div className="fh-wb-empty-actions">{action}</div> : null}
    </div>
  )
}

export function ProblemPanel({
  code,
  message,
  titleOverride,
  onRetry,
  onViewServer,
}: {
  code: string
  message?: string | null
  titleOverride?: string
  onRetry?: () => void
  onViewServer?: () => void
}) {
  const meta = describeError(code)
  return (
    <div className={`fh-wb-empty ${STATUS_TONE_CLASS[meta.tone]}`} role="alert">
      <Icon name={code === 'ABORTED' ? 'stop' : 'warn'} />
      <h2 style={{ color: 'var(--fh-text)' }}>{titleOverride ?? meta.title}</h2>
      <code>{code}</code>
      <p>
        {message ? (
          <>
            {message}
            <br />
          </>
        ) : null}
        {meta.suggestion}
      </p>
      {onRetry || onViewServer ? (
        <div className="fh-wb-empty-actions fh-wb-row">
          {onRetry ? <Button onClick={onRetry}>重新查询</Button> : null}
          {onViewServer ? <Button onClick={onViewServer}>查看服务器</Button> : null}
        </div>
      ) : null}
    </div>
  )
}

export function InfoBanner({
  tone = 'blue',
  children,
}: {
  tone?: 'blue' | 'amber' | 'red'
  children: ReactNode
}) {
  return (
    <div className={`fh-wb-banner fh-wb-banner-${tone}`} role="note">
      <Icon name={tone === 'blue' ? 'info' : 'warn'} />
      <div>{children}</div>
    </div>
  )
}

export function CompactAlert({
  code,
  message,
  titleOverride,
  onRetry,
  defaultOpen = false,
}: {
  code: string
  message?: string | null
  titleOverride?: string
  onRetry?: () => void
  defaultOpen?: boolean
}) {
  const meta = describeError(code)
  return (
    <div className={`fh-wb-alert fh-wb-alert-${meta.tone === 'red' ? 'red' : meta.tone === 'blue' ? 'blue' : 'amber'}`} role="alert">
      <div className="fh-wb-alert-head">
        <Icon name={code === 'ABORTED' ? 'stop' : 'warn'} />
        <strong className="fh-wb-alert-title">{titleOverride ?? meta.title}</strong>
        <code className="fh-wb-alert-code">{code}</code>
        {onRetry ? (
          <Button mini className="fh-wb-right" onClick={onRetry}>
            重新查询
          </Button>
        ) : null}
      </div>
      <details className="fh-wb-alert-details" open={defaultOpen || undefined}>
        <summary>查看说明与处理建议</summary>
        <div className="fh-wb-alert-body">
          {message ? <p>{message}</p> : null}
          <p>{meta.suggestion}</p>
        </div>
      </details>
    </div>
  )
}

export function DemoNotice({ children }: { children: ReactNode }) {
  return <InfoBanner tone="blue">{children}</InfoBanner>
}
