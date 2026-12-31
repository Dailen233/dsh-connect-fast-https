/**
 * Loading, empty, error/problem, and demo disclosure states.
 */

import type { ReactNode } from 'react'
import type { QueryProblem } from '../../contracts/workbench'
import { STATUS_TONE_CLASS } from '../theme/tokens'
import { Button } from './Controls'
import { Icon, type IconName } from './Icons'

export function LoadingState({ label = '正在加载...' }: { label?: string }) {
  return (
    <div className="fh-wb-empty fh-wb-tone-dim" role="status" aria-live="polite">
      <div className="fh-wb-spinner" aria-hidden="true" />
      <p>{label}</p>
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
  problem,
  onViewServer,
}: {
  problem: QueryProblem
  onViewServer?: () => void
}) {
  return (
    <div className={`fh-wb-empty ${STATUS_TONE_CLASS[problem.tone]}`} role="alert">
      <Icon name="warn" />
      <h2 style={{ color: 'var(--fh-text)' }}>{problem.title}</h2>
      <code>{problem.code}</code>
      <p>
        {problem.reason}
        <br />
        {problem.suggestion}
      </p>
      {onViewServer ? (
        <div className="fh-wb-empty-actions">
          <Button onClick={onViewServer}>查看服务器</Button>
        </div>
      ) : null}
    </div>
  )
}

export function DemoNotice({ children }: { children: ReactNode }) {
  return (
    <div className="fh-wb-note-demo" role="note">
      <Icon name="info" />
      <div>{children}</div>
    </div>
  )
}
