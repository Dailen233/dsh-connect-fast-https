/**
 * Common buttons, selectors, search input, segmented control, and key-value lists.
 */

import { forwardRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { Icon, type IconName } from './Icons'

export type ButtonVariant = 'default' | 'primary' | 'link' | 'icon' | 'ghost'

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  icon?: IconName
  mini?: boolean
  children?: ReactNode
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    variant = 'default',
    icon,
    mini = false,
    className,
    type = 'button',
    children,
    ...rest
  },
  ref,
) {
  const classes = ['fh-wb-btn']
  if (variant !== 'default') classes.push(`fh-wb-btn-${variant}`)
  if (mini) classes.push('fh-wb-btn-mini')
  if (className) classes.push(className)

  return (
    <button ref={ref} type={type} className={classes.join(' ')} {...rest}>
      {icon ? <Icon name={icon} /> : null}
      {children}
    </button>
  )
})

export interface SelectOption<T extends string | number> {
  value: T
  label: string
}

export function SelectField<T extends string | number>({
  label,
  value,
  options,
  onChange,
  plain = false,
}: {
  label: string
  value: T
  options: readonly SelectOption<T>[]
  onChange: (value: string) => void
  plain?: boolean
}) {
  return (
    <select
      aria-label={label}
      className={plain ? 'fh-wb-select fh-wb-select-plain' : 'fh-wb-select'}
      value={String(value)}
      onChange={(event) => onChange(event.target.value)}
    >
      {options.map((option) => (
        <option key={String(option.value)} value={String(option.value)}>
          {option.label}
        </option>
      ))}
    </select>
  )
}

export function SearchInput({
  label,
  placeholder,
  value,
  onChange,
}: {
  label: string
  placeholder: string
  value: string
  onChange: (value: string) => void
}) {
  return (
    <label className="fh-wb-search">
      <Icon name="search" />
      <input
        type="search"
        aria-label={label}
        placeholder={placeholder}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  )
}

export function SegmentedControl<T extends string | number>({
  value,
  options,
  onChange,
  ariaLabel,
}: {
  value: T
  options: readonly { value: T; label: string }[]
  onChange: (value: T) => void
  ariaLabel?: string
}) {
  return (
    <div className="fh-wb-segmented" role="group" aria-label={ariaLabel}>
      {options.map((option) => {
        const active = option.value === value
        return (
          <button
            key={String(option.value)}
            type="button"
            className="fh-wb-segmented-btn"
            data-active={active ? 'true' : undefined}
            aria-pressed={active}
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}

export function KeyValueList({
  items,
}: {
  items: readonly { key: string; value: ReactNode }[]
}) {
  return (
    <div className="fh-wb-kv-list">
      {items.map((item) => (
        <div className="fh-wb-kv-row" key={item.key}>
          <span className="fh-wb-kv-key">{item.key}</span>
          <div className="fh-wb-kv-val">{item.value}</div>
        </div>
      ))}
    </div>
  )
}

export function DetailList({
  items,
}: {
  items: readonly { label: string; value: ReactNode }[]
}) {
  return (
    <dl className="fh-wb-details">
      {items.flatMap((item) => [
        <dt key={`${item.label}-dt`}>{item.label}</dt>,
        <dd key={`${item.label}-dd`}>{item.value}</dd>,
      ])}
    </dl>
  )
}

export function TruncatedText({
  text,
  maxLength = 64,
  mono = false,
}: {
  text: string
  maxLength?: number
  mono?: boolean
}) {
  const [expanded, setExpanded] = useState(false)
  if (text.length <= maxLength) {
    return <span className={mono ? 'fh-wb-mono' : undefined}>{text}</span>
  }
  const shown = expanded ? text : `${text.slice(0, maxLength)}…`
  return (
    <span className="fh-wb-trunc-wrap">
      <span className={mono ? 'fh-wb-mono' : undefined} title={text}>
        {shown}
      </span>
      <button
        type="button"
        className="fh-wb-trunc-toggle"
        aria-expanded={expanded}
        onClick={(e) => {
          e.stopPropagation()
          setExpanded((prev) => !prev)
        }}
      >
        {expanded ? '收起' : '展开'}
      </button>
    </span>
  )
}

export interface ProgressSegment {
  key: string
  label: string
  count: number
  tone: 'green' | 'amber' | 'red' | 'dim' | 'blue'
}

export function SegmentedProgressBar({
  total,
  segments,
  ariaLabel = '执行进度分布',
}: {
  total: number
  segments: readonly ProgressSegment[]
  ariaLabel?: string
}) {
  const safeTotal = Math.max(1, total)
  return (
    <div className="fh-wb-segbar" role="img" aria-label={ariaLabel}>
      {segments.map((seg) =>
        seg.count > 0 ? (
          <div
            key={seg.key}
            className={`fh-wb-segbar-seg fh-wb-segbar-${seg.tone}`}
            style={{ width: `${(seg.count / safeTotal) * 100}%` }}
            title={`${seg.label}: ${seg.count} / ${total}`}
          />
        ) : null,
      )}
    </div>
  )
}
