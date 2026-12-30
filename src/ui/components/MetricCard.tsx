/**
 * Reusable metric tiles (overview 3-column grid) and metric strips (detail/diagnosis/logs).
 */

import type { StatusTone } from '../../contracts/workbench'
import { STATUS_TONE_CLASS } from '../theme/tokens'
import { Icon, type IconName } from './Icons'

export function MetricTile({
  icon,
  tone,
  label,
  value,
  unit,
  detail,
}: {
  icon: IconName
  tone: StatusTone
  label: string
  value: number | string
  unit: string
  detail: string
}) {
  return (
    <section className="fh-wb-panel fh-wb-tile">
      <div className="fh-wb-row">
        <div className={`fh-wb-tile-icon ${STATUS_TONE_CLASS[tone]}`}>
          <Icon name={icon} />
        </div>
        <h2>{label}</h2>
      </div>
      <div className="fh-wb-value">
        <span>{value}</span>
        <small>{unit}</small>
      </div>
      <p>{detail}</p>
    </section>
  )
}

export interface MetricStripItem {
  icon: IconName
  label: string
  value: number | string
  unit?: string
  tone?: StatusTone
}

export function MetricStrip({ items }: { items: readonly MetricStripItem[] }) {
  return (
    <section className="fh-wb-panel fh-wb-strip">
      {items.map((item) => (
        <div className="fh-wb-metric" key={item.label}>
          <div className="fh-wb-metric-caption">
            <Icon name={item.icon} />
            <span>{item.label}</span>
          </div>
          <div className={item.tone ? `fh-wb-value ${STATUS_TONE_CLASS[item.tone]}` : 'fh-wb-value'}>
            <span>{item.value}</span>
            {item.unit ? <small>{item.unit}</small> : null}
          </div>
        </div>
      ))}
    </section>
  )
}
