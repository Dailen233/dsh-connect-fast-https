/**
 * Scoped certificate detail drawer with user-initiated `cert/check` trigger.
 * Strictly excludes private keys, key material, and sensitive filesystem paths.
 */

import type {
  AsyncState,
  CertCheckData,
  CertItem,
  OperationResult,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { computeCertMeta, formatTimestamp, formatTimezoneLabel } from '../utils/format'
import { Button, DetailList } from './Controls'
import { DetailDrawer } from './DetailDrawer'
import { CompactAlert, InfoBanner, LoadingState } from './StateFeedback'
import { StatusDot, Tag } from './StatusTag'

export function CertDetailDrawer({
  open,
  cert,
  renewBeforeDays,
  timezone,
  checkState,
  onClose,
  onCheckDomain,
  onCancelCheck,
}: {
  open: boolean
  cert: CertItem | null
  renewBeforeDays: number
  timezone: WorkbenchTimezone
  checkState: AsyncState<OperationResult<CertCheckData>>
  onClose: () => void
  onCheckDomain: (domain: string) => void
  onCancelCheck?: () => void
}) {
  if (!cert) {
    return (
      <DetailDrawer open={open} title="证书详情" size="lg" onClose={onClose}>
        <p>未选择证书。</p>
      </DetailDrawer>
    )
  }

  const meta = computeCertMeta(cert, renewBeforeDays)
  const checkData = checkState.data?.success ? checkState.data.data : null
  const domains = Array.from(
    new Set([
      ...(meta.primaryDomain && meta.primaryDomain !== '—' ? [meta.primaryDomain] : []),
      ...(Array.isArray(cert.domains) ? cert.domains : []),
      ...(Array.isArray(cert.san) ? cert.san : []),
    ]),
  )

  return (
    <DetailDrawer
      open={open}
      size="lg"
      title={`证书详情 · ${meta.primaryDomain}`}
      onClose={onClose}
    >
      <div className="fh-wb-stack">
        <div className="fh-wb-row">
          <StatusDot label={meta.label} tone={meta.tone} />
          <Tag icon="shield">不含私钥与密钥材料</Tag>
          {meta.primaryDomain !== '—' ? (
            <Button
              variant="primary"
              mini
              className="fh-wb-right"
              disabled={checkState.phase === 'loading'}
              onClick={() => onCheckDomain(meta.primaryDomain)}
            >
              {checkState.phase === 'loading' ? '检查中...' : '检查此域名'}
            </Button>
          ) : null}
        </div>

        <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
          <h3>证书摘要</h3>
          <DetailList
            items={[
              {
                label: '域名',
                value:
                  domains.length > 0 ? (
                    <div className="fh-wb-chip-row">
                      {domains.map((d) => (
                        <Tag key={d}>{d}</Tag>
                      ))}
                    </div>
                  ) : (
                    '未获取'
                  ),
              },
              { label: '签发机构', value: cert.issuer || '未获取' },
              { label: '主题', value: cert.subject || '未获取' },
              {
                label: '生效时间',
                value: cert.not_before
                  ? `${formatTimestamp(cert.not_before, timezone, { includeDate: true })} ${formatTimezoneLabel(timezone)}`
                  : '未获取',
              },
              {
                label: '到期时间',
                value: meta.expiryRaw
                  ? `${formatTimestamp(meta.expiryRaw, timezone, { includeDate: true })} ${formatTimezoneLabel(timezone)}`
                  : '未获取',
              },
              {
                label: '剩余天数',
                value: meta.daysLeft !== null ? `${meta.daysLeft} 天` : '未知',
              },
              { label: '序列号', value: cert.serial ? <code>{cert.serial}</code> : '未获取' },
            ]}
          />
        </div>

        <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
          <h3>域名检查结果（cert check）</h3>
          {checkState.phase === 'idle' ? (
            <p style={{ marginTop: 8 }}>尚未对此域名发起检查。点击右上角「检查此域名」可按需触发只读检查。</p>
          ) : checkState.phase === 'loading' ? (
            <LoadingState label={`正在检查 ${meta.primaryDomain} 证书状态...`} onCancel={onCancelCheck} />
          ) : checkState.phase === 'cancelled' ? (
            <InfoBanner tone="blue">
              已取消本次证书检查，点击右上角「检查此域名」可重新检查。
            </InfoBanner>
          ) : checkState.phase === 'error' && checkState.error ? (
            <CompactAlert
              code={checkState.error.code}
              message={checkState.error.message}
              onRetry={meta.primaryDomain !== '—' ? () => onCheckDomain(meta.primaryDomain) : undefined}
            />
          ) : null}
          {checkState.phase !== 'loading' && checkState.phase !== 'error' && checkData ? (
            <>
              <DetailList
                items={[
                  {
                    label: '检查结论',
                    value: (
                      <StatusDot
                        label={
                          checkData.passed === true || checkData.valid === true
                            ? '通过'
                            : checkData.passed === false || checkData.valid === false
                              ? '未通过'
                              : String(checkData.status ?? '已返回')
                        }
                        tone={
                          checkData.passed === true || checkData.valid === true
                            ? 'green'
                            : 'amber'
                        }
                      />
                    ),
                  },
                  { label: '原始状态', value: checkData.status ?? '—' },
                  ...(typeof checkData.days_left === 'number'
                    ? [{ label: '剩余天数', value: `${checkData.days_left} 天` }]
                    : []),
                ]}
              />
              {checkData.checks && typeof checkData.checks === 'object' ? (
                <div className="fh-wb-check-grid">
                  {Object.entries(checkData.checks).map(([k, v]) => {
                    const obj = typeof v === 'object' && v !== null ? (v as { checked?: boolean; ok?: boolean }) : null
                    const label =
                      obj === null
                        ? String(v)
                        : obj.checked === false
                          ? '已跳过'
                          : obj.ok
                            ? '通过'
                            : '未通过'
                    const tone =
                      obj === null
                        ? 'dim'
                        : obj.checked === false
                          ? 'dim'
                          : obj.ok
                            ? 'green'
                            : 'amber'
                    return (
                      <div key={k} className="fh-wb-check-row">
                        <code>{k}</code>
                        <StatusDot label={label} tone={tone} />
                      </div>
                    )
                  })}
                </div>
              ) : null}
            </>
          ) : null}
        </div>
      </div>
    </DetailDrawer>
  )
}
