/**
 * On-demand read-only site detail drawer backed by `port.getSiteShow`.
 * Never prefetches rows; caches results per explicit user click and supports
 * manual refresh, cancellation, and formal error/empty states.
 */

import type {
  AsyncState,
  OperationResult,
  SiteDetailData,
  SiteItem,
  SiteLocationItem,
} from '../../contracts/workbench'
import { Button, DetailList } from './Controls'
import { DetailDrawer } from './DetailDrawer'
import { CompactAlert, InfoBanner, LoadingState } from './StateFeedback'
import { StatusDot, Tag } from './StatusTag'

function formatListen(value: unknown): string {
  if (typeof value === 'string' && value.trim().length > 0) return value.trim()
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  if (Array.isArray(value) && value.length > 0) {
    return value.map((item) => String(item)).join(', ')
  }
  return '未获取'
}

function formatDomains(serverName: unknown, fallback?: unknown): string[] {
  const source = serverName ?? fallback
  if (typeof source === 'string' && source.trim().length > 0) {
    return source.split(/\s+/).filter(Boolean)
  }
  if (Array.isArray(source)) {
    return source.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
  }
  return []
}

function inferTlsState(data: SiteDetailData | null, listItem: SiteItem | null): { label: string; tone: 'green' | 'dim' } {
  const srv = data?.server
  if (srv?.tls === true || srv?.ssl === true) return { label: '已启用', tone: 'green' }
  if (srv?.tls && typeof srv.tls === 'object') return { label: '已配置', tone: 'green' }
  if (srv?.ssl && typeof srv.ssl === 'object') return { label: '已配置', tone: 'green' }
  if (srv?.tls === false || srv?.ssl === false) return { label: '未启用', tone: 'dim' }
  if (listItem?.tls === true || listItem?.ssl === true) return { label: '已启用', tone: 'green' }
  if (listItem?.tls === false || listItem?.ssl === false) return { label: '未启用', tone: 'dim' }
  return { label: '未声明 / 未知', tone: 'dim' }
}

function normalizeLocations(data: SiteDetailData | null, listItem: SiteItem | null): Array<SiteLocationItem | string> {
  const srvLoc = data?.server?.location
  if (Array.isArray(srvLoc) && srvLoc.length > 0) return srvLoc
  const srvLocs = data?.server?.locations
  if (Array.isArray(srvLocs) && srvLocs.length > 0) return srvLocs
  if (Array.isArray(listItem?.locations) && listItem.locations.length > 0) return listItem.locations
  return []
}

function extractSafeExtras(serverObj: Record<string, unknown> | undefined): Array<{ label: string; value: string }> {
  if (!serverObj) return []
  const reserved = new Set(['listen', 'server_name', 'enabled', 'tls', 'ssl', 'location', 'locations'])
  const extras: Array<{ label: string; value: string }> = []
  for (const key of Object.keys(serverObj)) {
    if (reserved.has(key)) continue
    const val = serverObj[key]
    if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      extras.push({ label: key, value: String(val) })
    } else if (Array.isArray(val) && val.every((x) => typeof x === 'string' || typeof x === 'number')) {
      extras.push({ label: key, value: val.join(', ') })
    }
    if (extras.length >= 10) break
  }
  return extras
}

export function SiteDetailDrawer({
  open,
  siteName,
  listItem,
  state,
  onClose,
  onRefresh,
  onCancel,
}: {
  open: boolean
  siteName: string | null
  listItem: SiteItem | null
  state: AsyncState<OperationResult<SiteDetailData>>
  onClose: () => void
  onRefresh: () => void
  onCancel: () => void
}) {
  const data = state.data?.success ? state.data.data : null
  const domains = formatDomains(data?.server?.server_name, listItem?.server_name)
  const listenText = formatListen(data?.server?.listen ?? listItem?.listen ?? listItem?.port)
  const enabledVal = data?.server?.enabled ?? listItem?.enabled
  const tlsMeta = inferTlsState(data, listItem)
  const locations = normalizeLocations(data, listItem)
  const extras = extractSafeExtras(data?.server as Record<string, unknown> | undefined)

  return (
    <DetailDrawer
      open={open}
      size="lg"
      title={siteName ? `站点详情 · ${siteName}` : '站点详情'}
      onClose={onClose}
    >
      <div className="fh-wb-stack">
        <div className="fh-wb-row">
          <Tag icon="shield">只读详情 · 脱敏投影</Tag>
          {data?.redacted ? <Tag icon="warn">已脱敏敏感字段</Tag> : null}
          <div className="fh-wb-right fh-wb-flex">
            {state.phase === 'loading' ? (
              <Button icon="stop" mini onClick={onCancel}>
                取消
              </Button>
            ) : (
              <Button mini onClick={onRefresh}>
                刷新详情
              </Button>
            )}
          </div>
        </div>

        {state.phase === 'loading' ? (
          <LoadingState label="正在按需读取 site show 脱敏详情..." onCancel={onCancel} />
        ) : state.phase === 'error' && state.error ? (
          <>
            <CompactAlert
              code={state.error.code}
              message={state.error.message}
              onRetry={onRefresh}
            />
            {listItem ? (
              <div className="fh-wb-evidence">
                <h3>站点列表摘要（已加载）</h3>
                <DetailList
                  items={[
                    { label: '站点名称', value: listItem.name ?? siteName ?? '—' },
                    { label: '域名', value: formatDomains(listItem.server_name).join(', ') || '未获取' },
                    { label: '监听', value: formatListen(listItem.listen ?? listItem.port) },
                    {
                      label: '启用状态',
                      value:
                        listItem.enabled === false
                          ? '未启用'
                          : listItem.enabled === true
                            ? '已启用'
                            : '未获取',
                    },
                  ]}
                />
              </div>
            ) : null}
          </>
        ) : state.phase === 'cancelled' ? (
          <InfoBanner tone="blue">
            已取消本次站点详情查询。点击上方「刷新详情」可重新获取。
          </InfoBanner>
        ) : (
          <>
            <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
              <h3>基础信息</h3>
              <DetailList
                items={[
                  { label: '站点名称', value: data?.name ?? listItem?.name ?? siteName ?? '—' },
                  {
                    label: '域名列表',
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
                  { label: '监听端口', value: listenText },
                  {
                    label: '启用状态',
                    value:
                      enabledVal === true ? (
                        <StatusDot label="已启用" tone="green" />
                      ) : enabledVal === false ? (
                        <StatusDot label="未启用" tone="dim" />
                      ) : (
                        <StatusDot label="未获取" tone="dim" />
                      ),
                  },
                  {
                    label: 'HTTPS/TLS',
                    value: <StatusDot label={tlsMeta.label} tone={tlsMeta.tone} />,
                  },
                  ...(data?.merged !== undefined
                    ? [{ label: '合并状态', value: data.merged ? '已合并' : '独立文件' }]
                    : []),
                  ...(data?.source ? [{ label: '配置来源', value: <code>{data.source}</code> }] : []),
                ]}
              />
            </div>

            <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
              <h3>路由与转发（Locations）</h3>
              {locations.length === 0 ? (
                <p style={{ marginTop: 8 }}>当前站点未返回 location 路由明细。</p>
              ) : (
                <div className="fh-wb-loc-list">
                  {locations.map((loc, idx) => {
                    if (typeof loc === 'string') {
                      return (
                        <div key={idx} className="fh-wb-loc-item">
                          <code>{loc}</code>
                        </div>
                      )
                    }
                    const routePath = loc.url ?? loc.path ?? '/'
                    const locType = typeof loc.type === 'string' ? loc.type : '未声明'
                    const target = loc.proxy_pass ?? loc.upstream ?? loc.target ?? loc.root
                    return (
                      <div key={idx} className="fh-wb-loc-item">
                        <div className="fh-wb-row">
                          <b>
                            <code>{routePath}</code>
                          </b>
                          <Tag>{locType === 'local' ? '静态站点' : locType === 'proxy' ? '反向代理' : locType}</Tag>
                        </div>
                        {target ? (
                          <div className="fh-wb-small" style={{ marginTop: 4 }}>
                            目标：<code>{String(target)}</code>
                          </div>
                        ) : null}
                        {Array.isArray(loc.index) && loc.index.length > 0 ? (
                          <div className="fh-wb-small" style={{ marginTop: 2 }}>
                            默认文档：{loc.index.join(', ')}
                          </div>
                        ) : null}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>

            {extras.length > 0 ? (
              <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
                <h3>其他安全配置摘要</h3>
                <DetailList items={extras.map((e) => ({ label: e.label, value: <code>{e.value}</code> }))} />
              </div>
            ) : null}

            <p className="fh-wb-small">
              所有返回数据均已通过宿主脱敏投影，不包含私钥、密钥材料或凭据路径；仅在打开抽屉或点击刷新时触发请求。
            </p>
          </>
        )}
      </div>
    </DetailDrawer>
  )
}
