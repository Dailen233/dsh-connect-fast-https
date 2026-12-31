/**
 * Page 6: 插件设置 (Plugin Settings) — read-only permissions & display preferences
 * entry point placed at the top-right gear button per FH-05C.
 */

import { useState } from 'react'
import type { ConnectionProbeResult, ServerSummary } from '../../contracts/workbench'
import { Button, KeyValueList } from '../components/Controls'
import { PageHeader } from '../components/PageHeader'
import { DemoNotice } from '../components/StateFeedback'
import { StatusDot } from '../components/StatusTag'
import { STATUS_TONE_CLASS } from '../theme/tokens'

export function SettingsPage({
  servers,
  selectedId,
  onSelect,
  probedIds,
  onProbe,
  onOpenDetail,
  onOpenPrefsDrawer,
}: {
  servers: readonly ServerSummary[]
  selectedId: string
  onSelect: (serverId: string) => void
  probedIds: ReadonlySet<string>
  onProbe: (serverId: string) => ConnectionProbeResult
  onOpenDetail: (serverId: string) => void
  onOpenPrefsDrawer: () => void
}) {
  const [lastProbeMessage, setLastProbeMessage] = useState<string | null>(null)
  const selected = servers.find((s) => s.id === selectedId) ?? servers[0]

  return (
    <>
      <PageHeader
        title="插件设置"
        actions={
          <Button icon="sliders" onClick={onOpenPrefsDrawer}>
            显示设置
          </Button>
        }
      />

      <div className="fh-wb-stack">
        <DemoNotice>
          连接目标、SSH 密钥引用与模型凭据均由宿主配置文件管理，前端不读取或编辑任何敏感信息。
          当前探测按钮仅在演示模式下模拟版本探测。
        </DemoNotice>

        <div className="fh-wb-split">
          <section className="fh-wb-panel">
            <div className="fh-wb-bar">
              <h2>服务器连接</h2>
              <small>{servers.length} 个目标</small>
            </div>
            <div>
              {servers.map((server) => {
                const active = selected?.id === server.id
                const probed = probedIds.has(server.id)
                return (
                  <button
                    key={server.id}
                    type="button"
                    className="fh-wb-line-item"
                    data-active={active ? 'true' : undefined}
                    onClick={() => {
                      onSelect(server.id)
                      setLastProbeMessage(null)
                    }}
                  >
                    <span>{server.mode === 'local' ? 'LOCAL' : 'SSH'}</span>
                    <i
                      className={`fh-wb-line-dot ${probed ? STATUS_TONE_CLASS.green : STATUS_TONE_CLASS.dim}`}
                      aria-hidden="true"
                    />
                    <span className="fh-wb-line-main">
                      <b>{server.id}</b>
                      <small>{server.label}</small>
                    </span>
                    <span className={probed ? STATUS_TONE_CLASS.green : 'fh-wb-small'}>
                      {probed ? '模拟成功' : '未测试'}
                    </span>
                  </button>
                )
              })}
            </div>
          </section>

          {selected ? (
            <section className="fh-wb-panel">
              <div className="fh-wb-bar">
                <h2>连接与权限</h2>
              </div>
              <div className="fh-wb-box">
                <h2>{selected.id}</h2>
                <KeyValueList
                  items={[
                    {
                      key: '读取数据',
                      value: (
                        <StatusDot
                          label={selected.permissions.read ? '已授权' : '未授权'}
                          tone={selected.permissions.read ? 'green' : 'red'}
                        />
                      ),
                    },
                    { key: '写入配置', value: '未授权' },
                    { key: '启停服务', value: '未授权' },
                    {
                      key: '命令超时',
                      value: `${selected.permissions.commandTimeoutSecs} 秒`,
                    },
                    {
                      key: '默认服务器',
                      value: selected.permissions.defaultServer ? '已设置' : '未设置',
                    },
                  ]}
                />
                <hr />
                <div className="fh-wb-row">
                  <Button
                    variant="primary"
                    icon="pulse"
                    onClick={() => {
                      const result = onProbe(selected.id)
                      setLastProbeMessage(result.message)
                    }}
                  >
                    测试连接（演示）
                  </Button>
                  <Button onClick={() => onOpenDetail(selected.id)}>服务器详情</Button>
                </div>
                <p style={{ marginTop: 12 }} aria-live="polite">
                  {lastProbeMessage ??
                    (probedIds.has(selected.id)
                      ? '模拟版本探测成功 · V1.7.1。日志读取权限单独判定。'
                      : '仅模拟版本探测。连接配置由宿主管理。')}
                </p>
              </div>
            </section>
          ) : null}
        </div>
      </div>
    </>
  )
}
