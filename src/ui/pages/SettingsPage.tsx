/**
 * Page 6: 插件设置 (Plugin Settings) — real authorized server list, read-only
 * permissions, host/plugin metadata, and live `server/probe` connectivity check.
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import {
  isAbortError,
  type HostInfo,
  type ServerObservation,
  type ServerSummary,
  type StatusTone,
  type WorkbenchDataPort,
} from '../../contracts/workbench'
import { describeError, formatBytes } from '../utils/format'
import { Button, KeyValueList } from '../components/Controls'
import { PageHeader } from '../components/PageHeader'
import { EmptyState } from '../components/StateFeedback'
import { StatusDot } from '../components/StatusTag'
import { STATUS_TONE_CLASS } from '../theme/tokens'

interface ProbeState {
  status: 'ok' | 'error'
  label: string
  tone: StatusTone
  detail: string
}

export function SettingsPage({
  port,
  servers,
  hostInfo,
  selectedId,
  onSelect,
  onOpenDetail,
  onOpenPrefsDrawer,
  onRecordObservation,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  hostInfo: HostInfo | null
  selectedId: string
  onSelect: (serverId: string) => void
  onOpenDetail: (serverId: string) => void
  onOpenPrefsDrawer: () => void
  onRecordObservation: (obs: ServerObservation) => void
}) {
  const [probingId, setProbingId] = useState<string | null>(null)
  const [probeMap, setProbeMap] = useState<Record<string, ProbeState>>({})
  const abortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const runProbe = useCallback(
    async (serverId: string) => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      setProbingId(serverId)
      try {
        const res = await port.probeServer(serverId, controller.signal)
        if (controller.signal.aborted) return
        if (!res.success || !res.data) {
          const code = res.error?.code || 'ERROR'
          const desc = describeError(code)
          setProbeMap((prev) => ({
            ...prev,
            [serverId]: {
              status: 'error',
              label: desc.title,
              tone: desc.tone,
              detail: `${code}: ${res.error?.message || desc.suggestion}`,
            },
          }))
          onRecordObservation({
            serverId,
            source: 'probe',
            label: '版本探测',
            status: 'error',
            tone: desc.tone,
            summary: code,
            errorCode: code,
            observedAt: res.observedAt,
          })
          return
        }
        const cliVer = res.data.cli_version ?? '未知'
        const srvVer = res.data.server_version ?? 'null'
        setProbeMap((prev) => ({
          ...prev,
          [serverId]: {
            status: 'ok',
            label: `CLI ${cliVer}`,
            tone: 'green',
            detail: `探测成功 · cli_version=${cliVer} · server_version=${srvVer}（日志权限需单独判定）`,
          },
        }))
        onRecordObservation({
          serverId,
          source: 'probe',
          label: '版本探测',
          status: 'ok',
          tone: 'green',
          summary: `CLI ${cliVer} / server ${srvVer}`,
          observedAt: res.observedAt,
        })
      } catch (error) {
        if (isAbortError(error, controller.signal)) return
        const msg = error instanceof Error ? error.message : '探测异常'
        setProbeMap((prev) => ({
          ...prev,
          [serverId]: {
            status: 'error',
            label: '探测失败',
            tone: 'red',
            detail: msg,
          },
        }))
      } finally {
        setProbingId((prev) => (prev === serverId ? null : prev))
      }
    },
    [onRecordObservation, port],
  )

  const selected = servers.find((s) => s.id === selectedId) ?? servers[0]
  const selectedProbe = selected ? probeMap[selected.id] : undefined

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
        <section className="fh-wb-panel">
          <div className="fh-wb-bar">
            <h2>插件与宿主信息</h2>
            <small>{port.dataMode === 'live' ? '受保护只读通道' : '演示模式'}</small>
          </div>
          <div className="fh-wb-box">
            <KeyValueList
              items={[
                { key: '插件名称', value: hostInfo?.pluginName ?? 'dsh-connect-fast-https' },
                { key: '插件版本', value: hostInfo?.pluginVersion ?? '—' },
                { key: '宿主 Node.js', value: hostInfo?.nodeVersion ?? '—' },
                { key: '运行模式', value: port.dataMode === 'live' ? '实时只读 (/fast-https RPC)' : '只读演示' },
                {
                  key: '命令超时 / 读取预算',
                  value: hostInfo
                    ? `${hostInfo.commandTimeoutSecs} 秒 · ${formatBytes(hostInfo.maxReadBytes)}`
                    : '—',
                },
                { key: 'defaultServer 状态', value: hostInfo?.defaultServerStatus ?? '—' },
              ]}
            />
          </div>
        </section>

        <div className="fh-wb-split">
          <section className="fh-wb-panel">
            <div className="fh-wb-bar">
              <h2>授权服务器列表</h2>
              <small>{servers.length} 个目标</small>
            </div>
            {servers.length === 0 ? (
              <EmptyState
                icon="servers"
                title="暂无授权服务器"
                description="请在宿主配置文件中管理 servers[] 条目；前端不提供配置写入或凭据编辑。"
              />
            ) : (
              <div>
                {servers.map((server) => {
                  const active = selected?.id === server.id
                  const probe = probeMap[server.id]
                  const isProbing = probingId === server.id
                  return (
                    <button
                      key={server.id}
                      type="button"
                      className="fh-wb-line-item"
                      data-active={active ? 'true' : undefined}
                      onClick={() => onSelect(server.id)}
                    >
                      <span>{server.mode === 'local' ? 'LOCAL' : 'SSH'}</span>
                      <i
                        className={`fh-wb-line-dot ${
                          isProbing
                            ? STATUS_TONE_CLASS.blue
                            : probe
                              ? STATUS_TONE_CLASS[probe.tone]
                              : STATUS_TONE_CLASS.dim
                        }`}
                        aria-hidden="true"
                      />
                      <span className="fh-wb-line-main">
                        <b>{server.id}</b>
                        <small>{server.label || server.id}</small>
                      </span>
                      <span className={probe ? STATUS_TONE_CLASS[probe.tone] : 'fh-wb-small'}>
                        {isProbing ? '探测中...' : probe ? probe.label : '未测试'}
                      </span>
                    </button>
                  )
                })}
              </div>
            )}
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
                    { key: '命令超时', value: `${selected.permissions.commandTimeoutSecs} 秒` },
                    {
                      key: '默认服务器',
                      value: selected.permissions.defaultServer ? '已设置' : '未设置',
                    },
                  ]}
                />
                <hr />
                <div className="fh-wb-row">
                  {probingId === selected.id ? (
                    <Button icon="stop" onClick={() => abortRef.current?.abort()}>
                      取消探测
                    </Button>
                  ) : (
                    <Button
                      variant="primary"
                      icon="pulse"
                      onClick={() => void runProbe(selected.id)}
                    >
                      测试连接
                    </Button>
                  )}
                  <Button onClick={() => onOpenDetail(selected.id)}>服务器详情</Button>
                </div>
                <p style={{ marginTop: 12 }} aria-live="polite">
                  {selectedProbe
                    ? selectedProbe.detail
                    : '仅执行只读版本探测（service version）。连接参数、SSH 密钥引用与模型凭据由宿主配置文件管理，前端不读取或编辑。'}
                </p>
              </div>
            </section>
          ) : null}
        </div>
      </div>
    </>
  )
}
