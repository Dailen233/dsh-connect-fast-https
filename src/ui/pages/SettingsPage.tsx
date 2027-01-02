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
  type WorkbenchAccent,
  type WorkbenchDataPort,
  type WorkbenchDensity,
  type WorkbenchDisplayPrefs,
  type WorkbenchThemePreference,
  type WorkbenchTimezone,
} from '../../contracts/workbench'
import { describeError, formatBytes } from '../utils/format'
import { Button, KeyValueList, SelectField } from '../components/Controls'
import { PageHeader } from '../components/PageHeader'
import { EmptyState } from '../components/StateFeedback'
import { StatusDot, Tag } from '../components/StatusTag'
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
  prefs,
  onUpdatePrefs,
  onSelect,
  onOpenDetail,
  onOpenPrefsDrawer,
  onRecordObservation,
}: {
  port: WorkbenchDataPort
  servers: readonly ServerSummary[]
  hostInfo: HostInfo | null
  selectedId: string
  prefs?: WorkbenchDisplayPrefs
  onUpdatePrefs?: (patch: Partial<WorkbenchDisplayPrefs>) => void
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
        <div className="fh-wb-grid-2">
          <section className="fh-wb-panel">
            <div className="fh-wb-bar">
              <h2>基本信息</h2>
              <Tag>{port.dataMode === 'live' ? '只读' : '演示'}</Tag>
            </div>
            <div className="fh-wb-box">
              <KeyValueList
                items={[
                  { key: '插件名称', value: hostInfo?.pluginName ?? 'dsh-connect-fast-https' },
                  { key: '插件版本', value: hostInfo?.pluginVersion ?? '—' },
                  { key: '宿主 Node.js', value: hostInfo?.nodeVersion ?? '—' },
                  { key: '运行模式', value: port.dataMode === 'live' ? '实时只读 (/fast-https RPC)' : '只读演示' },
                ]}
              />
            </div>
          </section>

          <section className="fh-wb-panel">
            <div className="fh-wb-bar">
              <h2>显示偏好</h2>
              <small>仅作用于本地工作台容器</small>
            </div>
            <div className="fh-wb-box">
              {prefs && onUpdatePrefs ? (
                <>
                  <label className="fh-wb-pref-row">
                    <span>界面主题</span>
                    <SelectField<WorkbenchThemePreference>
                      label="界面主题"
                      value={prefs.themePreference}
                      onChange={(val) =>
                        onUpdatePrefs({ themePreference: val as WorkbenchThemePreference })
                      }
                      options={[
                        { value: 'host', label: '跟随宿主' },
                        { value: 'light', label: '浅色' },
                        { value: 'dark', label: '深色' },
                      ]}
                    />
                  </label>
                  <label className="fh-wb-pref-row">
                    <span>强调色</span>
                    <SelectField<WorkbenchAccent>
                      label="强调色"
                      value={prefs.accent}
                      onChange={(val) => onUpdatePrefs({ accent: val as WorkbenchAccent })}
                      options={[
                        { value: 'blue', label: '经典蓝' },
                        { value: 'gray', label: '中性灰' },
                      ]}
                    />
                  </label>
                  <label className="fh-wb-pref-row">
                    <span>表格密度</span>
                    <SelectField<WorkbenchDensity>
                      label="表格密度"
                      value={prefs.density}
                      onChange={(val) => onUpdatePrefs({ density: val as WorkbenchDensity })}
                      options={[
                        { value: 'normal', label: '标准' },
                        { value: 'dense', label: '紧凑' },
                      ]}
                    />
                  </label>
                  <label className="fh-wb-pref-row" style={{ borderBottom: 0 }}>
                    <span>显示时区</span>
                    <SelectField<WorkbenchTimezone>
                      label="显示时区"
                      value={prefs.timezone}
                      onChange={(val) => onUpdatePrefs({ timezone: val as WorkbenchTimezone })}
                      options={[
                        { value: 'cst', label: '北京时间 UTC+8' },
                        { value: 'utc', label: '世界时 UTC' },
                      ]}
                    />
                  </label>
                </>
              ) : (
                <p>点击右上角「显示设置」调整主题、强调色、密度与显示时区。偏好切换不触发额外查询。</p>
              )}
            </div>
          </section>
        </div>

        <section className="fh-wb-panel">
          <div className="fh-wb-bar">
            <h2>服务器与授权</h2>
            <small>{servers.length} 个授权目标 · 仅宿主配置可修改</small>
          </div>
          <div className="fh-wb-split" style={{ gap: 0 }}>
            <div style={{ minWidth: 0 }}>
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
            </div>

            {selected ? (
              <div className="fh-wb-side">
                <h3>{selected.id}</h3>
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
                    { key: '写入配置', value: '未授权（只读）' },
                    { key: '启停服务', value: '未授权（只读）' },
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
            ) : null}
          </div>
        </section>

        <div className="fh-wb-grid-2">
          <section className="fh-wb-panel">
            <div className="fh-wb-bar">
              <h2>运行限制</h2>
              <Tag>只读约束</Tag>
            </div>
            <div className="fh-wb-box">
              <KeyValueList
                items={[
                  {
                    key: '单命令超时',
                    value: hostInfo ? `${hostInfo.commandTimeoutSecs} 秒` : '—',
                  },
                  {
                    key: '最大读取字节',
                    value: hostInfo ? formatBytes(hostInfo.maxReadBytes) : '—',
                  },
                  { key: '日志输出预算', value: '32 KiB（超出时标记截断）' },
                  { key: 'defaultServer 状态', value: hostInfo?.defaultServerStatus ?? '—' },
                ]}
              />
            </div>
          </section>

          <section className="fh-wb-panel">
            <div className="fh-wb-bar">
              <h2>关于 Fast-Https</h2>
              <Tag>只读工作台</Tag>
            </div>
            <div className="fh-wb-box">
              <p>
                本工作台通过 DSH 受保护只读 RPC 通道（owner 鉴权与 11 个只读白名单端点）调用 Fast-Https CLI，前端不直接执行 SSH、Shell 或读取本地凭据。
              </p>
              <p style={{ marginTop: 8 }}>
                界面层基于统一设计变量与宿主无关数据契约构建，便于后续在 MCP Apps 与桌面客户端之间复用一致的运维信息层级。
              </p>
            </div>
          </section>
        </div>
      </div>
    </>
  )
}
