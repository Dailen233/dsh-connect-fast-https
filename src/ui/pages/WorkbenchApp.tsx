/**
 * Root host-agnostic workbench component assembling navigation, all 6 pages,
 * and scoped drawers. Completely free of DSH-specific imports so it can be
 * reused in future MCP Apps or standalone previews.
 */

import type {
  WorkbenchAccent,
  WorkbenchDataPort,
  WorkbenchDensity,
  WorkbenchHostAdapter,
  WorkbenchThemePreference,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { DetailList, SelectField } from '../components/Controls'
import { DetailDrawer } from '../components/DetailDrawer'
import { WorkbenchNav } from '../components/WorkbenchNav'
import { useWorkbenchState } from '../hooks/useWorkbenchState'
import { formatWindowRange } from '../../adapters/demo/demo-data'
import { DiagnosisPage } from './DiagnosisPage'
import { LogsPage } from './LogsPage'
import { OverviewPage } from './OverviewPage'
import { PatrolPage } from './PatrolPage'
import { ServerDetailPage } from './ServerDetailPage'
import { SettingsPage } from './SettingsPage'

export function WorkbenchApp({
  port,
  host,
}: {
  port: WorkbenchDataPort
  host: WorkbenchHostAdapter
}) {
  const state = useWorkbenchState(port, host.hostTheme)
  const activeLogResult = port.queryLogs(state.serverId, state.logKind, state.minutes)

  return (
    <div
      className="fh-wb"
      data-fh-theme={state.resolvedTheme}
      data-fh-accent={state.prefs.accent}
      data-fh-density={state.prefs.density}
      data-fh-data-mode={port.dataMode}
    >
      <WorkbenchNav
        page={state.page}
        dataMode={port.dataMode}
        resolvedTheme={state.resolvedTheme}
        onNavigate={(nextPage) => state.navigate(nextPage)}
        onToggleTheme={state.toggleTheme}
        onOpenSettings={() => state.openSettings()}
        onReturnToHost={host.onReturnToHost}
      />

      <main className="fh-wb-main">
        <div className="fh-wb-wrap">
          {state.page === 'overview' ? (
            <OverviewPage
              servers={state.servers}
              dataMode={port.dataMode}
              timezone={state.prefs.timezone}
              snapshotMinute={port.snapshotMinute}
              onNewPatrol={() => state.openNewPatrol()}
              onOpenDetail={(id) => state.openServerDetail(id, 'overview')}
              onOpenLogs={(id, kind) => state.openLogs(id, kind, 'overview')}
            />
          ) : state.page === 'patrol' ? (
            <PatrolPage
              port={port}
              servers={state.servers}
              timezone={state.prefs.timezone}
              selection={state.patrolSelection}
              onChangeSelection={state.setPatrolSelection}
              kind={state.patrolKind}
              onChangeKind={state.setPatrolKind}
              minutes={state.patrolMinutes}
              onChangeMinutes={state.setPatrolMinutes}
              job={state.patrolJob}
              onStart={state.startPatrol}
              onCancel={state.cancelPatrol}
              onReset={state.resetPatrol}
              onOpenLogs={(id, kind, mins) => state.openLogs(id, kind, 'patrol', mins)}
            />
          ) : state.page === 'logs' ? (
            <LogsPage
              port={port}
              servers={state.servers}
              serverId={state.serverId}
              onChangeServer={state.setServerId}
              kind={state.logKind}
              onChangeKind={state.setLogKind}
              minutes={state.minutes}
              onChangeMinutes={state.setMinutes}
              timezone={state.prefs.timezone}
              previousPage={state.previousPage}
              onBack={() => state.navigate(state.previousPage ?? 'overview')}
              onOpenDetail={(id) => state.openServerDetail(id, 'logs')}
              onOpenDiagnosis={(id) => {
                state.setServerId(id)
                state.navigate('diagnosis', 'logs')
              }}
              onOpenScopeDrawer={() => state.setDrawer({ kind: 'scope' })}
            />
          ) : state.page === 'diagnosis' ? (
            <DiagnosisPage
              port={port}
              servers={state.servers}
              serverId={state.serverId}
              onChangeServer={state.setServerId}
              timezone={state.prefs.timezone}
              onOpenDetail={(id) => state.openServerDetail(id, 'diagnosis')}
              onOpenLogs={(id, kind) => state.openLogs(id, kind, 'diagnosis')}
            />
          ) : state.page === 'detail' ? (
            <ServerDetailPage
              port={port}
              servers={state.servers}
              serverId={state.serverId}
              onChangeServer={state.setServerId}
              timezone={state.prefs.timezone}
              onBackOverview={() => state.navigate('overview')}
              onOpenDiagnosis={(id) => {
                state.setServerId(id)
                state.navigate('diagnosis', 'detail')
              }}
              onOpenLogs={(id, kind) => state.openLogs(id, kind, 'detail')}
              onOpenSettings={(id) => state.openSettings(id)}
            />
          ) : (
            <SettingsPage
              servers={state.servers}
              selectedId={state.selectedSettingsId}
              onSelect={state.setSelectedSettingsId}
              probedIds={state.probedIds}
              onProbe={state.runProbe}
              onOpenDetail={(id) => state.openServerDetail(id, 'settings')}
              onOpenPrefsDrawer={() => state.setDrawer({ kind: 'prefs' })}
            />
          )}
        </div>
      </main>

      <DetailDrawer
        open={state.drawer !== null}
        title={state.drawer?.kind === 'scope' ? '查询范围' : '显示设置'}
        onClose={() => state.setDrawer(null)}
      >
        {state.drawer?.kind === 'scope' ? (
          <>
            <h2>{state.serverId}</h2>
            <DetailList
              items={[
                { label: '日志类型', value: state.logKind === 'error' ? '错误日志' : '访问日志' },
                { label: '日期', value: port.snapshotDate },
                {
                  label: '时间范围',
                  value: formatWindowRange(state.minutes, state.prefs.timezone),
                },
                { label: '已返回', value: `${activeLogResult.records.length} 条` },
                {
                  label: '时间覆盖',
                  value: <span className="fh-wb-tone-amber">不完整</span>,
                },
                { label: '日志来源', value: '仅活动文件' },
                {
                  label: '输出截断',
                  value: activeLogResult.outputTruncated
                    ? `已截断 · ${activeLogResult.outputBytes ?? 0} B`
                    : '未触发',
                },
                { label: '隐私处理', value: '已脱敏' },
              ]}
            />
            <hr />
            <h3>统计口径</h3>
            <p>
              统计仅覆盖当前演示样本。状态码、域名与搜索条件只影响明细列表，轮转文件未纳入查询。
            </p>
            <h3>版本说明</h3>
            <p>
              V1.7.1 混用 UTC 与本地偏移时间戳时可能漏记。单次日志查询无法独立确认远端版本。
            </p>
          </>
        ) : (
          <>
            <label className="fh-wb-pref-row">
              <span>界面主题</span>
              <SelectField<WorkbenchThemePreference>
                label="界面主题"
                value={state.prefs.themePreference}
                onChange={(val) =>
                  state.updatePrefs({ themePreference: val as WorkbenchThemePreference })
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
                value={state.prefs.accent}
                onChange={(val) => state.updatePrefs({ accent: val as WorkbenchAccent })}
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
                value={state.prefs.density}
                onChange={(val) => state.updatePrefs({ density: val as WorkbenchDensity })}
                options={[
                  { value: 'normal', label: '标准' },
                  { value: 'dense', label: '紧凑' },
                ]}
              />
            </label>
            <label className="fh-wb-pref-row">
              <span>显示时区</span>
              <SelectField<WorkbenchTimezone>
                label="显示时区"
                value={state.prefs.timezone}
                onChange={(val) => state.updatePrefs({ timezone: val as WorkbenchTimezone })}
                options={[
                  { value: 'cst', label: '北京时间 UTC+8' },
                  { value: 'utc', label: '世界时 UTC' },
                ]}
              />
            </label>

            <h3>数据与安全边界</h3>
            <p>
              当前工作台运行于 <b>只读演示模式</b>（FH-05E-01）。服务器名称、状态与日志样本源自
              FH-05C 脱敏合成快照，未连接真实 Fast-Https 服务、SSH 或模型。
            </p>
            <p>
              界面主题切换仅作用于 Fast-Https 工作台容器内部，不会修改 DSH 宿主或其他插件样式。
              关闭或刷新页面后恢复默认设置。
            </p>
          </>
        )}
      </DetailDrawer>
    </div>
  )
}
