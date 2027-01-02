/**
 * Root host-agnostic workbench component assembling navigation, all 6 pages,
 * and scoped drawers. Zero DSH imports and zero render-time data queries.
 */

import type {
  WorkbenchAccent,
  WorkbenchDataPort,
  WorkbenchDensity,
  WorkbenchHostAdapter,
  WorkbenchThemePreference,
  WorkbenchTimezone,
} from '../../contracts/workbench'
import { formatBytes, formatSinceLabel } from '../utils/format'
import { DetailList, SelectField } from '../components/Controls'
import { DetailDrawer } from '../components/DetailDrawer'
import { WorkbenchNav } from '../components/WorkbenchNav'
import { useWorkbenchState } from '../hooks/useWorkbenchState'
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
  const logSnap = state.activeLogSnapshot
  const logSnapData = logSnap?.result.success ? logSnap.result.data : null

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
              dataMode={port.dataMode}
              serversState={state.serversState}
              observations={state.observations}
              timezone={state.prefs.timezone}
              onRefresh={() => void state.refreshServers()}
              onNewPatrol={() => state.navigate('patrol', 'overview')}
              onOpenDetail={(id, tab) => state.openServerDetail(id, 'overview', tab)}
              onOpenLogs={(id, kind) => state.openLogs(id, kind, 'overview')}
            />
          ) : state.page === 'patrol' ? (
            <PatrolPage
              port={port}
              servers={state.servers}
              timezone={state.prefs.timezone}
              selection={state.patrolSelection}
              onSelectionChange={state.setPatrolSelection}
              kind={state.patrolKind}
              onKindChange={state.setPatrolKind}
              since={state.patrolSince}
              onSinceChange={state.setPatrolSince}
              limit={state.patrolLimit}
              onLimitChange={state.setPatrolLimit}
              concurrency={state.patrolConcurrency}
              onConcurrencyChange={state.setPatrolConcurrency}
              run={state.patrolRun}
              onRunChange={state.setPatrolRun}
              abortRef={state.patrolAbortRef}
              runIdRef={state.patrolRunIdRef}
              onRecordObservation={state.recordObservation}
              onOpenPatrolResult={state.openPatrolResult}
            />
          ) : state.page === 'logs' ? (
            <LogsPage
              port={port}
              servers={state.servers}
              serverId={state.serverId}
              onChangeServer={state.setServerId}
              logsIntent={state.logsIntent}
              onConsumeLogsIntent={state.consumeLogsIntent}
              activeLogSnapshot={state.activeLogSnapshot}
              timezone={state.prefs.timezone}
              previousPage={state.previousPage}
              onBack={() => state.navigate(state.previousPage ?? 'overview')}
              onOpenDetail={(id) => state.openServerDetail(id, 'logs')}
              onOpenDiagnosis={(id) => state.openDiagnosis(id, 'logs')}
              onOpenScopeDrawer={() => state.setDrawer({ kind: 'scope' })}
              onSnapshotChange={state.setActiveLogSnapshot}
              onRecordObservation={state.recordObservation}
            />
          ) : state.page === 'diagnosis' ? (
            <DiagnosisPage
              port={port}
              servers={state.servers}
              serverId={state.serverId}
              onChangeServer={state.setServerId}
              timezone={state.prefs.timezone}
              savedBundle={state.diagnosisBundles[state.serverId] ?? null}
              onSaveBundle={state.recordDiagnosisBundle}
              onOpenDetail={(id) => state.openServerDetail(id, 'diagnosis')}
              onOpenLogs={(id, kind, since) => state.openLogs(id, kind, 'diagnosis', since)}
              onRecordObservation={state.recordObservation}
            />
          ) : state.page === 'detail' ? (
            <ServerDetailPage
              port={port}
              servers={state.servers}
              serverId={state.serverId}
              onChangeServer={state.setServerId}
              activeTab={state.detailTab}
              onChangeTab={state.setDetailTab}
              timezone={state.prefs.timezone}
              onBackOverview={() => state.navigate('overview')}
              onOpenDiagnosis={(id) => state.openDiagnosis(id, 'detail')}
              onOpenLogs={(id, kind) => state.openLogs(id, kind, 'detail')}
              onOpenSettings={(id) => state.openSettings(id)}
              onRecordObservation={state.recordObservation}
            />
          ) : (
            <SettingsPage
              port={port}
              servers={state.servers}
              hostInfo={state.hostInfo}
              selectedId={state.selectedSettingsId}
              prefs={state.prefs}
              onUpdatePrefs={state.updatePrefs}
              onSelect={state.setSelectedSettingsId}
              onOpenDetail={(id) => state.openServerDetail(id, 'settings')}
              onOpenPrefsDrawer={() => state.setDrawer({ kind: 'prefs' })}
              onRecordObservation={state.recordObservation}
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
          logSnap && logSnapData ? (
            <>
              <h2>{logSnap.params.server}</h2>
              <DetailList
                items={[
                  { label: '日志类型', value: logSnap.params.action === 'error' ? '错误日志' : '访问日志' },
                  { label: '请求窗口', value: formatSinceLabel(logSnap.params.since) },
                  { label: '条数上限', value: String(logSnap.params.limit) },
                  { label: '已返回', value: `${logSnapData.records.length} 条` },
                  { label: 'source_state', value: logSnapData.source_state },
                  ...(logSnapData.scanned_bytes !== undefined
                    ? [{ label: 'scanned_bytes', value: formatBytes(logSnapData.scanned_bytes) }]
                    : []),
                  { label: 'range_complete', value: String(logSnapData.range_complete) },
                  { label: 'limit_truncated', value: String(logSnapData.limit_truncated) },
                  { label: 'output_truncated', value: String(logSnapData.output_truncated) },
                  { label: 'context_truncated', value: String(logSnapData.context_truncated) },
                  { label: 'scan_truncated', value: String(logSnapData.scan_truncated) },
                  { label: 'record_truncated', value: String(logSnapData.record_truncated) },
                  { label: 'CLI 版本', value: logSnapData.cli_version ?? '—' },
                ]}
              />
              <hr />
              <h3>告警与边界说明</h3>
              {logSnapData.warnings.length > 0 ? (
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, lineHeight: 1.7, color: 'var(--fh-sub)' }}>
                  {logSnapData.warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              ) : (
                <p>仅活动日志文件参与扫描，轮转日志未纳入；统计与图表均仅基于当前返回记录。</p>
              )}
            </>
          ) : logSnap && !logSnap.result.success ? (
            <>
              <h2>{logSnap.params.server}</h2>
              <DetailList
                items={[
                  { label: '日志类型', value: logSnap.params.action === 'error' ? '错误日志' : '访问日志' },
                  { label: '请求窗口', value: formatSinceLabel(logSnap.params.since) },
                  { label: '条数上限', value: String(logSnap.params.limit) },
                  { label: '执行结果', value: '查询失败 / 被拒绝' },
                  { label: '错误码', value: logSnap.result.error?.code ?? 'ERROR' },
                ]}
              />
              <hr />
              <h3>错误说明</h3>
              <p>{logSnap.result.error?.message || '本次只读查询未成功返回数据；打开本抽屉不会自动重试。'}</p>
            </>
          ) : (
            <p>当前尚未取得日志查询快照，打开本抽屉不会发起额外请求。</p>
          )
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

            <h3>隔离与安全说明</h3>
            <p>
              当前工作台运行于{' '}
              <b>{port.dataMode === 'live' ? '实时只读模式' : '只读演示模式'}</b>。主题与显示偏好仅作用于
              Fast-Https 工作台容器内部，不会修改 DSH 宿主样式，也不会触发额外服务器查询。
            </p>
          </>
        )}
      </DetailDrawer>
    </div>
  )
}
