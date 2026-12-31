/**
 * Top navigation header for the Fast-Https workbench (aligned with FH-05C).
 */

import type { DataMode, WorkbenchPageId, WorkbenchThemeMode } from '../../contracts/workbench'
import { Button } from './Controls'
import { BrandMark, Icon, type IconName } from './Icons'
import { Tag } from './StatusTag'

const PRIMARY_NAV: readonly { id: WorkbenchPageId; label: string; icon: IconName }[] = [
  { id: 'overview', label: '服务器总览', icon: 'servers' },
  { id: 'patrol', label: '多机巡检', icon: 'patrol' },
  { id: 'logs', label: '日志中心', icon: 'log' },
  { id: 'diagnosis', label: '故障诊断', icon: 'pulse' },
]

export function WorkbenchNav({
  page,
  dataMode,
  resolvedTheme,
  onNavigate,
  onToggleTheme,
  onOpenSettings,
  onReturnToHost,
}: {
  page: WorkbenchPageId
  dataMode: DataMode
  resolvedTheme: WorkbenchThemeMode
  onNavigate: (page: WorkbenchPageId) => void
  onToggleTheme: () => void
  onOpenSettings: () => void
  onReturnToHost?: () => void
}) {
  const navActiveId: WorkbenchPageId = page === 'detail' ? 'overview' : page

  return (
    <header className="fh-wb-head">
      <div className="fh-wb-wrap fh-wb-head-inner">
        <div className="fh-wb-brand">
          <BrandMark size={30} />
          <span>Fast-Https</span>
        </div>

        <nav className="fh-wb-nav" aria-label="Fast-Https 主导航">
          {PRIMARY_NAV.map((item) => {
            const active = navActiveId === item.id
            return (
              <button
                key={item.id}
                type="button"
                className="fh-wb-nav-btn"
                data-active={active ? 'true' : undefined}
                aria-current={active ? 'page' : undefined}
                onClick={() => onNavigate(item.id)}
              >
                <Icon name={item.icon} />
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="fh-wb-right fh-wb-flex">
          <Tag icon="shield" demo={dataMode === 'demo'}>
            {dataMode === 'demo' ? '只读演示' : '实时只读'}
          </Tag>
          {onReturnToHost ? (
            <Button
              variant="ghost"
              className="fh-wb-host-return"
              aria-label="返回对话"
              title="返回 DSH 对话"
              onClick={onReturnToHost}
            >
              返回对话
            </Button>
          ) : null}
          <span className="fh-wb-sep" aria-hidden="true" />
          <Button
            variant="icon"
            icon={resolvedTheme === 'dark' ? 'sun' : 'moon'}
            aria-label={resolvedTheme === 'dark' ? '切换至浅色主题' : '切换至深色主题'}
            title={resolvedTheme === 'dark' ? '切换至浅色主题' : '切换至深色主题'}
            onClick={onToggleTheme}
          />
          <Button
            variant="icon"
            icon="sliders"
            aria-label="插件设置"
            title="插件设置"
            onClick={onOpenSettings}
          />
        </div>
      </div>
    </header>
  )
}
