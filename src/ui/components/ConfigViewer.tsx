/**
 * Read-only sanitized configuration viewer (Task D).
 * Combines `config/test` validation status with on-demand `config/show`
 * server-projected structured view, collapsible tree, search highlighting,
 * and sanitized JSON mode. Zero write, save, apply, or reload controls.
 */

import { useMemo, useState } from 'react'
import type {
  AsyncState,
  ConfigShowData,
  ConfigTestData,
  OperationResult,
} from '../../contracts/workbench'
import { describeError } from '../utils/format'
import { Button, DetailList, SearchInput, SegmentedControl } from './Controls'
import { InfoBanner, LoadingState, ProblemPanel } from './StateFeedback'
import { StatusDot, Tag } from './StatusTag'

type ConfigViewMode = 'tree' | 'json'

function valueMatchesQuery(node: unknown, query: string): boolean {
  if (!query) return true
  const q = query.toLowerCase()
  if (node === null || node === undefined) return false
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
    return String(node).toLowerCase().includes(q)
  }
  if (Array.isArray(node)) {
    return node.some((item) => valueMatchesQuery(item, q))
  }
  if (typeof node === 'object') {
    return Object.entries(node as Record<string, unknown>).some(
      ([k, v]) => k.toLowerCase().includes(q) || valueMatchesQuery(v, q),
    )
  }
  return false
}

function collectExpandablePaths(node: unknown, prefix: string, depth: number, acc: string[]): void {
  if (depth > 4 || node === null || typeof node !== 'object') return
  if (Array.isArray(node)) {
    if (node.length > 0) acc.push(prefix)
    node.forEach((item, idx) => collectExpandablePaths(item, `${prefix}[${idx}]`, depth + 1, acc))
    return
  }
  const keys = Object.keys(node as Record<string, unknown>)
  if (keys.length > 0) acc.push(prefix)
  for (const k of keys) {
    collectExpandablePaths((node as Record<string, unknown>)[k], `${prefix}.${k}`, depth + 1, acc)
  }
}

function ConfigTreeNode({
  name,
  value,
  path,
  depth,
  query,
  expandedSet,
  onToggle,
}: {
  name: string
  value: unknown
  path: string
  depth: number
  query: string
  expandedSet: ReadonlySet<string>
  onToggle: (path: string) => void
}) {
  const q = query.trim().toLowerCase()
  const keyMatch = q.length > 0 && name.toLowerCase().includes(q)
  const branchMatch = q.length === 0 || keyMatch || valueMatchesQuery(value, q)
  if (!branchMatch) return null

  const isObj = value !== null && typeof value === 'object'
  if (!isObj) {
    const valStr = value === null ? 'null' : String(value)
    const valMatch = q.length > 0 && valStr.toLowerCase().includes(q)
    return (
      <div className="fh-wb-tree-leaf" style={{ paddingLeft: depth * 16 + 22 }}>
        <span className={keyMatch ? 'fh-wb-tree-key fh-wb-hit' : 'fh-wb-tree-key'}>{name}</span>
        <span className="fh-wb-tree-sep">:</span>
        <code className={valMatch ? 'fh-wb-tree-val fh-wb-hit' : 'fh-wb-tree-val'}>{valStr}</code>
      </div>
    )
  }

  const isArray = Array.isArray(value)
  const entries = isArray
    ? value.map((v, i) => [String(i), v] as const)
    : Object.entries(value as Record<string, unknown>)
  const expanded = q.length > 0 ? true : expandedSet.has(path)

  return (
    <div className="fh-wb-tree-group">
      <button
        type="button"
        className="fh-wb-tree-toggle"
        style={{ paddingLeft: depth * 16 + 6 }}
        aria-expanded={expanded}
        onClick={() => onToggle(path)}
      >
        <span className="fh-wb-tree-caret" aria-hidden="true">
          {expanded ? '▾' : '▸'}
        </span>
        <span className={keyMatch ? 'fh-wb-tree-key fh-wb-hit' : 'fh-wb-tree-key'}>{name}</span>
        <small className="fh-wb-tree-meta">
          {isArray ? `[${entries.length}]` : `{${entries.length}}`}
        </small>
      </button>
      {expanded ? (
        entries.length === 0 ? (
          <div className="fh-wb-tree-leaf" style={{ paddingLeft: (depth + 1) * 16 + 22 }}>
            <small>{isArray ? '[]（空列表）' : '{}（空对象）'}</small>
          </div>
        ) : (
          entries.map(([k, v]) => (
            <ConfigTreeNode
              key={`${path}.${k}`}
              name={k}
              value={v}
              path={`${path}.${k}`}
              depth={depth + 1}
              query={query}
              expandedSet={expandedSet}
              onToggle={onToggle}
            />
          ))
        )
      ) : null}
    </div>
  )
}

export function ConfigViewer({
  configTestState,
  configShowState,
  onLoadConfig,
  onCancelConfig,
  onRetryTest,
}: {
  configTestState: AsyncState<OperationResult<ConfigTestData>>
  configShowState: AsyncState<OperationResult<ConfigShowData>>
  onLoadConfig: () => void
  onCancelConfig: () => void
  onRetryTest: () => void
}) {
  const [viewMode, setViewMode] = useState<ConfigViewMode>('tree')
  const [search, setSearch] = useState('')
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(
    () => new Set(['root', 'root.config', 'root.sites']),
  )

  const testData = configTestState.data?.success ? configTestState.data.data : null
  const showData = configShowState.data?.success ? configShowState.data.data : null

  const structuredRoot = useMemo(() => {
    if (!showData) return null
    const root: Record<string, unknown> = {}
    if (showData.config !== undefined) root.config = showData.config
    if (Array.isArray(showData.sites)) root.sites = showData.sites
    if (Array.isArray(showData.files)) root.files = showData.files
    return root
  }, [showData])

  const allPaths = useMemo(() => {
    const acc: string[] = []
    if (structuredRoot) collectExpandablePaths(structuredRoot, 'root', 0, acc)
    return acc
  }, [structuredRoot])

  const jsonText = useMemo(() => {
    if (!showData) return ''
    try {
      return JSON.stringify(showData, null, 2)
    } catch {
      return ''
    }
  }, [showData])

  const filteredJson = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q || !jsonText) return { text: jsonText, matchCount: 0 }
    const lines = jsonText.split('\n')
    let count = 0
    for (const line of lines) {
      if (line.toLowerCase().includes(q)) count++
    }
    return { text: jsonText, matchCount: count }
  }, [jsonText, search])

  const togglePath = (path: string) => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(path)) next.delete(path)
      else next.add(path)
      return next
    })
  }

  return (
    <div className="fh-wb-stack">
      <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
        <div className="fh-wb-row">
          <h3>配置校验结果（config validate）</h3>
          <Button variant="link" mini className="fh-wb-right" onClick={onRetryTest}>
            重新校验
          </Button>
        </div>
        {configTestState.phase === 'loading' ? (
          <LoadingState label="正在执行只读配置校验..." />
        ) : configTestState.phase === 'error' && configTestState.error ? (
          configTestState.error.code === 'CONFIG_INVALID' ? (
            <div style={{ marginTop: 8 }}>
              <StatusDot label="配置实际校验未通过（CONFIG_INVALID）" tone="amber" />
              <p style={{ marginTop: 6 }}>{configTestState.error.message}</p>
            </div>
          ) : (
            <div style={{ marginTop: 8 }}>
              <StatusDot
                label={`无法执行配置校验（${describeError(configTestState.error.code).title}）`}
                tone={describeError(configTestState.error.code).tone}
              />
              <p style={{ marginTop: 6 }}>
                <code>{configTestState.error.code}</code> · {configTestState.error.message}
                。此项表示校验未能执行，不代表配置本身存在错误。
              </p>
            </div>
          )
        ) : testData ? (
          <DetailList
            items={[
              {
                label: '校验结论',
                value: (
                  <StatusDot
                    label={testData.valid ? '通过 (valid=true)' : '校验未通过 (valid=false)'}
                    tone={testData.valid ? 'green' : 'amber'}
                  />
                ),
              },
              ...(testData.file ? [{ label: '主配置文件', value: <code>{testData.file}</code> }] : []),
              {
                label: '告警 / 错误',
                value: `${Array.isArray(testData.warnings) ? testData.warnings.length : 0} 告警 / ${Array.isArray(testData.errors) ? testData.errors.length : 0} 错误`,
              },
            ]}
          />
        ) : (
          <p style={{ marginTop: 6 }}>尚未取得配置校验结果。</p>
        )}
      </div>

      <div className="fh-wb-row">
        <Tag icon="shield">只读安全投影 · 无编辑/应用能力</Tag>
        {showData?.redacted ? <Tag icon="warn">敏感键与路径已脱敏</Tag> : null}
        <div className="fh-wb-right fh-wb-flex">
          {configShowState.phase === 'loading' ? (
            <Button icon="stop" mini onClick={onCancelConfig}>
              取消读取
            </Button>
          ) : (
            <Button mini onClick={onLoadConfig}>
              {showData ? '刷新配置' : '加载配置'}
            </Button>
          )}
        </div>
      </div>

      {configShowState.phase === 'idle' ? (
        <InfoBanner tone="blue">
          尚未读取配置快照。点击「加载配置」后将通过受保护只读通道执行 <code>config show</code> 并展示脱敏结构化投影。
        </InfoBanner>
      ) : configShowState.phase === 'loading' ? (
        <LoadingState label="正在读取只读配置安全投影..." onCancel={onCancelConfig} />
      ) : configShowState.phase === 'cancelled' ? (
        <InfoBanner tone="blue">已取消本次配置读取，点击「加载配置」可重试。</InfoBanner>
      ) : configShowState.phase === 'error' && configShowState.error ? (
        <ProblemPanel
          code={configShowState.error.code}
          message={configShowState.error.message}
          onRetry={onLoadConfig}
        />
      ) : showData ? (
        <>
          <div className="fh-wb-evidence" style={{ marginTop: 0 }}>
            <h3>配置分组摘要</h3>
            <DetailList
              items={[
                { label: '投影模式', value: showData.projection_mode ?? 'sanitized-structured' },
                { label: '配置来源', value: showData.source ?? '未获取' },
                ...(showData.config_file
                  ? [{ label: '主配置文件', value: <code>{showData.config_file}</code> }]
                  : []),
                {
                  label: '涉及文件数',
                  value: Array.isArray(showData.files) ? `${showData.files.length} 个` : '未获取',
                },
                {
                  label: '站点数',
                  value: Array.isArray(showData.sites) ? `${showData.sites.length} 个` : '未获取',
                },
                {
                  label: '全局配置项',
                  value:
                    showData.config && typeof showData.config === 'object'
                      ? `${Object.keys(showData.config).length} 项`
                      : '未获取',
                },
              ]}
            />
          </div>

          <div className="fh-wb-row" style={{ gap: 10 }}>
            <SegmentedControl<ConfigViewMode>
              ariaLabel="配置查看模式"
              value={viewMode}
              onChange={setViewMode}
              options={[
                { value: 'tree', label: '结构化视图' },
                { value: 'json', label: '脱敏 JSON' },
              ]}
            />
            <SearchInput
              label="搜索配置项"
              placeholder="搜索键名或配置值"
              value={search}
              onChange={setSearch}
            />
            {viewMode === 'tree' ? (
              <div className="fh-wb-right fh-wb-flex">
                <Button mini variant="ghost" onClick={() => setExpanded(new Set(allPaths))}>
                  全部展开
                </Button>
                <Button mini variant="ghost" onClick={() => setExpanded(new Set(['root']))}>
                  全部折叠
                </Button>
              </div>
            ) : search.trim() ? (
              <small className="fh-wb-right">命中 {filteredJson.matchCount} 行</small>
            ) : null}
          </div>

          {viewMode === 'tree' && structuredRoot ? (
            <div className="fh-wb-tree">
              {Object.entries(structuredRoot).map(([k, v]) => (
                <ConfigTreeNode
                  key={k}
                  name={k}
                  value={v}
                  path={`root.${k}`}
                  depth={0}
                  query={search}
                  expandedSet={expanded}
                  onToggle={togglePath}
                />
              ))}
              {search.trim() && !valueMatchesQuery(structuredRoot, search.trim()) ? (
                <p style={{ padding: '14px 16px' }}>未在当前脱敏投影中找到匹配项。</p>
              ) : null}
            </div>
          ) : (
            <pre className="fh-wb-json" tabIndex={0} aria-label="脱敏配置 JSON">
              {filteredJson.text}
            </pre>
          )}
        </>
      ) : null}
    </div>
  )
}
