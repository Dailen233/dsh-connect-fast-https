/**
 * Tests for the native DSH client bundle (`client.js`), scoped stylesheet,
 * SlotRegistry lifecycle, async live data adapter, demo isolation, and all six
 * workbench pages.
 */

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import { build } from 'esbuild'
import * as React from 'react'
import * as JsxRuntime from 'react/jsx-runtime'
import { renderToStaticMarkup } from 'react-dom/server'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const clientBundlePath = join(root, 'client.js')
const require = createRequire(import.meta.url)

function loadClientRegistration() {
  const code = readFileSync(clientBundlePath, 'utf8')
  let registration = null
  const sandbox = {
    window: {
      __ModuleLoader__: {
        load(payload) {
          registration = payload
        },
      },
    },
    document: undefined,
    MutationObserver: undefined,
    console,
  }
  vm.runInNewContext(code, sandbox, { filename: 'client.js' })
  assert.ok(registration, 'client.js must call window.__ModuleLoader__.load')
  return registration
}

function createFakeSlotContext({ themeScheme = 'light', includeTheme = true, includeLayout = true, connection } = {}) {
  const entries = []
  const disposals = []

  const slots = {
    inject(slotName, setup) {
      const result = setup()
      const cleanups = []
      if (typeof result === 'function') cleanups.push(result)
      else if (result && typeof result[Symbol.iterator] === 'function') {
        for (const item of result) if (typeof item === 'function') cleanups.push(item)
      }
      const dispose = () => {
        for (let i = cleanups.length - 1; i >= 0; i--) cleanups[i]()
      }
      disposals.push({ slotName, dispose })
      return dispose
    },
    register(meta, component) {
      const record = { meta, component, active: true }
      entries.push(record)
      return () => {
        record.active = false
      }
    },
  }

  const ctx = {
    slots,
    get(service) {
      if (service === 'theme' && includeTheme) {
        return { getTheme: () => ({ active: { colorScheme: themeScheme } }) }
      }
      if (service === 'layout' && includeLayout) {
        return { selectPanel() {} }
      }
      if (service === 'connection') return connection
      return undefined
    },
    on() {
      return () => {}
    },
  }

  return {
    ctx,
    entries,
    disposeAll() {
      for (let i = disposals.length - 1; i >= 0; i--) disposals[i].dispose()
    },
  }
}

function assertAllSelectorsScoped(css) {
  const stripped = css.replace(/\/\*[\s\S]*?\*\//g, '')
  let depth = 0
  let inKeyframes = false
  let buffer = ''
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i]
    if (ch === '{') {
      const header = buffer.trim()
      buffer = ''
      if (header.startsWith('@')) {
        if (header.startsWith('@keyframes')) inKeyframes = true
        depth++
        continue
      }
      if (!inKeyframes) {
        for (const selector of header.split(',').map((s) => s.trim()).filter(Boolean)) {
          assert.ok(selector.startsWith('.fh-wb'), `CSS selector leaked outside .fh-wb scope: ${selector}`)
        }
      }
      depth++
    } else if (ch === '}') {
      buffer = ''
      depth = Math.max(0, depth - 1)
      if (depth === 0) inKeyframes = false
    } else {
      buffer += ch
    }
  }
}

async function compileTestModule(contents) {
  const result = await build({
    stdin: { contents, resolveDir: root, loader: 'tsx' },
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
    jsx: 'automatic',
    external: ['react', 'react-dom/server', 'react/jsx-runtime'],
  })
  const mod = { exports: {} }
  const fn = new Function('require', 'module', 'exports', result.outputFiles[0].text)
  fn(require, mod, mod.exports)
  return mod.exports
}

test('CLIENT-01 client.js uses __ModuleLoader__, externalizes React, and excludes demo data', () => {
  const registration = loadClientRegistration()
  assert.equal(registration.id, 'dsh-connect-fast-https')

  const requested = []
  const mod = registration.factory((spec) => {
    requested.push(spec)
    if (spec === 'react') return React
    if (spec === 'react/jsx-runtime') return JsxRuntime
    throw new Error(`Unexpected runtime external require: ${spec}`)
  })

  assert.deepEqual([...new Set(requested)].sort(), ['react', 'react/jsx-runtime'])
  assert.equal(mod.name, 'dsh-connect-fast-https')
  assert.deepEqual([...mod.inject], ['slots'])

  const raw = readFileSync(clientBundlePath, 'utf8')
  assert.doesNotMatch(raw, /__SECRET_INTERNALS_DO_NOT_USE/)
  assert.doesNotMatch(raw, /react-dom/)
  // Live production client bundle must NOT embed synthetic demo adapter fixtures.
  assert.doesNotMatch(raw, /api\.demo\.test|bulk\.demo\.test|demo-reader|createDemoDataPort/)
})

test('CLIENT-02 meta().stylesheets provides strictly scoped .fh-wb CSS', () => {
  const registration = loadClientRegistration()
  const css = registration.meta()?.stylesheets?.['src/ui/theme/workbench.css']?.text()
  assert.ok(css && css.length > 500)
  assertAllSelectorsScoped(css)
  assert.match(css, /data-fh-theme="?dark"?/)
  assert.match(css, /@container fh-wb/)
})

test('CLIENT-03 apply registers main and sidebar.panellist and disposes cleanly', () => {
  const registration = loadClientRegistration()
  const mod = registration.factory((spec) => (spec === 'react' ? React : JsxRuntime))

  const first = createFakeSlotContext()
  mod.apply(first.ctx)
  assert.equal(first.entries.length, 2)
  assert.equal(first.entries[0].meta.key, 'dsh-connect-fast-https')
  assert.equal(first.entries[1].meta.id, 'dsh-connect-fast-https')
  assert.equal(first.entries[1].meta.label, 'Fast-Https')
  first.disposeAll()
  assert.ok(first.entries.every((e) => !e.active))

  const second = createFakeSlotContext({ themeScheme: 'dark', includeTheme: false, includeLayout: false })
  mod.apply(second.ctx)
  assert.equal(second.entries.length, 2)
})

test('CLIENT-04 live workbench entry renders 实时只读 and zero demo copy', () => {
  const registration = loadClientRegistration()
  const mod = registration.factory((spec) => (spec === 'react' ? React : JsxRuntime))

  const lightHost = createFakeSlotContext({ themeScheme: 'light' })
  mod.apply(lightHost.ctx)
  const MainView = lightHost.entries[0].component
  const IconView = lightHost.entries[1].component

  assert.match(renderToStaticMarkup(React.createElement(IconView, { size: 16, active: true })), /width="16"/)
  const html = renderToStaticMarkup(React.createElement(MainView))
  assert.match(html, /class="fh-wb"/)
  assert.match(html, /data-fh-data-mode="live"/)
  assert.match(html, /实时只读/)
  assert.doesNotMatch(html, /只读演示/)
  assert.doesNotMatch(html, /ssh-logs-reader|api\.demo\.test/)
  assert.doesNotMatch(html, /privateKeyPath|knownHostsFile|NCEPU_API_KEY/)
})

test('CLIENT-05 createDshLiveDataPort enforces missing-bridge error, cross-target check, and abort', async () => {
  const { createDshLiveDataPort } = await compileTestModule(`
    export { createDshLiveDataPort } from './src/adapters/dsh/live-data.ts'
  `)

  // Missing connection returns HOST_BRIDGE_UNAVAILABLE and never falls back to demo.
  const offlinePort = createDshLiveDataPort(() => undefined)
  assert.equal(offlinePort.dataMode, 'live')
  await assert.rejects(() => offlinePort.listServers(), (err) => err.code === 'HOST_BRIDGE_UNAVAILABLE')
  const offlineLogs = await offlinePort.queryLogs({ server: 's1', action: 'access', since: '30m', limit: 50 })
  assert.equal(offlineLogs.success, false)
  assert.equal(offlineLogs.error.code, 'HOST_BRIDGE_UNAVAILABLE')

  // Cross-target mismatch is rejected.
  const mismatchPort = createDshLiveDataPort(() => ({
    rpc: {
      async call() {
        return {
          ok: true,
          value: { success: true, server_id: 'other-server', data: { records: [] }, untrusted: true },
        }
      },
    },
  }))
  const mismatchRes = await mismatchPort.queryLogs({ server: 'ssh-a', action: 'access', since: '30m', limit: 50 })
  assert.equal(mismatchRes.success, false)
  assert.equal(mismatchRes.error.code, 'INVALID_ARGUMENT')
  assert.match(mismatchRes.error.message, /server_id/)

  // Error action strips status before calling RPC.
  const seenPayloads = []
  const goodPort = createDshLiveDataPort(() => ({
    rpc: {
      async call(_ch, endpoint, payload) {
        seenPayloads.push({ endpoint, payload })
        return {
          ok: true,
          value: {
            success: true,
            server_id: 'ssh-a',
            data: {
              server: 'ssh-a',
              action: 'error',
              records: [],
              returned_count: 0,
              source_state: 'missing',
              range_complete: false,
              scan_truncated: false,
              output_truncated: false,
              limit_truncated: false,
              record_truncated: false,
              context_truncated: false,
              truncated: false,
              warnings: [],
            },
            untrusted: true,
          },
        }
      },
    },
  }))
  const errLogs = await goodPort.queryLogs({ server: 'ssh-a', action: 'error', since: '30m', limit: 20, status: '502' })
  assert.equal(errLogs.success, true)
  assert.equal(errLogs.data.source_state, 'missing')
  assert.equal(seenPayloads[0].payload.status, undefined)

  // AbortSignal rejects with AbortError.
  const ac = new AbortController()
  ac.abort()
  await assert.rejects(() => goodPort.probeServer('ssh-a', ac.signal), (err) => err.name === 'AbortError')
})

test('CLIENT-06 all six pages render cleanly in live mode without demo data bleed', async () => {
  const { pages } = await compileTestModule(`
    import * as React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import { createIdleState } from './src/contracts/workbench.ts'
    import { createDshLiveDataPort } from './src/adapters/dsh/live-data.ts'
    import { OverviewPage } from './src/ui/pages/OverviewPage.tsx'
    import { PatrolPage } from './src/ui/pages/PatrolPage.tsx'
    import { LogsPage } from './src/ui/pages/LogsPage.tsx'
    import { DiagnosisPage } from './src/ui/pages/DiagnosisPage.tsx'
    import { ServerDetailPage } from './src/ui/pages/ServerDetailPage.tsx'
    import { SettingsPage } from './src/ui/pages/SettingsPage.tsx'

    const port = createDshLiveDataPort(() => undefined)
    const servers = [
      { id: 'live-a', label: 'Node A', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    ]
    const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
    const serversState = { phase: 'success', data: { servers, host: hostInfo }, error: null, updatedAt: '2026-12-31T06:00:00Z' }
    const noop = () => {}

    export const pages = {
      overview: renderToStaticMarkup(<OverviewPage dataMode="live" serversState={serversState} observations={{}} timezone="cst" onRefresh={noop} onNewPatrol={noop} onOpenDetail={noop} onOpenLogs={noop} />),
      patrol: renderToStaticMarkup(<PatrolPage port={port} servers={servers} timezone="cst" selection={new Set()} onSelectionChange={noop} kind="access" onKindChange={noop} since="30m" onSinceChange={noop} limit={50} onLimitChange={noop} concurrency={2} onConcurrencyChange={noop} run={null} onRunChange={noop} abortRef={{ current: null }} runIdRef={{ current: 0 }} onRecordObservation={noop} onOpenPatrolResult={noop} />),
      logs: renderToStaticMarkup(<LogsPage port={port} servers={servers} serverId="live-a" onChangeServer={noop} logsIntent={null} onConsumeLogsIntent={noop} activeLogSnapshot={null} timezone="cst" previousPage={null} onBack={noop} onOpenDetail={noop} onOpenDiagnosis={noop} onOpenScopeDrawer={noop} onSnapshotChange={noop} onRecordObservation={noop} />),
      diagnosis: renderToStaticMarkup(<DiagnosisPage port={port} servers={servers} serverId="live-a" onChangeServer={noop} timezone="cst" onOpenDetail={noop} onOpenLogs={noop} onRecordObservation={noop} />),
      detail: renderToStaticMarkup(<ServerDetailPage port={port} servers={servers} serverId="live-a" onChangeServer={noop} activeTab="metrics" onChangeTab={noop} timezone="cst" onBackOverview={noop} onOpenDiagnosis={noop} onOpenLogs={noop} onOpenSettings={noop} onRecordObservation={noop} />),
      settings: renderToStaticMarkup(<SettingsPage port={port} servers={servers} hostInfo={hostInfo} selectedId="live-a" onSelect={noop} onOpenDetail={noop} onOpenPrefsDrawer={noop} onRecordObservation={noop} />),
    }
  `)

  assert.match(pages.overview, /未检测/)
  assert.match(pages.overview, /live-a/)
  assert.match(pages.patrol, /多机巡检/)
  assert.match(pages.logs, /选择参数后发起只读日志查询/)
  assert.match(pages.diagnosis, /确定性结构化证据诊断/)
  assert.match(pages.detail, /服务器详情/)
  assert.match(pages.settings, /实时只读 \(\/fast-https RPC\)/)
  for (const html of Object.values(pages)) {
    assert.doesNotMatch(html, /只读演示|api\.demo\.test|FH-05C 演示快照/)
  }
})

test('CLIENT-07 aligns official V1.7.1 runtime.status fields and logs truncation cues', async () => {
  async function compileWithStateQueue(contents, stateQueue) {
    const result = await build({
      stdin: { contents, resolveDir: root, loader: 'tsx' },
      bundle: true,
      write: false,
      format: 'cjs',
      platform: 'node',
      jsx: 'automatic',
      external: ['react', 'react-dom/server', 'react/jsx-runtime'],
    })
    let cursor = 0
    const reactShim = {
      ...React,
      useState(initial) {
        if (cursor < stateQueue.length) {
          const val = stateQueue[cursor++]
          return [val !== undefined ? val : typeof initial === 'function' ? initial() : initial, () => {}]
        }
        return [typeof initial === 'function' ? initial() : initial, () => {}]
      },
      useEffect() {},
      useCallback(fn) {
        return fn
      },
      useMemo(fn) {
        return fn()
      },
      useRef(initial) {
        return { current: initial }
      },
    }
    const customRequire = (spec) => {
      if (spec === 'react') return reactShim
      return require(spec)
    }
    const mod = { exports: {} }
    const fn = new Function('require', 'module', 'exports', result.outputFiles[0].text)
    fn(customRequire, mod, mod.exports)
    return mod.exports
  }

  const idle = { phase: 'idle', data: null, error: null, updatedAt: null }
  const detailStates = {
    serverId: 'live-a',
    probe: { phase: 'success', data: { success: true, serverId: 'live-a', data: { cli_version: 'V1.7.1', server_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T07:00:00Z' }, error: null, updatedAt: '2026-12-31T07:00:00Z' },
    service: { phase: 'error', data: null, error: { code: 'COMMAND_NOT_ALLOWED', message: 'policy denied' }, updatedAt: '2026-12-31T07:00:00Z' },
    runtime: {
      phase: 'success',
      data: {
        success: true,
        serverId: 'live-a',
        data: {
          state: 'running',
          source: 'runtime',
          pid: 58,
          started_at: '2026-12-30T08:51:38Z',
          requests: { active: 2, total: 17 },
          connections: { accepted_total: 23, active: 3, closed_total: 20, rejected_total: 0 },
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T07:00:00Z',
      },
      error: null,
      updatedAt: '2026-12-31T07:00:00Z',
    },
    configTest: idle,
    sites: idle,
    certs: idle,
  }

  const detailMod = await compileWithStateQueue(`
    import * as React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import { createDshLiveDataPort } from './src/adapters/dsh/live-data.ts'
    import { ServerDetailPage } from './src/ui/pages/ServerDetailPage.tsx'
    const servers = [{ id: 'live-a', label: 'Node A', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } }]
    const noop = () => {}
    export const html = renderToStaticMarkup(
      <ServerDetailPage port={createDshLiveDataPort(() => undefined)} servers={servers} serverId="live-a" onChangeServer={noop} activeTab="metrics" onChangeTab={noop} timezone="cst" onBackOverview={noop} onOpenDiagnosis={noop} onOpenLogs={noop} onOpenSettings={noop} onRecordObservation={noop} />
    )
  `, [detailStates])

  assert.match(detailMod.html, /running/)
  assert.doesNotMatch(detailMod.html, /运行时快照[^<]*unknown/)
  assert.match(detailMod.html, /17/)
  assert.match(detailMod.html, /23/)
  assert.match(detailMod.html, /COMMAND_NOT_ALLOWED/)

  const truncatedSnapshot = {
    params: {
      server: 'live-a',
      action: 'access',
      since: '24h',
      limit: 200,
    },
    result: {
      success: true,
      serverId: 'live-a',
      data: {
        server: 'live-a',
        action: 'access',
        records: [{ time: '2026-12-31T07:00:00Z', status: 502, method: 'GET', path: '/a', host: 'svc.example' }],
        returned_count: 1,
        source_state: 'scanned',
        cli_version: 'unknown',
        time_range: null,
        range_complete: false,
        scan_truncated: false,
        output_truncated: false,
        limit_truncated: false,
        record_truncated: false,
        context_truncated: true,
        truncated: true,
        warnings: [],
      },
      error: null,
      untrusted: true,
      observedAt: '2026-12-31T07:00:00Z',
    },
  }

  const logsMod = await compileWithStateQueue(`
    import * as React from 'react'
    import { renderToStaticMarkup } from 'react-dom/server'
    import { createDshLiveDataPort } from './src/adapters/dsh/live-data.ts'
    import { LogsPage } from './src/ui/pages/LogsPage.tsx'
    const servers = [{ id: 'live-a', label: 'Node A', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } }]
    const noop = () => {}
    export const html = renderToStaticMarkup(
      <LogsPage port={createDshLiveDataPort(() => undefined)} servers={servers} serverId="live-a" onChangeServer={noop} logsIntent={null} onConsumeLogsIntent={noop} activeLogSnapshot={null} timezone="cst" previousPage={null} onBack={noop} onOpenDetail={noop} onOpenDiagnosis={noop} onOpenScopeDrawer={noop} onSnapshotChange={noop} onRecordObservation={noop} />
    )
  `, ['access', '24h', 200, '', '', 'success', truncatedSnapshot])

  assert.match(logsMod.html, /当前返回样本已被截断/)
  assert.match(logsMod.html, /context_truncated: true/)
  assert.doesNotMatch(logsMod.html, /CLI unknown/)

  // Ensure DiagnosisPage reads official V1.7.1 `state` and `requests?.total`.
  const diagSource = readFileSync(join(root, 'src/ui/pages/DiagnosisPage.tsx'), 'utf8')
  assert.match(diagSource, /res\.data\.state/)
  assert.match(diagSource, /res\.data\.requests\?\.total/)
})

/**
 * Lightweight tree-keyed React function-component harness (zero extra deps)
 * supporting `useState`, `useEffect` + cleanup, `useCallback`, `useMemo`, `useRef`
 * so tests can mount real components, trigger clicks/changes, unmount, and remount.
 */
async function createInteractiveHarness(entryContents) {
  let activeInstance = null
  const instances = new Map()
  let pendingEffects = []
  let mountedPaths = new Set()
  let dirty = false
  let rootFactory = null
  let lastTree = null

  function depsChanged(prev, next) {
    if (!prev || !next) return true
    if (prev.length !== next.length) return true
    for (let i = 0; i < prev.length; i++) {
      if (!Object.is(prev[i], next[i])) return true
    }
    return false
  }

  function getInstance(path, type) {
    let inst = instances.get(path)
    if (!inst || inst.type !== type) {
      if (inst) {
        for (const eff of inst.effects) {
          if (eff && typeof eff.cleanup === 'function') eff.cleanup()
        }
      }
      inst = { type, hooks: [], effects: [] }
      instances.set(path, inst)
    }
    inst.hookIndex = 0
    return inst
  }

  function createReactShim() {
    return {
      ...React,
      useState(initial) {
        const inst = activeInstance
        const idx = inst.hookIndex++
        if (!(idx in inst.hooks)) {
          inst.hooks[idx] = typeof initial === 'function' ? initial() : initial
        }
        const setState = (next) => {
          const prev = inst.hooks[idx]
          const value = typeof next === 'function' ? next(prev) : next
          if (!Object.is(prev, value)) {
            inst.hooks[idx] = value
            dirty = true
          }
        }
        return [inst.hooks[idx], setState]
      },
      useRef(initial) {
        const inst = activeInstance
        const idx = inst.hookIndex++
        if (!(idx in inst.hooks)) inst.hooks[idx] = { current: initial }
        return inst.hooks[idx]
      },
      useCallback(fn, deps) {
        const inst = activeInstance
        const idx = inst.hookIndex++
        const prev = inst.hooks[idx]
        if (!prev || depsChanged(prev.deps, deps)) {
          inst.hooks[idx] = { fn, deps }
        }
        return inst.hooks[idx].fn
      },
      useMemo(fn, deps) {
        const inst = activeInstance
        const idx = inst.hookIndex++
        const prev = inst.hooks[idx]
        if (!prev || depsChanged(prev.deps, deps)) {
          inst.hooks[idx] = { value: fn(), deps }
        }
        return inst.hooks[idx].value
      },
      useEffect(fn, deps) {
        const inst = activeInstance
        const idx = inst.hookIndex++
        const prev = inst.effects[idx]
        if (!prev || depsChanged(prev.deps, deps)) {
          pendingEffects.push({ inst, idx, fn, deps, prevCleanup: prev?.cleanup })
        }
      },
    }
  }

  const reactShim = createReactShim()
  const result = await build({
    stdin: { contents: entryContents, resolveDir: root, loader: 'tsx' },
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
    jsx: 'automatic',
    external: ['react', 'react-dom/server', 'react/jsx-runtime'],
  })

  const customRequire = (spec) => {
    if (spec === 'react') return reactShim
    if (spec === 'react/jsx-runtime') {
      return {
        ...JsxRuntime,
        jsx: (type, props, key) => JsxRuntime.jsx(type, props, key),
        jsxs: (type, props, key) => JsxRuntime.jsxs(type, props, key),
      }
    }
    return require(spec)
  }

  const mod = { exports: {} }
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(customRequire, mod, mod.exports)

  function renderNode(node, path, nextMounted) {
    if (node === null || node === undefined || typeof node === 'boolean') return null
    if (typeof node === 'string' || typeof node === 'number') return String(node)
    if (Array.isArray(node)) {
      return node.map((child, i) => renderNode(child, `${path}[${i}]`, nextMounted))
    }
    if (typeof node !== 'object' || !node.$$typeof) return null
    if (node.type === React.Fragment) {
      return renderNode(node.props?.children, `${path}.F`, nextMounted)
    }
    if (typeof node.type === 'function' || (typeof node.type === 'object' && node.type !== null && node.type.$$typeof === Symbol.for('react.forward_ref'))) {
      const renderFn = typeof node.type === 'function' ? node.type : node.type.render
      const key = node.key != null ? String(node.key) : renderFn.name || 'Anon'
      const compPath = `${path}/${key}`
      nextMounted.add(compPath)
      const inst = getInstance(compPath, renderFn)
      const prevActive = activeInstance
      activeInstance = inst
      let output
      try {
        output = typeof node.type === 'function'
          ? node.type(node.props || {})
          : node.type.render(node.props || {}, node.props?.ref ?? null)
      } finally {
        activeInstance = prevActive
      }
      return renderNode(output, compPath, nextMounted)
    }
    return {
      type: node.type,
      props: node.props || {},
      children: renderNode(node.props?.children, `${path}.${String(node.type)}`, nextMounted),
    }
  }

  async function flush(ticks = 6) {
    for (let i = 0; i < ticks; i++) {
      dirty = false
      pendingEffects = []
      const nextMounted = new Set()
      lastTree = renderNode(rootFactory(), 'root', nextMounted)

      for (const oldPath of [...mountedPaths]) {
        if (!nextMounted.has(oldPath)) {
          const inst = instances.get(oldPath)
          if (inst) {
            for (const eff of inst.effects) {
              if (eff && typeof eff.cleanup === 'function') eff.cleanup()
            }
          }
          instances.delete(oldPath)
        }
      }
      mountedPaths = nextMounted

      const toRun = pendingEffects
      pendingEffects = []
      for (const item of toRun) {
        if (typeof item.prevCleanup === 'function') item.prevCleanup()
        const cleanup = item.fn()
        item.inst.effects[item.idx] = { deps: item.deps, cleanup }
      }

      await new Promise((r) => setImmediate(r))
      if (!dirty && pendingEffects.length === 0) break
    }
    return lastTree
  }

  function collectText(node) {
    if (node == null) return ''
    if (typeof node === 'string') return node
    if (Array.isArray(node)) return node.map(collectText).join('')
    return collectText(node.children)
  }

  function findAll(node, pred, acc = []) {
    if (!node || typeof node === 'string') return acc
    if (Array.isArray(node)) {
      for (const child of node) findAll(child, pred, acc)
      return acc
    }
    if (pred(node)) acc.push(node)
    findAll(node.children, pred, acc)
    return acc
  }

  return {
    exports: mod.exports,
    async mount(factory) {
      rootFactory = factory
      await flush()
    },
    async flush() {
      await flush()
    },
    text() {
      return collectText(lastTree)
    },
    findButton(label) {
      const btn = findAll(lastTree, (n) => n.type === 'button' && collectText(n).includes(label) && !n.props.disabled)[0]
      assert.ok(btn, `Button "${label}" not found in tree`)
      return btn
    },
    findAllButtons(label) {
      return findAll(lastTree, (n) => n.type === 'button' && collectText(n).includes(label))
    },
    findCheckboxes() {
      return findAll(lastTree, (n) => n.type === 'input' && n.props.type === 'checkbox')
    },
    findByAria(label) {
      return findAll(lastTree, (n) => n.props?.['aria-label'] === label)[0]
    },
    findForm() {
      const form = findAll(lastTree, (n) => n.type === 'form')[0]
      assert.ok(form, 'Form element not found in tree')
      return form
    },
    async click(node) {
      assert.ok(node?.props?.onClick, 'Target element has no onClick')
      node.props.onClick({ stopPropagation() {}, preventDefault() {} })
      await flush()
    },
    async setChecked(node, checked) {
      assert.ok(node?.props?.onChange, 'Target checkbox has no onChange')
      node.props.onChange({ target: { checked } })
      await flush()
    },
    async setValue(node, value) {
      assert.ok(node?.props?.onChange, 'Target control has no onChange')
      node.props.onChange({ target: { value } })
      await flush()
    },
    async submitForm(node) {
      assert.ok(node?.props?.onSubmit, 'Target form has no onSubmit')
      node.props.onSubmit({ preventDefault() {} })
      await flush()
    },
  }
}

test('CLIENT-08 unknown + 0 records never renders as empty and counts as restricted/unknown', async () => {
  const servers = [
    { id: 's-unk', label: 'Unknown Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: hostInfo } },
    async queryLogs(params) {
      return {
        success: true,
        serverId: params.server,
        data: {
          server: params.server,
          action: params.action,
          records: [],
          returned_count: 0,
          source_state: 'unknown',
          range_complete: false,
          scan_truncated: false,
          output_truncated: false,
          limit_truncated: false,
          record_truncated: false,
          context_truncated: false,
          truncated: false,
          warnings: [],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T08:00:00Z',
      }
    },
    async probeServer() { throw new Error('unused') },
    async getServiceStatus() { throw new Error('unused') },
    async getRuntimeStatus() { throw new Error('unused') },
    async getConfigTest() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async getSiteList() { throw new Error('unused') },
    async getCertList() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`
    export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'
  `)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))

  // Patrol unknown + 0 records
  await h.click(h.findButton('多机巡检'))
  await h.setChecked(h.findByAria('s-unk'), true)
  await h.click(h.findButton('开始巡检'))
  const patrolText = h.text()
  assert.doesNotMatch(patrolText, /正常 \/ 无匹配/)
  assert.match(patrolText, /查询成功（含无匹配） 0/)
  assert.match(patrolText, /异常 \/ 缺失 \/ 受限 \/ 未知 1/)
  assert.match(patrolText, /状态未知/)

  // Overview counts unknown as issue/restricted (not ok)
  await h.click(h.findButton('服务器总览'))
  const ovText = h.text()
  assert.match(ovText, /查询成功 0/)
  assert.match(ovText, /异常 \/ 受限 1/)
  assert.match(ovText, /状态未知/)

  // Reuse patrol snapshot in LogsPage — must render unknown, NEVER empty
  await h.click(h.findButton('多机巡检'))
  await h.click(h.findButton('查看结果'))
  const logsText = h.text()
  assert.match(logsText, /日志源状态未知（unknown）/)
  assert.match(logsText, /source_state: unknown/)
  assert.doesNotMatch(logsText, /扫描范围内无匹配记录（empty）/)
})

test('CLIENT-09 detail & diagnosis aggregate all-fail, partial, cancel, and config/failure separation', async () => {
  const servers = [
    { id: 's-fail', label: 'Fail Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    { id: 's-part', label: 'Partial Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
  const failRes = (id, code, message = code) => ({
    success: false,
    serverId: id,
    data: null,
    error: { code, message },
    untrusted: true,
    observedAt: '2026-12-31T08:00:00Z',
  })
  const okRes = (id, data) => ({
    success: true,
    serverId: id,
    data,
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:00:00Z',
  })
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: hostInfo } },
    async probeServer(id) { return id === 's-fail' ? failRes(id, 'CONNECTION_FAILED') : okRes(id, { cli_version: 'V1.7.1', server_version: 'V1.7.1' }) },
    async getServiceStatus(id) { return failRes(id, 'COMMAND_NOT_ALLOWED', 'policy denied') },
    async getRuntimeStatus(id) { return id === 's-fail' ? failRes(id, 'CONNECTION_FAILED') : okRes(id, { state: 'running', pid: 10 }) },
    async getConfigTest(id) { return failRes(id, 'CONNECTION_FAILED', 'ssh broken') },
    async getSiteList(id) { return id === 's-fail' ? failRes(id, 'CONNECTION_FAILED') : okRes(id, { sites: [] }) },
    async getCertList(id) { return id === 's-fail' ? failRes(id, 'CONNECTION_FAILED') : okRes(id, { certificates: [] }) },
    async queryLogs(p) { return failRes(p.server, 'CONNECTION_FAILED', 'transport lost') },
    async getConfigShow(id) { return failRes(id, 'CONNECTION_FAILED') },
    async checkCert(id) { return failRes(id, 'CONNECTION_FAILED') },
  }

  const h = await createInteractiveHarness(`
    export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'
  `)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))

  // Detail all-fail on s-fail
  await h.click(h.findAllButtons('详情')[0])
  assert.match(h.text(), /无法执行配置校验/)
  assert.doesNotMatch(h.text(), /配置实际校验未通过/)
  await h.click(h.findButton('返回总览'))
  assert.match(h.text(), /查询失败/)

  // Detail partial on s-part
  await h.click(h.findAllButtons('详情')[1])
  await h.click(h.findButton('返回总览'))
  assert.match(h.text(), /部分完成/)

  // Diagnosis on s-fail: CONNECTION_FAILED must NOT appear under 权限或执行策略拒绝
  await h.click(h.findAllButtons('详情')[0])
  await h.click(h.findButton('故障诊断'))
  await h.click(h.findButton('开始诊断'))
  const diagText = h.text()
  assert.match(diagText, /查询失败（通信 \/ 执行异常）/)
  assert.match(diagText, /无法执行/)
  // Only serviceStatus (COMMAND_NOT_ALLOWED) is in denials -> count 1, NOT 5
  assert.match(diagText, /权限 \/ 策略拒绝1项/)
  await h.click(h.findButton('服务器总览'))
  assert.match(h.text(), /查询失败/)
})

test('CLIENT-10 diagnosis avoids fake 0 502s, keeps truncations/warnings, and guards redacted/unconfirmed hosts', async () => {
  const servers = [
    { id: 's-diag', label: 'Diag Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
  let accessMode = 'ok'
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: hostInfo } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T08:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running', pid: 1 }, error: null, untrusted: true, observedAt: '2026-12-31T08:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true }, error: null, untrusted: true, observedAt: '2026-12-31T08:00:00Z' } },
    async queryLogs(p) {
      if (p.action === 'access' && accessMode === 'denied') {
        return { success: false, serverId: p.server, data: null, error: { code: 'PERMISSION_DENIED', message: 'no read' }, untrusted: true, observedAt: '2026-12-31T08:00:00Z' }
      }
      if (p.action === 'access') {
        return {
          success: true,
          serverId: p.server,
          data: {
            server: p.server,
            action: 'access',
            records: [
              { time: '2026-12-31T07:00:00Z', status: 502, method: 'GET', path: '/a', host: '[redacted-ip]' },
              { time: '2026-12-31T07:00:00Z', status: 502, method: 'GET', path: '/b', host: 'app.example.test' },
            ],
            returned_count: 2,
            source_state: 'scanned',
            range_complete: true,
            scan_truncated: true,
            output_truncated: false,
            limit_truncated: false,
            record_truncated: true,
            context_truncated: false,
            truncated: true,
            warnings: ['SYNTH_WARNING_MARKER'],
          },
          error: null,
          untrusted: true,
          observedAt: '2026-12-31T08:00:00Z',
        }
      }
      return {
        success: true,
        serverId: p.server,
        data: {
          server: p.server,
          action: 'error',
          records: [
            { time: '2026-12-31T07:00:00Z', level: 'error', message: 'upstream err 1', host: '[redacted-ip]' },
            { time: '2026-12-31T07:10:00Z', level: 'error', message: 'upstream err 2', host: 'app.example.test' },
          ],
          returned_count: 2,
          source_state: 'scanned',
          range_complete: true,
          scan_truncated: false,
          output_truncated: false,
          limit_truncated: false,
          record_truncated: false,
          context_truncated: false,
          truncated: false,
          warnings: [],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T08:00:00Z',
      }
    },
    async probeServer() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async getSiteList() { throw new Error('unused') },
    async getCertList() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`
    export { DiagnosisPage } from './src/ui/pages/DiagnosisPage.tsx'
  `)
  await h.mount(() =>
    React.createElement(h.exports.DiagnosisPage, {
      port,
      servers,
      serverId: 's-diag',
      onChangeServer() {},
      timezone: 'cst',
      onOpenDetail() {},
      onOpenLogs() {},
      onRecordObservation() {},
    }),
  )

  // Case 1: uncheck accessLogs -> 502 must be 未查询, NOT 0 条
  await h.setChecked(h.findCheckboxes()[3], false)
  await h.click(h.findButton('开始诊断'))
  assert.match(h.text(), /502 请求 \(样本\)未查询/)
  assert.doesNotMatch(h.text(), /502 请求 \(样本\)0条/)

  // Case 2: re-check accessLogs with scan_truncated + record_truncated + warning + redacted/distant host
  await h.setChecked(h.findCheckboxes()[3], true)
  await h.click(h.findButton('开始诊断'))
  let t = h.text()
  assert.match(t, /扫描上限 scan_truncated/)
  assert.match(t, /单行截断 record_truncated/)
  assert.match(t, /SYNTH_WARNING_MARKER/)
  assert.match(t, /日志时间覆盖不完整/)
  assert.match(t, /脱敏或缺失，不能作为真实域名关联依据/)
  await h.click(h.findButton('/b'))
  t = h.text()
  assert.match(t, /可能存在同域线索/)
  assert.match(t, /未确认时间接近/)

  // Case 3: accessLogs denied -> 502 shows 权限/策略拒绝, NOT 0 条; coverage NOT 完整
  accessMode = 'denied'
  await h.click(h.findButton('开始诊断'))
  t = h.text()
  assert.match(t, /权限\/策略拒绝/)
  assert.doesNotMatch(t, /502 请求 \(样本\)0条/)
  assert.doesNotMatch(t, /日志时间覆盖完整/)
})

test('CLIENT-11 patrol snapshot reuse triggers zero extra RPC on view, drawer, theme toggle, and return', async () => {
  const servers = [
    { id: 'p-ok', label: 'OK Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    { id: 'p-deny', label: 'Deny Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
  let queryCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: hostInfo } },
    async queryLogs(params) {
      queryCalls++
      if (params.server === 'p-deny') {
        return { success: false, serverId: params.server, data: null, error: { code: 'PERMISSION_DENIED', message: 'denied by uid' }, untrusted: true, observedAt: '2026-12-31T08:00:00Z' }
      }
      return {
        success: true,
        serverId: params.server,
        data: {
          server: params.server,
          action: params.action,
          records: [{ time: '2026-12-31T07:50:00Z', status: 502, method: 'GET', path: '/snap', host: 'snap.example' }],
          returned_count: 1,
          source_state: 'scanned',
          range_complete: true,
          scan_truncated: false,
          output_truncated: false,
          limit_truncated: false,
          record_truncated: false,
          context_truncated: false,
          truncated: false,
          warnings: [],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T08:00:00Z',
      }
    },
    async probeServer() { throw new Error('unused') },
    async getServiceStatus() { throw new Error('unused') },
    async getRuntimeStatus() { throw new Error('unused') },
    async getConfigTest() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async getSiteList() { throw new Error('unused') },
    async getCertList() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`
    export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'
  `)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))

  await h.click(h.findButton('多机巡检'))
  await h.setChecked(h.findByAria('p-ok'), true)
  await h.setChecked(h.findByAria('p-deny'), true)
  await h.click(h.findButton('开始巡检'))
  assert.equal(queryCalls, 2)

  // View OK snapshot -> open scope drawer -> close -> toggle theme -> return to patrol
  await h.click(h.findAllButtons('查看结果')[0])
  assert.match(h.text(), /\/snap/)
  await h.click(h.findAllButtons('查询范围')[0])
  assert.match(h.text(), /scanned/)
  await h.click(h.findByAria('关闭'))
  await h.click(h.findByAria('切换至深色主题'))
  await h.click(h.findButton('返回多机巡检'))
  assert.match(h.text(), /巡检完成/)
  assert.equal(queryCalls, 2)

  // View DENIED snapshot -> must NOT auto-retry
  await h.click(h.findAllButtons('查看结果')[1])
  assert.match(h.text(), /PERMISSION_DENIED/)
  assert.equal(queryCalls, 2)

  // Only explicit retry sends a new RPC
  await h.click(h.findButton('重新查询'))
  assert.equal(queryCalls, 3)
})

test('CLIENT-12 one-shot LogsNavIntent is never re-consumed after leaving and returning to LogsPage', async () => {
  const servers = [
    { id: 'n-1', label: 'Node 1', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
  let queryCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: hostInfo } },
    async queryLogs(params) {
      queryCalls++
      return {
        success: true,
        serverId: params.server,
        data: {
          server: params.server,
          action: params.action,
          records: [{ time: '2026-12-31T07:50:00Z', status: 200, method: 'GET', path: '/once', host: 'once.example' }],
          returned_count: 1,
          source_state: 'scanned',
          range_complete: true,
          scan_truncated: false,
          output_truncated: false,
          limit_truncated: false,
          record_truncated: false,
          context_truncated: false,
          truncated: false,
          warnings: [],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T08:00:00Z',
      }
    },
    async probeServer() { throw new Error('unused') },
    async getServiceStatus() { throw new Error('unused') },
    async getRuntimeStatus() { throw new Error('unused') },
    async getConfigTest() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async getSiteList() { throw new Error('unused') },
    async getCertList() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`
    export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'
  `)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))

  // Click table row action "日志" (creates one-shot query intent)
  await h.click(h.findAllButtons('日志').find((b) => b.props.className?.includes('link')))
  assert.equal(queryCalls, 1)
  assert.match(h.text(), /\/once/)

  // Switch away to Overview and return via top nav to LogsPage
  await h.click(h.findButton('服务器总览'))
  await h.click(h.findAllButtons('日志中心').find((b) => b.props.className?.includes('nav')))
  assert.equal(queryCalls, 1)
  assert.match(h.text(), /\/once/)
})

test('CLIENT-13 createDshLiveDataPort rejects missing/mismatched server_id, data.server, data.action, and records', async () => {
  const { createDshLiveDataPort } = await compileTestModule(`
    export { createDshLiveDataPort } from './src/adapters/dsh/live-data.ts'
  `)

  const cases = [
    { name: 'missing server_id', value: { success: true, data: { cli_version: 'V1.7.1' }, untrusted: true }, op: 'probe' },
    { name: 'empty server_id', value: { success: true, server_id: '', data: { cli_version: 'V1.7.1' }, untrusted: true }, op: 'probe' },
    { name: 'mismatched server_id', value: { success: true, server_id: 'other', data: { cli_version: 'V1.7.1' }, untrusted: true }, op: 'probe' },
    { name: 'missing data.server', value: { success: true, server_id: 's1', data: { action: 'access', records: [] }, untrusted: true }, op: 'logs' },
    { name: 'mismatched data.server', value: { success: true, server_id: 's1', data: { server: 's2', action: 'access', records: [] }, untrusted: true }, op: 'logs' },
    { name: 'missing data.action', value: { success: true, server_id: 's1', data: { server: 's1', records: [] }, untrusted: true }, op: 'logs' },
    { name: 'mismatched data.action', value: { success: true, server_id: 's1', data: { server: 's1', action: 'error', records: [] }, untrusted: true }, op: 'logs' },
    { name: 'non-array records', value: { success: true, server_id: 's1', data: { server: 's1', action: 'access', records: null }, untrusted: true }, op: 'logs' },
  ]

  for (const tc of cases) {
    const port = createDshLiveDataPort(() => ({
      rpc: {
        async call() {
          return { ok: true, value: tc.value }
        },
      },
    }))
    const res =
      tc.op === 'probe'
        ? await port.probeServer('s1')
        : await port.queryLogs({ server: 's1', action: 'access', since: '30m', limit: 20 })
    assert.equal(res.success, false, `${tc.name} must fail`)
    assert.equal(res.data, null, `${tc.name} must clear data`)
    assert.equal(res.error?.code, 'INVALID_ARGUMENT', `${tc.name} must report INVALID_ARGUMENT`)
  }
})

test('CLIENT-14 distinguishes scanned+0 truncated/anomalous from empty, unknown, and scanned non-empty truncated', async () => {
  const hostInfo = { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 }
  const makeServer = (id, label) => ({
    id,
    label,
    mode: 'ssh',
    operations: 'read-only',
    permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false },
  })
  const servers = [
    makeServer('s-trunc-0', 'Scanned 0 Truncated'),
    makeServer('s-anom-0', 'Scanned 0 NoTrunc'),
    makeServer('s-empty-0', 'Empty 0'),
    makeServer('s-unk-0', 'Unknown 0'),
    makeServer('s-trunc-n', 'Scanned NonEmpty Truncated'),
  ]

  function makeLogResponse(params, overrides) {
    return {
      success: true,
      serverId: params.server,
      data: {
        server: params.server,
        action: params.action,
        records: [],
        returned_count: 0,
        source_state: 'scanned',
        range_complete: true,
        scan_truncated: false,
        output_truncated: false,
        limit_truncated: false,
        record_truncated: false,
        context_truncated: false,
        truncated: false,
        warnings: [],
        ...overrides,
      },
      error: null,
      untrusted: true,
      observedAt: '2026-12-31T09:00:00Z',
    }
  }

  let logCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: hostInfo } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running', pid: 42 }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async queryLogs(params) {
      logCalls++
      if (params.server === 's-trunc-0') {
        return makeLogResponse(params, {
          source_state: 'scanned',
          records: [],
          returned_count: 0,
          context_truncated: true,
          truncated: true,
        })
      }
      if (params.server === 's-anom-0') {
        return makeLogResponse(params, {
          source_state: 'scanned',
          records: [],
          returned_count: 0,
          context_truncated: false,
          truncated: false,
        })
      }
      if (params.server === 's-empty-0') {
        return makeLogResponse(params, {
          source_state: 'empty',
          records: [],
          returned_count: 0,
        })
      }
      if (params.server === 's-unk-0') {
        return makeLogResponse(params, {
          source_state: 'unknown',
          records: [],
          returned_count: 0,
          range_complete: false,
        })
      }
      return makeLogResponse(params, {
        source_state: 'scanned',
        records: [{ time: '2026-12-31T08:50:00Z', status: 502, method: 'GET', path: '/kept', host: 'app.example' }],
        returned_count: 1,
        context_truncated: true,
        truncated: true,
      })
    },
    async probeServer() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async getSiteList() { throw new Error('unused') },
    async getCertList() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`
    export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'
    export { DiagnosisPage } from './src/ui/pages/DiagnosisPage.tsx'
  `)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))

  // 1. Patrol all 5 targets together.
  await h.click(h.findButton('多机巡检'))
  for (const s of servers) {
    await h.setChecked(h.findByAria(s.id), true)
  }
  await h.click(h.findButton('开始巡检'))
  assert.equal(logCalls, 5)
  const patrolText = h.text()
  // Only s-empty-0 (empty) + s-trunc-n (non-empty scanned) belong in queryOk (2).
  // s-trunc-0 (restricted/truncated), s-anom-0 (restricted/anomalous), s-unk-0 (unknown) belong in issue (3).
  assert.match(patrolText, /查询成功（含无匹配） 2/)
  assert.match(patrolText, /异常 \/ 缺失 \/ 受限 \/ 未知 3/)
  assert.match(patrolText, /结果已截断/)
  assert.match(patrolText, /结果异常 \/ 证据不足/)
  assert.match(patrolText, /已扫描无匹配/)
  assert.match(patrolText, /状态未知/)
  assert.match(patrolText, /已取得日志/)

  // 2. Overview counts reflect restricted items under 异常 / 受限 (not 查询成功).
  await h.click(h.findButton('服务器总览'))
  const ovText = h.text()
  assert.match(ovText, /查询成功 2/)
  assert.match(ovText, /异常 \/ 受限 3/)
  assert.match(ovText, /结果受限/)

  // 3. Reusing each patrol snapshot in LogsPage yields exact semantics with 0 extra RPC.
  await h.click(h.findButton('多机巡检'))
  await h.click(h.findAllButtons('查看结果')[0]) // s-trunc-0
  let logsText = h.text()
  assert.match(logsText, /结果已截断，当前没有可展示的记录/)
  assert.match(logsText, /不能据此判断原始匹配数量为零/)
  assert.doesNotMatch(logsText, /已扫描无匹配|扫描范围内无匹配记录|当前条件无匹配/)
  assert.equal(logCalls, 5)

  await h.click(h.findButton('返回多机巡检'))
  await h.click(h.findAllButtons('查看结果')[1]) // s-anom-0
  logsText = h.text()
  assert.match(logsText, /日志结果状态异常或证据不足（scanned · 0 条）/)
  assert.doesNotMatch(logsText, /扫描范围内无匹配记录（empty）/)
  assert.equal(logCalls, 5)

  await h.click(h.findButton('返回多机巡检'))
  await h.click(h.findAllButtons('查看结果')[2]) // s-empty-0
  logsText = h.text()
  assert.match(logsText, /扫描范围内无匹配记录（empty）/)
  assert.equal(logCalls, 5)

  await h.click(h.findButton('返回多机巡检'))
  await h.click(h.findAllButtons('查看结果')[3]) // s-unk-0
  logsText = h.text()
  assert.match(logsText, /日志源状态未知（unknown）/)
  assert.doesNotMatch(logsText, /扫描范围内无匹配记录（empty）/)
  assert.equal(logCalls, 5)

  await h.click(h.findButton('返回多机巡检'))
  await h.click(h.findAllButtons('查看结果')[4]) // s-trunc-n
  logsText = h.text()
  assert.match(logsText, /\/kept/)
  assert.match(logsText, /当前返回样本已被截断/)
  assert.equal(logCalls, 5)

  // 4. DiagnosisPage 502 & coverage semantics for all 5 cases.
  const diagCases = [
    { id: 's-trunc-0', expect502: /502 请求 \(样本\)结果已截断/, forbid502Zero: true, expectCov: /日志时间覆盖不完整/ },
    { id: 's-anom-0', expect502: /502 请求 \(样本\)样本不足/, forbid502Zero: true, expectCov: /日志时间覆盖不完整/ },
    { id: 's-empty-0', expect502: /502 请求 \(样本\)0条/, forbid502Zero: false, expectCov: /日志时间覆盖完整/ },
    { id: 's-unk-0', expect502: /502 请求 \(样本\)状态未知/, forbid502Zero: true, expectCov: /日志时间覆盖不完整/ },
    { id: 's-trunc-n', expect502: /502 请求 \(样本\)1条/, forbid502Zero: true, expectCov: /日志时间覆盖不完整/ },
  ]
  for (const tc of diagCases) {
    const d = await createInteractiveHarness(`
      export { DiagnosisPage } from './src/ui/pages/DiagnosisPage.tsx'
    `)
    await d.mount(() =>
      React.createElement(d.exports.DiagnosisPage, {
        port,
        servers,
        serverId: tc.id,
        onChangeServer() {},
        timezone: 'cst',
        onOpenDetail() {},
        onOpenLogs() {},
        onRecordObservation() {},
      }),
    )
    await d.click(d.findButton('开始诊断'))
    const dt = d.text()
    assert.match(dt, tc.expect502, `${tc.id} 502 metric mismatch`)
    if (tc.forbid502Zero) {
      assert.doesNotMatch(dt, /502 请求 \(样本\)0条/, `${tc.id} must not display deterministic 0 条`)
    }
    assert.match(dt, tc.expectCov, `${tc.id} coverage mismatch`)
  }
})

test('CLIENT-15 site detail drawer fetches on demand, caches hits, and never prefetches rows', async () => {
  const servers = [{ id: 's-site', label: 'Site Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } }]
  let showCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer(id) { return { success: true, serverId: id, data: { cli_version: 'V1.7.1', server_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running', pid: 12 }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteList(id) {
      return {
        success: true,
        serverId: id,
        data: { sites: [{ name: 'web-a', server_name: 'a.example', listen: 443, enabled: true }, { name: 'web-b', server_name: 'b.example', listen: 80, enabled: true }] },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async getSiteShow(id, name) {
      showCalls++
      return {
        success: true,
        serverId: id,
        data: {
          name,
          merged: false,
          server: { listen: [443], server_name: 'a.example', tls: true, location: [{ url: '/api', type: 'proxy', proxy_pass: 'http://127.0.0.1:9000' }] },
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async getCertList(id) { return { success: true, serverId: id, data: { certificates: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigShow() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
    async queryLogs() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('详情'))
  await h.click(h.findButton('站点 (2)'))
  assert.equal(showCalls, 0, 'site/show must NOT prefetch when listing sites')

  await h.click(h.findAllButtons('查看详情')[0])
  assert.equal(showCalls, 1)
  assert.match(h.text(), /站点详情 · web-a/)
  assert.match(h.text(), /反向代理/)
  assert.match(h.text(), /http:\/\/127\.0\.0\.1:9000/)

  await h.click(h.findByAria('关闭'))
  await h.click(h.findAllButtons('查看详情')[0])
  assert.equal(showCalls, 1, 'reopening cached site drawer must reuse snapshot')
})

test('CLIENT-16 cert list computes states, handles empty state, and runs user-initiated cert/check', async () => {
  const servers = [{ id: 's-cert', label: 'Cert Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } }]
  let checkCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer(id) { return { success: true, serverId: id, data: { cli_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteList(id) { return { success: true, serverId: id, data: { sites: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteShow() { throw new Error('unused') },
    async getCertList(id) {
      return {
        success: true,
        serverId: id,
        data: {
          renew_before_days: 30,
          certificates: [
            { domain: 'exp.example', issuer: 'CA1', days_left: -3 },
            { domain: 'soon.example', issuer: 'CA2', days_left: 10 },
            { domain: 'ok.example', issuer: 'CA3', days_left: 90 },
            { domain: 'unk.example', issuer: 'CA4' },
          ],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async checkCert(id, domain) {
      checkCalls++
      return {
        success: true,
        serverId: id,
        data: { domain, passed: true, status: 'valid', days_left: 90, checks: { parse: { checked: true, ok: true } } },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async getConfigShow() { throw new Error('unused') },
    async queryLogs() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('详情'))
  await h.click(h.findButton('证书 (4)'))
  const t = h.text()
  assert.match(t, /已过期/)
  assert.match(t, /即将到期/)
  assert.match(t, /有效/)
  assert.match(t, /未知/)
  assert.equal(checkCalls, 0)

  const detailButtons = h.findAllButtons('详情')
  assert.equal(detailButtons.length, 4)
  await h.click(detailButtons[0])
  assert.match(h.text(), /证书详情 · exp\.example/)
  await h.click(h.findButton('检查此域名'))
  assert.equal(checkCalls, 1)
  assert.match(h.text(), /通过/)
})

test('CLIENT-17 config viewer supports tree collapse, search, sanitized JSON, and zero write actions', async () => {
  const servers = [{ id: 's-cfg', label: 'Cfg Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } }]
  let showCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer(id) { return { success: true, serverId: id, data: { cli_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true, warnings: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteList(id) { return { success: true, serverId: id, data: { sites: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteShow() { throw new Error('unused') },
    async getCertList(id) { return { success: true, serverId: id, data: { certificates: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigShow(id) {
      showCalls++
      return {
        success: true,
        serverId: id,
        data: {
          source: 'disk',
          projection_mode: 'sanitized-structured',
          redacted: true,
          config: { log_root: '/var/log/fast-https', waf: { mode: 'monitor' } },
          sites: [{ name: 'site-1' }],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async checkCert() { throw new Error('unused') },
    async queryLogs() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('配置'))
  assert.equal(showCalls, 0, 'config/show only triggers on explicit load')

  await h.click(h.findButton('加载配置'))
  assert.equal(showCalls, 1)
  assert.match(h.text(), /sanitized-structured/)
  assert.match(h.text(), /log_root/)
  assert.doesNotMatch(h.text(), /保存配置|应用配置|重新加载服务/)

  await h.click(h.findButton('脱敏 JSON'))
  assert.match(h.text(), /"mode": "monitor"/)
  assert.equal(showCalls, 1)
})

test('CLIENT-18 logs charts support class filtering with zero extra RPC and guard <2 timestamp trends', async () => {
  const mkData = (records, extra = {}) => ({
    server: 's-log',
    action: 'access',
    records,
    returned_count: records.length,
    source_state: 'scanned',
    range_complete: false,
    scan_truncated: false,
    output_truncated: false,
    limit_truncated: false,
    record_truncated: false,
    context_truncated: false,
    truncated: false,
    warnings: [],
    ...extra,
  })
  const h = await createInteractiveHarness(`export { LogsCharts } from './src/ui/components/LogsCharts.tsx'`)

  let pickedStatus = ''
  await h.mount(() =>
    React.createElement(h.exports.LogsCharts, {
      data: mkData([{ time: '2026-12-31T08:00:00Z', status: 200 }]),
      timezone: 'cst',
      localStatus: pickedStatus,
      onSelectLocalStatus: (v) => { pickedStatus = v },
      selectedErrorType: '',
      onSelectErrorType: () => {},
      selectedLevel: '',
      onSelectLevel: () => {},
      selectedBucket: null,
      onSelectBucket: () => {},
    }),
  )
  assert.match(h.text(), /有效时间戳样本不足/)

  await h.mount(() =>
    React.createElement(h.exports.LogsCharts, {
      data: mkData([
        { time: '2026-12-31T08:00:00Z', status: 200 },
        { time: '2026-12-31T08:05:00Z', status: 404 },
        { time: '2026-12-31T08:10:00Z', status: 502 },
      ]),
      timezone: 'cst',
      localStatus: pickedStatus,
      onSelectLocalStatus: (v) => { pickedStatus = v },
      selectedErrorType: '',
      onSelectErrorType: () => {},
      selectedLevel: '',
      onSelectLevel: () => {},
      selectedBucket: null,
      onSelectBucket: () => {},
    }),
  )
  assert.match(h.text(), /仅覆盖当前返回样本/)
  await h.click(h.findButton('5xx'))
  assert.equal(pickedStatus, '5xx')
})

test('CLIENT-19 missing runtime metrics display 未获取 (never 0) and diagnosis persists across navigation', async () => {
  const servers = [{ id: 's-m', label: 'Metric Node', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } }]
  let diagCalls = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer(id) { return { success: true, serverId: id, data: { cli_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getServiceStatus(id) { diagCalls++; return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteList(id) { return { success: true, serverId: id, data: { sites: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getCertList(id) { return { success: true, serverId: id, data: { certificates: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async queryLogs(p) { return { success: true, serverId: p.server, data: { server: p.server, action: p.action, records: [], returned_count: 0, source_state: 'empty', range_complete: true, scan_truncated: false, output_truncated: false, limit_truncated: false, record_truncated: false, context_truncated: false, truncated: false, warnings: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteShow() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('详情'))
  const detailText = h.text()
  assert.match(detailText, /运行时长未获取/)
  assert.match(detailText, /累计请求数未获取/)
  assert.match(detailText, /当前连接数未获取/)

  // Run diagnosis, leave page, return — bundle preserved with zero re-query.
  await h.click(h.findButton('故障诊断'))
  const before = diagCalls
  await h.click(h.findButton('开始诊断'))
  const afterRun = diagCalls
  assert.ok(afterRun > before)
  await h.click(h.findButton('服务器总览'))
  await h.click(h.findButton('故障诊断'))
  assert.equal(diagCalls, afterRun, 'returning to diagnosis must preserve saved bundle')
  assert.match(h.text(), /已确认事实/)
})

function createDeferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

test('CLIENT-20 cert/check abort clears loading, preserves cache, and blocks stale responses across all cancellation paths', async () => {
  const servers = [
    { id: 's-cert', label: 'Cert Node 1', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    { id: 's-cert-2', label: 'Cert Node 2', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const certCalls = []
  let responder = null

  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer(id) { return { success: true, serverId: id, data: { cli_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteList(id) { return { success: true, serverId: id, data: { sites: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteShow() { throw new Error('unused') },
    async getCertList(id) {
      return {
        success: true,
        serverId: id,
        data: {
          renew_before_days: 30,
          certificates: id === 's-cert'
            ? [
                { domain: 'exp.example', issuer: 'CA1', days_left: -3 },
                { domain: 'soon.example', issuer: 'CA2', days_left: 10 },
                { domain: 'ok.example', issuer: 'CA3', days_left: 90 },
              ]
            : [{ domain: 'other.example', issuer: 'CA4', days_left: 50 }],
        },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async checkCert(id, domain, signal) {
      const rec = { id, domain, signal }
      certCalls.push(rec)
      return responder(id, domain, signal, rec)
    },
    async getConfigShow() { throw new Error('unused') },
    async queryLogs() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('详情'))
  await h.click(h.findButton('证书 (3)'))

  // Scenario A: complete ok.example cache, then start exp.example (pending), close drawer, reopen, retry, late-resolve stale promise.
  responder = async (id, domain) => ({
    success: true,
    serverId: id,
    data: { domain, passed: true, status: 'cached-ok-v1', days_left: 90 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T09:00:00Z',
  })
  await h.click(h.findAllButtons('详情')[2])
  assert.match(h.text(), /证书详情 · ok\.example/)
  await h.click(h.findButton('检查此域名'))
  assert.match(h.text(), /cached-ok-v1/)
  await h.click(h.findByAria('关闭'))

  const dExp1 = createDeferred()
  responder = () => dExp1.promise
  await h.click(h.findAllButtons('详情')[0])
  assert.match(h.text(), /证书详情 · exp\.example/)
  await h.click(h.findButton('检查此域名'))
  const reqExp1 = certCalls[certCalls.length - 1]
  assert.equal(reqExp1.domain, 'exp.example')
  assert.equal(reqExp1.signal.aborted, false)

  // Close drawer while exp.example check is in flight
  await h.click(h.findByAria('关闭'))
  assert.equal(reqExp1.signal.aborted, true, 'closing cert drawer must abort in-flight check')

  // Reopen exp.example drawer: must NOT stay stuck in loading; button must be enabled and cancelled state shown
  await h.click(h.findAllButtons('详情')[0])
  assert.doesNotMatch(h.text(), /检查中\.\.\./, 'reopened cert drawer must not remain stuck in loading')
  const retryBtn = h.findAllButtons('检查此域名')[0]
  assert.ok(retryBtn && !retryBtn.props.disabled, 'check button must be re-enabled after abort')
  assert.match(h.text(), /已取消/)

  // Retry exp.example with a fresh request that succeeds
  responder = async (id, domain) => ({
    success: true,
    serverId: id,
    data: { domain, passed: true, status: 'fresh-exp-v2', days_left: 12 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T09:01:00Z',
  })
  await h.click(retryBtn)
  assert.match(h.text(), /fresh-exp-v2/)

  // Stale cancelled request resolves late with different data — must NOT overwrite fresh result
  dExp1.resolve({
    success: true,
    serverId: 's-cert',
    data: { domain: 'exp.example', passed: false, status: 'stale-exp-v1', days_left: -99 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:59:00Z',
  })
  await h.flush()
  assert.match(h.text(), /fresh-exp-v2/)
  assert.doesNotMatch(h.text(), /stale-exp-v1/)
  await h.click(h.findByAria('关闭'))

  // Valid cache for ok.example must still be preserved with zero extra RPC
  const callsBeforeOkReopen = certCalls.length
  await h.click(h.findAllButtons('详情')[2])
  assert.match(h.text(), /cached-ok-v1/)
  assert.equal(certCalls.length, callsBeforeOkReopen, 'closing drawer must preserve valid cert cache')
  await h.click(h.findByAria('关闭'))

  // Scenario B: start domain A (exp.example), then start domain B (soon.example) before A finishes
  const dExp2 = createDeferred()
  responder = () => dExp2.promise
  await h.click(h.findAllButtons('详情')[0])
  await h.click(h.findButton('检查此域名'))
  const reqExp2 = certCalls[certCalls.length - 1]
  await h.click(h.findByAria('关闭'))
  assert.equal(reqExp2.signal.aborted, true)

  // Now check B via manual input (soon.example) while keeping A's previous cancelled status isolated
  const dSoon1 = createDeferred()
  responder = () => dSoon1.promise
  await h.click(h.findAllButtons('详情')[1])
  await h.click(h.findButton('检查此域名'))
  const reqSoon1 = certCalls[certCalls.length - 1]
  assert.equal(reqSoon1.domain, 'soon.example')

  // Scenario C (drawer -> manual switch): while drawer check for soon.example is pending, submit manual check for manual.example
  const dManual1 = createDeferred()
  responder = () => dManual1.promise
  await h.setValue(h.findByAria('要检查证书的域名'), 'manual.example')
  await h.submitForm(h.findForm())
  const reqManual1 = certCalls[certCalls.length - 1]
  assert.equal(reqManual1.domain, 'manual.example')
  assert.equal(reqSoon1.signal.aborted, true, 'starting manual check must abort prior drawer check')

  // Reverse (manual -> drawer switch): start drawer check on soon.example while manual.example is pending
  responder = async (id, domain) => ({
    success: true,
    serverId: id,
    data: { domain, passed: true, status: 'soon-fresh-ok', days_left: 10 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T09:02:00Z',
  })
  await h.click(h.findButton('检查此域名'))
  assert.equal(reqManual1.signal.aborted, true, 'starting drawer check must abort prior manual check')
  assert.match(h.text(), /soon-fresh-ok/)
  await h.click(h.findByAria('关闭'))
  // Manual check input for manual.example must NOT remain stuck in loading
  assert.doesNotMatch(h.text(), /检查中\.\.\./, 'manual cert check must not remain stuck after aborted by drawer check')
  assert.match(h.text(), /已取消/)
  const manualSubmitBtn = h.findAllButtons('检查证书')[0]
  assert.ok(manualSubmitBtn && !manualSubmitBtn.props.disabled, 'manual submit button must be enabled again')

  // Late resolve of aborted manual/drawer requests must not overwrite anything
  dExp2.resolve({
    success: true,
    serverId: 's-cert',
    data: { domain: 'exp.example', passed: false, status: 'stale-exp-v2', days_left: -50 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:58:00Z',
  })
  dSoon1.resolve({
    success: true,
    serverId: 's-cert',
    data: { domain: 'soon.example', passed: false, status: 'stale-soon-v1', days_left: -1 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:58:00Z',
  })
  dManual1.resolve({
    success: true,
    serverId: 's-cert',
    data: { domain: 'manual.example', passed: false, status: 'stale-manual-v1', days_left: -1 },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:58:00Z',
  })
  await h.flush()
  assert.doesNotMatch(h.text(), /stale-manual-v1/)
  await h.click(h.findAllButtons('详情')[1])
  assert.match(h.text(), /soon-fresh-ok/)
  assert.doesNotMatch(h.text(), /stale-soon-v1/)
  await h.click(h.findByAria('关闭'))

  // Scenario D: switching server cancels in-flight cert check; returning clears loading and retains valid cache
  const dManualSwitch = createDeferred()
  responder = () => dManualSwitch.promise
  await h.setValue(h.findByAria('要检查证书的域名'), 'switch.example')
  await h.submitForm(h.findForm())
  const reqSwitch = certCalls[certCalls.length - 1]
  assert.equal(reqSwitch.domain, 'switch.example')
  assert.equal(reqSwitch.signal.aborted, false)

  await h.setValue(h.findByAria('目标服务器'), 's-cert-2')
  assert.equal(reqSwitch.signal.aborted, true, 'switching server must abort in-flight cert check')

  // Return to s-cert -> certs tab -> switch.example must not be stuck in loading, ok.example cache still intact
  const callsBeforeReturn = certCalls.length
  await h.setValue(h.findByAria('目标服务器'), 's-cert')
  await h.click(h.findButton('证书 (3)'))
  assert.equal(certCalls.length, callsBeforeReturn, 'must not auto-retry cancelled cert check')
  await h.setValue(h.findByAria('要检查证书的域名'), 'switch.example')
  assert.doesNotMatch(h.text(), /检查中\.\.\./, 'switch.example must not stay stuck in loading after server switch')
  assert.match(h.text(), /已取消/)
  assert.ok(!h.findAllButtons('检查证书')[0].props.disabled)

  await h.click(h.findAllButtons('详情')[2])
  assert.match(h.text(), /cached-ok-v1/)
})

test('CLIENT-21 site/show and config/show aborts clear loading, preserve valid cache, and block stale responses', async () => {
  const servers = [
    { id: 's-cfg-1', label: 'Node 1', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    { id: 's-cfg-2', label: 'Node 2', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const siteCalls = []
  const cfgCalls = []
  let siteResponder = null
  let cfgResponder = null

  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer(id) { return { success: true, serverId: id, data: { cli_version: 'V1.7.1' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getServiceStatus(id) { return { success: true, serverId: id, data: { status: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getRuntimeStatus(id) { return { success: true, serverId: id, data: { state: 'running' }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigTest(id) { return { success: true, serverId: id, data: { valid: true, warnings: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getSiteList(id) {
      return {
        success: true,
        serverId: id,
        data: { sites: [{ name: 'web-a', server_name: 'a.example', listen: 443, enabled: true }, { name: 'web-b', server_name: 'b.example', listen: 80, enabled: true }] },
        error: null,
        untrusted: true,
        observedAt: '2026-12-31T09:00:00Z',
      }
    },
    async getSiteShow(id, name, signal) {
      siteCalls.push({ id, name, signal })
      return siteResponder(id, name, signal)
    },
    async getCertList(id) { return { success: true, serverId: id, data: { certificates: [] }, error: null, untrusted: true, observedAt: '2026-12-31T09:00:00Z' } },
    async getConfigShow(id, signal) {
      cfgCalls.push({ id, signal })
      return cfgResponder(id, signal)
    },
    async checkCert() { throw new Error('unused') },
    async queryLogs() { throw new Error('unused') },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('详情'))

  // Site/show: cache web-b, start pending web-a, close drawer, reopen -> must NOT stay stuck loading, web-b cache stays intact
  await h.click(h.findButton('站点 (2)'))
  siteResponder = async (id, name) => ({
    success: true,
    serverId: id,
    data: { name, merged: false, server: { listen: [80], server_name: 'b-cached.example' } },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T09:00:00Z',
  })
  await h.click(h.findAllButtons('查看详情')[1])
  assert.match(h.text(), /b-cached\.example/)
  await h.click(h.findByAria('关闭'))

  const dSiteA = createDeferred()
  siteResponder = () => dSiteA.promise
  await h.click(h.findAllButtons('查看详情')[0])
  const reqSiteA = siteCalls[siteCalls.length - 1]
  await h.click(h.findByAria('关闭'))
  assert.equal(reqSiteA.signal.aborted, true, 'closing site drawer must abort in-flight request')

  // Opening web-b reuses cache with zero extra RPC
  const siteCallsBeforeB = siteCalls.length
  await h.click(h.findAllButtons('查看详情')[1])
  assert.equal(siteCalls.length, siteCallsBeforeB, 'web-b cache must remain intact')
  assert.match(h.text(), /b-cached\.example/)
  await h.click(h.findByAria('关闭'))

  // Reopening web-a must be cancelled (not loading) and retry must succeed without stale overwrite
  siteResponder = async (id, name) => ({
    success: true,
    serverId: id,
    data: { name, merged: false, server: { listen: [443], server_name: 'a-fresh.example' } },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T09:01:00Z',
  })
  await h.click(h.findAllButtons('查看详情')[0])
  assert.match(h.text(), /a-fresh\.example/)
  dSiteA.resolve({
    success: true,
    serverId: 's-cfg-1',
    data: { name: 'web-a', merged: false, server: { listen: [443], server_name: 'a-stale.example' } },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:59:00Z',
  })
  await h.flush()
  assert.match(h.text(), /a-fresh\.example/)
  assert.doesNotMatch(h.text(), /a-stale\.example/)
  await h.click(h.findByAria('关闭'))

  // Config/show: start loading on s-cfg-1, switch server to s-cfg-2, switch back -> must be cancelled, not loading
  await h.click(h.findButton('配置'))
  const dCfg1 = createDeferred()
  cfgResponder = () => dCfg1.promise
  await h.click(h.findButton('加载配置'))
  const reqCfg1 = cfgCalls[cfgCalls.length - 1]
  assert.equal(reqCfg1.id, 's-cfg-1')
  assert.equal(reqCfg1.signal.aborted, false)

  await h.setValue(h.findByAria('目标服务器'), 's-cfg-2')
  assert.equal(reqCfg1.signal.aborted, true, 'switching server must abort in-flight config/show')

  await h.setValue(h.findByAria('目标服务器'), 's-cfg-1')
  await h.click(h.findButton('配置'))
  assert.doesNotMatch(h.text(), /正在读取只读配置安全投影/, 'config/show must not remain stuck in loading after server switch')
  assert.match(h.text(), /已取消本次配置读取/)

  cfgResponder = async (id) => ({
    success: true,
    serverId: id,
    data: { source: 'disk', projection_mode: 'sanitized-structured', redacted: true, config: { cfg_marker: 'fresh_cfg_v2' } },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T09:02:00Z',
  })
  await h.click(h.findButton('加载配置'))
  assert.match(h.text(), /fresh_cfg_v2/)
  dCfg1.resolve({
    success: true,
    serverId: 's-cfg-1',
    data: { source: 'disk', projection_mode: 'sanitized-structured', redacted: true, config: { cfg_marker: 'stale_cfg_v1' } },
    error: null,
    untrusted: true,
    observedAt: '2026-12-31T08:58:00Z',
  })
  await h.flush()
  assert.match(h.text(), /fresh_cfg_v2/)
  assert.doesNotMatch(h.text(), /stale_cfg_v1/)
})

test('CLIENT-22 logs remote query dirty banner tracks unsent edits with zero auto-RPC and ignores local filters', async () => {
  const servers = [
    { id: 's-log-1', label: 'Log Node 1', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    { id: 's-log-2', label: 'Log Node 2', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  const queryCalls = []
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'p', pluginVersion: '0.0.1', nodeVersion: 'v24', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer() { throw new Error('unused') },
    async getServiceStatus() { throw new Error('unused') },
    async getRuntimeStatus() { throw new Error('unused') },
    async getConfigTest() { throw new Error('unused') },
    async getConfigShow() { throw new Error('unused') },
    async getSiteList() { throw new Error('unused') },
    async getSiteShow() { throw new Error('unused') },
    async getCertList() { throw new Error('unused') },
    async checkCert() { throw new Error('unused') },
    async queryLogs(params) {
      queryCalls.push(params)
      return {
        success: true,
        serverId: params.server,
        data: {
          server: params.server,
          action: params.action,
          records: [
            { time: '2027-01-02T08:00:00Z', status: 502, method: 'GET', path: '/alpha', host: 'a.example' },
            { time: '2027-01-02T08:05:00Z', status: 200, method: 'GET', path: '/beta', host: 'b.example' },
          ],
          returned_count: 2,
          source_state: 'scanned',
          range_complete: true,
          scan_truncated: false,
          output_truncated: false,
          limit_truncated: false,
          record_truncated: false,
          context_truncated: false,
          truncated: false,
          warnings: [],
        },
        error: null,
        untrusted: true,
        observedAt: '2027-01-02T08:06:00Z',
      }
    },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('日志中心'))
  await h.click(h.findButton('查询日志'))
  assert.equal(queryCalls.length, 1)
  assert.doesNotMatch(h.text(), /查询条件已修改/)

  // Modifying remote params (`since`, `limit`, `domain`, `status`) must NOT auto-RPC
  await h.setValue(h.findByAria('时间范围'), '6h')
  assert.equal(queryCalls.length, 1, 'editing since must not trigger auto-RPC')
  assert.match(h.text(), /查询条件已修改/)
  assert.match(h.text(), /上次生效条件：访问日志 · 近 30 分钟 · limit 50/)

  // Reverting back to match active snapshot clears the banner
  await h.setValue(h.findByAria('时间范围'), '30m')
  assert.doesNotMatch(h.text(), /查询条件已修改/)

  // Modifying domain + limit + status shows dirty banner; Restore resets cleanly with 0 RPC
  await h.setValue(h.findByAria('条数上限'), '200')
  await h.setValue(h.findByAria('服务端域名过滤'), 'a.example')
  await h.setValue(h.findByAria('服务端状态码过滤'), '5xx')
  assert.equal(queryCalls.length, 1)
  assert.match(h.text(), /查询条件已修改/)
  await h.click(h.findButton('恢复条件'))
  assert.equal(queryCalls.length, 1, 'restoring params must not trigger RPC')
  assert.doesNotMatch(h.text(), /查询条件已修改/)

  // Local sample filter must NOT trigger dirty banner
  await h.setValue(h.findByAria('样本内搜索'), 'alpha')
  assert.doesNotMatch(h.text(), /查询条件已修改/)
  assert.equal(queryCalls.length, 1)

  // Explicit re-query sends the new remote params and clears banner
  await h.setValue(h.findByAria('时间范围'), '24h')
  await h.setValue(h.findByAria('条数上限'), '100')
  assert.match(h.text(), /查询条件已修改/)
  await h.click(h.findButton('重新查询'))
  assert.equal(queryCalls.length, 2)
  assert.equal(queryCalls[1].since, '24h')
  assert.equal(queryCalls[1].limit, 100)
  assert.doesNotMatch(h.text(), /查询条件已修改/)

  // Switching server clears active snapshot and banner (no cross-server bleed)
  await h.setValue(h.findByAria('时间范围'), '15m')
  assert.match(h.text(), /查询条件已修改/)
  await h.setValue(h.findByAria('当前服务器'), 's-log-2')
  assert.doesNotMatch(h.text(), /查询条件已修改/)
  assert.doesNotMatch(h.text(), /\/alpha/)
})

test('CLIENT-23 patrol displays segmented progress metrics and settings organizes 5 sections with zero-RPC prefs', async () => {
  const servers = [
    { id: 'p-1', label: 'Node 1', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
    { id: 'p-2', label: 'Node 2', mode: 'ssh', operations: 'read-only', permissions: { read: true, writeConfig: false, lifecycle: false, commandTimeoutSecs: 30, defaultServer: false } },
  ]
  let rpcCount = 0
  const port = {
    dataMode: 'live',
    async listServers() { return { servers, host: { pluginName: 'dsh-connect-fast-https', pluginVersion: '0.0.1', nodeVersion: 'v24.22.3', readonly: true, defaultServerStatus: 'unset', commandTimeoutSecs: 30, maxReadBytes: 262144 } } },
    async probeServer() { rpcCount++; throw new Error('unused') },
    async getServiceStatus() { rpcCount++; throw new Error('unused') },
    async getRuntimeStatus() { rpcCount++; throw new Error('unused') },
    async getConfigTest() { rpcCount++; throw new Error('unused') },
    async getConfigShow() { rpcCount++; throw new Error('unused') },
    async getSiteList() { rpcCount++; throw new Error('unused') },
    async getSiteShow() { rpcCount++; throw new Error('unused') },
    async getCertList() { rpcCount++; throw new Error('unused') },
    async checkCert() { rpcCount++; throw new Error('unused') },
    async queryLogs(params) {
      rpcCount++
      if (params.server === 'p-2') {
        return { success: false, serverId: params.server, data: null, error: { code: 'PERMISSION_DENIED', message: 'denied' }, untrusted: true, observedAt: '2027-01-02T08:00:00Z' }
      }
      return {
        success: true,
        serverId: params.server,
        data: { server: params.server, action: params.action, records: [{ time: '2027-01-02T08:00:00Z', status: 200, method: 'GET', path: '/ok', host: 'a.example' }], returned_count: 1, source_state: 'scanned', range_complete: true, scan_truncated: false, output_truncated: false, limit_truncated: false, record_truncated: false, context_truncated: false, truncated: false, warnings: [] },
        error: null,
        untrusted: true,
        observedAt: '2027-01-02T08:00:00Z',
      }
    },
  }

  const h = await createInteractiveHarness(`export { WorkbenchApp } from './src/ui/pages/WorkbenchApp.tsx'`)
  await h.mount(() => React.createElement(h.exports.WorkbenchApp, { port, host: { hostTheme: 'light' } }))
  await h.click(h.findButton('多机巡检'))
  await h.setChecked(h.findByAria('p-1'), true)
  await h.setChecked(h.findByAria('p-2'), true)
  await h.click(h.findButton('开始巡检'))
  const pt = h.text()
  assert.match(pt, /执行完成率100%/)
  assert.match(pt, /查询成功率（非健康度）50%/)
  assert.match(pt, /实际耗时/)
  assert.match(pt, /仅失败 1/)
  assert.match(pt, /查询成功 1/)

  // Settings 5 sections + zero-RPC local display preference change
  await h.click(h.findByAria('插件设置'))
  const st = h.text()
  assert.match(st, /基本信息/)
  assert.match(st, /显示偏好/)
  assert.match(st, /服务器与授权/)
  assert.match(st, /运行限制/)
  assert.match(st, /关于 Fast-Https/)

  const beforePrefs = rpcCount
  await h.setValue(h.findByAria('表格密度'), 'dense')
  await h.setValue(h.findByAria('界面主题'), 'dark')
  assert.equal(rpcCount, beforePrefs, 'changing local display prefs must trigger zero RPC')
})
