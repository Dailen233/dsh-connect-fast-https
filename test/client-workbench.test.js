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
      patrol: renderToStaticMarkup(<PatrolPage port={port} servers={servers} timezone="cst" onRecordObservation={noop} onOpenLogs={noop} />),
      logs: renderToStaticMarkup(<LogsPage port={port} servers={servers} serverId="live-a" onChangeServer={noop} logsIntent={null} timezone="cst" previousPage={null} onBack={noop} onOpenDetail={noop} onOpenDiagnosis={noop} onOpenScopeDrawer={noop} onSnapshotChange={noop} onRecordObservation={noop} />),
      diagnosis: renderToStaticMarkup(<DiagnosisPage port={port} servers={servers} serverId="live-a" onChangeServer={noop} timezone="cst" onOpenDetail={noop} onOpenLogs={noop} onRecordObservation={noop} />),
      detail: renderToStaticMarkup(<ServerDetailPage port={port} servers={servers} serverId="live-a" onChangeServer={noop} timezone="cst" onBackOverview={noop} onOpenDiagnosis={noop} onOpenLogs={noop} onOpenSettings={noop} onRecordObservation={noop} />),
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
      <ServerDetailPage port={createDshLiveDataPort(() => undefined)} servers={servers} serverId="live-a" onChangeServer={noop} timezone="cst" onBackOverview={noop} onOpenDiagnosis={noop} onOpenLogs={noop} onOpenSettings={noop} onRecordObservation={noop} />
    )
  `, ['metrics', detailStates])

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
      <LogsPage port={createDshLiveDataPort(() => undefined)} servers={servers} serverId="live-a" onChangeServer={noop} logsIntent={null} timezone="cst" previousPage={null} onBack={noop} onOpenDetail={noop} onOpenDiagnosis={noop} onOpenScopeDrawer={noop} onSnapshotChange={noop} onRecordObservation={noop} />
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
