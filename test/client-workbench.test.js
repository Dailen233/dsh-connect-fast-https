/**
 * Tests for the native DSH client bundle (`client.js`), scoped stylesheet,
 * SlotRegistry lifecycle, icon rendering, and all six workbench pages.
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

function createFakeSlotContext({ themeScheme = 'light', includeTheme = true, includeLayout = true } = {}) {
  const entries = []
  const disposals = []
  const listeners = new Map()
  let selectPanelCalls = []

  const slots = {
    inject(slotName, setup) {
      const result = setup()
      const cleanups = []
      if (typeof result === 'function') {
        cleanups.push(result)
      } else if (result && typeof result[Symbol.iterator] === 'function') {
        for (const item of result) {
          if (typeof item === 'function') cleanups.push(item)
        }
      }
      const dispose = () => {
        for (let i = cleanups.length - 1; i >= 0; i--) {
          cleanups[i]()
        }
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
        return {
          selectPanel(id) {
            selectPanelCalls.push(id)
          },
        }
      }
      return undefined
    },
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, new Set())
      listeners.get(event).add(fn)
      return () => listeners.get(event)?.delete(fn)
    },
  }

  return {
    ctx,
    entries,
    selectPanelCalls,
    disposeAll() {
      for (let i = disposals.length - 1; i >= 0; i--) {
        disposals[i].dispose()
      }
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
          assert.ok(
            selector.startsWith('.fh-wb'),
            `CSS selector leaked outside .fh-wb scope: ${selector}`,
          )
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

test('CLIENT-01 client.js uses __ModuleLoader__ contract and externalizes React runtime', () => {
  const registration = loadClientRegistration()
  assert.equal(registration.id, 'dsh-connect-fast-https')
  assert.equal(typeof registration.factory, 'function')
  assert.equal(typeof registration.meta, 'function')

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
  assert.equal(typeof mod.apply, 'function')

  const raw = readFileSync(clientBundlePath, 'utf8')
  assert.doesNotMatch(raw, /__SECRET_INTERNALS_DO_NOT_USE/)
  assert.doesNotMatch(raw, /react-dom/)
})

test('CLIENT-02 meta().stylesheets provides strictly scoped .fh-wb CSS', () => {
  const registration = loadClientRegistration()
  const meta = registration.meta()
  const sheet = meta?.stylesheets?.['src/ui/theme/workbench.css']
  assert.ok(sheet && typeof sheet.text === 'function', 'stylesheet metadata missing')

  const css = sheet.text()
  assert.ok(css.length > 500, 'compiled CSS should not be empty')
  assertAllSelectorsScoped(css)
  assert.match(css, /data-fh-theme="?dark"?/)
  assert.match(css, /@container fh-wb/)
})

test('CLIENT-03 apply registers main and sidebar.panellist and disposes cleanly', () => {
  const registration = loadClientRegistration()
  const mod = registration.factory((spec) => {
    if (spec === 'react') return React
    if (spec === 'react/jsx-runtime') return JsxRuntime
    throw new Error(`Unexpected require: ${spec}`)
  })

  const first = createFakeSlotContext()
  mod.apply(first.ctx)
  assert.equal(first.entries.length, 2)
  assert.equal(first.entries[0].meta.name, 'main')
  assert.equal(first.entries[0].meta.key, 'dsh-connect-fast-https')
  assert.equal(first.entries[1].meta.name, 'sidebar.panellist')
  assert.equal(first.entries[1].meta.id, 'dsh-connect-fast-https')
  assert.equal(first.entries[1].meta.label, 'Fast-Https')
  assert.ok(first.entries.every((entry) => entry.active))

  first.disposeAll()
  assert.ok(first.entries.every((entry) => !entry.active))

  // Re-mounting after disposal works with no duplicate registrations.
  const second = createFakeSlotContext({ themeScheme: 'dark', includeTheme: false, includeLayout: false })
  mod.apply(second.ctx)
  assert.equal(second.entries.length, 2)
  assert.ok(second.entries.every((entry) => entry.active))
})

test('CLIENT-04 main workbench and sidebar icon render safely in light and dark host modes', () => {
  const registration = loadClientRegistration()
  const mod = registration.factory((spec) => {
    if (spec === 'react') return React
    if (spec === 'react/jsx-runtime') return JsxRuntime
    throw new Error(`Unexpected require: ${spec}`)
  })

  const lightHost = createFakeSlotContext({ themeScheme: 'light' })
  mod.apply(lightHost.ctx)
  const MainView = lightHost.entries[0].component
  const IconView = lightHost.entries[1].component

  const icon16 = renderToStaticMarkup(React.createElement(IconView, { size: 16, active: true }))
  const icon18 = renderToStaticMarkup(React.createElement(IconView, { size: 18, active: false }))
  assert.match(icon16, /width="16"/)
  assert.match(icon18, /width="18"/)

  const lightHtml = renderToStaticMarkup(React.createElement(MainView))
  assert.match(lightHtml, /class="fh-wb"/)
  assert.match(lightHtml, /data-fh-theme="light"/)
  assert.match(lightHtml, /只读演示/)
  assert.match(lightHtml, /服务器总览/)
  assert.match(lightHtml, /多机巡检/)
  assert.match(lightHtml, /日志中心/)
  assert.match(lightHtml, /故障诊断/)
  assert.match(lightHtml, /ssh-logs-reader/)
  assert.match(lightHtml, /ssh-logs-denied/)
  assert.match(lightHtml, /ssh-logs-policy/)
  assert.match(lightHtml, /ssh-logs-edge/)
  assert.match(lightHtml, /ssh-logs-bulk/)
  assert.match(lightHtml, /返回对话/)
  assert.doesNotMatch(lightHtml, /privateKeyPath|knownHostsFile|apiKeyEnv|NCEPU_API_KEY|BEGIN .*PRIVATE KEY/)

  const darkHost = createFakeSlotContext({ themeScheme: 'dark', includeLayout: false })
  mod.apply(darkHost.ctx)
  const darkHtml = renderToStaticMarkup(React.createElement(darkHost.entries[0].component))
  assert.match(darkHtml, /data-fh-theme="dark"/)
  assert.doesNotMatch(darkHtml, /返回对话/)
})

test('CLIENT-05 all six workbench pages render cleanly via demo data port', async () => {
  const result = await build({
    stdin: {
      contents: `
        import * as React from 'react'
        import { renderToStaticMarkup } from 'react-dom/server'
        import { createDemoDataPort } from './src/adapters/demo/demo-data.ts'
        import { OverviewPage } from './src/ui/pages/OverviewPage.tsx'
        import { PatrolPage } from './src/ui/pages/PatrolPage.tsx'
        import { LogsPage } from './src/ui/pages/LogsPage.tsx'
        import { DiagnosisPage } from './src/ui/pages/DiagnosisPage.tsx'
        import { ServerDetailPage } from './src/ui/pages/ServerDetailPage.tsx'
        import { SettingsPage } from './src/ui/pages/SettingsPage.tsx'

        const port = createDemoDataPort()
        const servers = port.listServers()
        const noop = () => {}

        export const pages = {
          overview: renderToStaticMarkup(<OverviewPage servers={servers} dataMode="demo" timezone="cst" snapshotMinute="32" onNewPatrol={noop} onOpenDetail={noop} onOpenLogs={noop} />),
          patrol: renderToStaticMarkup(<PatrolPage port={port} servers={servers} timezone="cst" selection={new Set(['ssh-logs-reader'])} onChangeSelection={noop} kind="access" onChangeKind={noop} minutes={30} onChangeMinutes={noop} job={null} onStart={noop} onCancel={noop} onReset={noop} onOpenLogs={noop} />),
          logs: renderToStaticMarkup(<LogsPage port={port} servers={servers} serverId="ssh-logs-reader" onChangeServer={noop} kind="access" onChangeKind={noop} minutes={30} onChangeMinutes={noop} timezone="cst" previousPage="overview" onBack={noop} onOpenDetail={noop} onOpenDiagnosis={noop} onOpenScopeDrawer={noop} />),
          logsDenied: renderToStaticMarkup(<LogsPage port={port} servers={servers} serverId="ssh-logs-denied" onChangeServer={noop} kind="access" onChangeKind={noop} minutes={30} onChangeMinutes={noop} timezone="cst" previousPage={null} onBack={noop} onOpenDetail={noop} onOpenDiagnosis={noop} onOpenScopeDrawer={noop} />),
          diagnosis: renderToStaticMarkup(<DiagnosisPage port={port} servers={servers} serverId="ssh-logs-reader" onChangeServer={noop} timezone="cst" onOpenDetail={noop} onOpenLogs={noop} />),
          detail: renderToStaticMarkup(<ServerDetailPage port={port} servers={servers} serverId="ssh-logs-reader" onChangeServer={noop} timezone="cst" onBackOverview={noop} onOpenDiagnosis={noop} onOpenLogs={noop} onOpenSettings={noop} />),
          settings: renderToStaticMarkup(<SettingsPage servers={servers} selectedId="ssh-logs-reader" onSelect={noop} probedIds={new Set()} onProbe={(id) => port.probeConnection(id)} onOpenDetail={noop} onOpenPrefsDrawer={noop} />),
        }
      `,
      resolveDir: root,
      loader: 'tsx',
    },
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
  const { pages } = mod.exports

  assert.match(pages.overview, /服务器总览/)
  assert.match(pages.overview, /只读演示/)
  assert.match(pages.patrol, /多机巡检/)
  assert.match(pages.patrol, /离线演示模式/)
  assert.match(pages.logs, /日志中心/)
  assert.match(pages.logs, /api\.demo\.test/)
  assert.match(pages.logsDenied, /PERMISSION_DENIED/)
  assert.match(pages.diagnosis, /故障诊断/)
  assert.match(pages.diagnosis, /缺少请求 ID/)
  assert.match(pages.detail, /服务器详情/)
  assert.match(pages.detail, /COMMAND_NOT_ALLOWED/)
  assert.match(pages.settings, /插件设置/)
  assert.match(pages.settings, /测试连接（演示）/)
  assert.match(pages.settings, /未授权/)
})
