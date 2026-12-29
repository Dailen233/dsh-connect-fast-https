/**
 * Regression tests for bundled Fast-Https skill metadata and DSH host
 * `ctx.skills` registration / lifecycle / graceful degradation.
 *
 * Note: Mock and local Cordis context tests verify plugin contract compliance
 * offline; actual session `available_skills` discovery still requires a real
 * DSH host acceptance run.
 */

import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { Context, Service } from '@deepseek-ai/cordis'
import { apply, Config, inject, name as pluginName } from '../index.js'

const EXPECTED_SKILLS = [
  'fast-https-overview',
  'fast-https-service',
  'fast-https-config',
  'fast-https-site-cert',
  'fast-https-logs',
  'fast-https-diagnose',
]

const EXPECTED_TOOLS = [
  'fast_https_cert',
  'fast_https_config',
  'fast_https_logs',
  'fast_https_runtime',
  'fast_https_server',
  'fast_https_service',
  'fast_https_site',
]

const SKILL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/

function readRawSkill(skillName) {
  return readFileSync(new URL(`../skills/${skillName}/SKILL.md`, import.meta.url), 'utf8')
}

function parseFrontmatterForTest(raw) {
  const match = raw.replace(/^\uFEFF/, '').match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/)
  if (!match) return null
  const fields = {}
  for (const line of match[1].split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const idx = trimmed.indexOf(':')
    if (idx <= 0) return null
    const key = trimmed.slice(0, idx).trim()
    const value = trimmed.slice(idx + 1).trim().replace(/^['"]|['"]$/g, '')
    fields[key] = value
  }
  return { fields, body: match[2] }
}

/**
 * In-memory stub implementing DSH's `SkillRegistry` provider contract
 * (`registerProvider`), plus Cordis-like `tools`, `inject`, and `effect`.
 */
function createHostStub({ withSkills = true, providerMode = true, strictDuplicate = true } = {}) {
  const tools = new Map()
  const providers = new Map()
  const runtimeSkills = new Map()
  const effects = []
  const logs = { info: [], warn: [], error: [] }

  const skillsService = withSkills
    ? (providerMode
        ? {
            registerProvider(factory) {
              const controller = new AbortController()
              const provider = factory({
                signal: controller.signal,
                invalidate() {},
              })
              if (strictDuplicate && providers.has(provider.name)) {
                throw new Error(`a skill provider named "${provider.name}" is already registered`)
              }
              providers.set(provider.name, { provider, controller })
              return () => {
                controller.abort()
                if (providers.get(provider.name)?.provider === provider) {
                  providers.delete(provider.name)
                }
              }
            },
          }
        : {
            register(definition) {
              if (runtimeSkills.has(definition.name)) {
                logs.warn.push(`duplicate runtime skill ${definition.name}`)
                return () => {}
              }
              runtimeSkills.set(definition.name, definition)
              return () => {
                if (runtimeSkills.get(definition.name) === definition) {
                  runtimeSkills.delete(definition.name)
                }
              }
            },
          })
    : undefined

  const baseCtx = {
    tools: {
      register(definition) {
        if (tools.has(definition.name)) throw new Error(`duplicate tool ${definition.name}`)
        tools.set(definition.name, definition)
        return () => tools.delete(definition.name)
      },
    },
    effect(factory) {
      const dispose = factory()
      if (typeof dispose === 'function') effects.push(dispose)
      return dispose
    },
    get(service) {
      if (service === 'skills') return skillsService
      return undefined
    },
    logger() {
      return {
        info(msg) { logs.info.push(String(msg)) },
        warn(msg) { logs.warn.push(String(msg)) },
        error(msg) { logs.error.push(String(msg)) },
      }
    },
    inject(deps, callback) {
      if (deps.includes('skills') && !skillsService) return () => {}
      const childCtx = {
        ...baseCtx,
        skills: skillsService,
      }
      const res = callback(childCtx)
      if (typeof res === 'function') effects.push(res)
      return res
    },
  }

  async function listSkills(options) {
    if (providerMode) {
      const out = []
      for (const { provider } of providers.values()) {
        const result = await provider.list(options)
        const candidates = Array.isArray(result) ? result : result.candidates
        out.push(...candidates)
      }
      return out
    }
    return [...runtimeSkills.values()]
  }

  async function getSkill(skillName, options) {
    if (providerMode) {
      for (const { provider } of providers.values()) {
        const result = await provider.list(options)
        const candidates = Array.isArray(result) ? result : result.candidates
        const candidate = candidates.find((entry) => entry.name === skillName)
        if (candidate) return provider.get(candidate, options)
      }
      return null
    }
    return runtimeSkills.get(skillName) ?? null
  }

  function teardown() {
    while (effects.length > 0) {
      const dispose = effects.pop()
      dispose()
    }
  }

  return {
    ctx: baseCtx,
    tools,
    providers,
    runtimeSkills,
    logs,
    listSkills,
    getSkill,
    teardown,
  }
}

test('SKREG-01 all 6 bundled SKILL.md files carry valid unique YAML frontmatter', () => {
  const seenNames = new Set()
  for (const expectedName of EXPECTED_SKILLS) {
    const raw = readRawSkill(expectedName)
    const parsed = parseFrontmatterForTest(raw)
    assert.ok(parsed, `skills/${expectedName}/SKILL.md must begin with valid YAML frontmatter`)
    assert.equal(parsed.fields.name, expectedName, `frontmatter name must match directory ${expectedName}`)
    assert.match(parsed.fields.name, SKILL_NAME_RE)
    assert.equal(seenNames.has(parsed.fields.name), false, `duplicate skill name: ${parsed.fields.name}`)
    seenNames.add(parsed.fields.name)

    assert.equal(typeof parsed.fields.description, 'string')
    assert.ok(parsed.fields.description.length >= 16, `${expectedName} description is too short`)
    assert.ok(parsed.fields.description.length <= 500, `${expectedName} description exceeds DSH 500-char catalog limit`)
    assert.match(parsed.body.trim(), /^# fast-https /, `${expectedName} body must retain original Chinese heading`)
  }
  assert.equal(seenNames.size, 6)
})

test('SKREG-02 plugin keeps inject=["tools"] and registers all 6 skills via ctx.skills.registerProvider', async () => {
  assert.equal(pluginName, 'dsh-connect-fast-https')
  assert.deepEqual(inject, ['tools'])

  const host = createHostStub({ withSkills: true, providerMode: true })
  apply(host.ctx, Config({ servers: [] }))

  assert.deepEqual([...host.tools.keys()].sort(), EXPECTED_TOOLS)
  assert.equal(host.providers.size, 1, 'plugin must register one skill provider on ctx.skills')
  assert.ok(host.providers.has('dsh-connect-fast-https'))

  const candidates = await host.listSkills()
  assert.deepEqual(
    candidates.map((c) => c.name).sort(),
    [...EXPECTED_SKILLS].sort(),
  )

  for (const candidate of candidates) {
    assert.equal(candidate.provider, 'dsh-connect-fast-https')
    assert.equal(candidate.source, 'bundled')
    assert.equal(candidate.rank, 600)
    assert.deepEqual(candidate.invocation, { modelInvocable: true, userInvocable: true })
    assert.equal(candidate.resourceBase, undefined, 'self-contained skills must omit resourceBase for host-locked usable() compatibility')

    const loaded = await host.getSkill(candidate.name)
    assert.ok(loaded, `provider.get must resolve ${candidate.name}`)
    assert.equal(loaded.name, candidate.name)
    assert.equal(loaded.description, candidate.description)
    assert.equal(loaded.resourceBase, undefined)
    assert.doesNotMatch(loaded.content, /^---\r?\n/, 'loaded skill content must strip YAML frontmatter')
    assert.match(loaded.content.trim(), /^# fast-https /)
  }

  host.teardown()
  assert.equal(host.tools.size, 0)
  assert.equal(host.providers.size, 0)
  assert.deepEqual(await host.listSkills(), [])
})

test('SKREG-03 unload cleans up all tools and skills and reload re-registers without duplicates', async () => {
  const host = createHostStub({ withSkills: true, providerMode: true })
  const config = Config({ servers: [] })

  apply(host.ctx, config)
  assert.equal(host.tools.size, 7)
  assert.equal((await host.listSkills()).length, 6)

  host.teardown()
  assert.equal(host.tools.size, 0)
  assert.equal(host.providers.size, 0)
  assert.equal((await host.listSkills()).length, 0)

  // Reloading in the same host registry must succeed with zero duplicates.
  apply(host.ctx, config)
  assert.equal(host.tools.size, 7)
  assert.equal(host.providers.size, 1)
  assert.equal((await host.listSkills()).length, 6)

  host.teardown()
  assert.equal(host.tools.size, 0)
  assert.equal(host.providers.size, 0)
})

test('SKREG-04 runtime register() fallback registers and disposes all 6 skills cleanly', async () => {
  const host = createHostStub({ withSkills: true, providerMode: false })
  apply(host.ctx, Config({ servers: [] }))

  assert.equal(host.tools.size, 7)
  assert.deepEqual(
    (await host.listSkills()).map((s) => s.name).sort(),
    [...EXPECTED_SKILLS].sort(),
  )

  const overview = await host.getSkill('fast-https-overview')
  assert.ok(overview)
  assert.equal(overview.resourceBase, undefined)
  assert.doesNotMatch(overview.content, /^---\r?\n/)

  host.teardown()
  assert.equal(host.tools.size, 0)
  assert.equal(host.runtimeSkills.size, 0)
})

test('SKREG-05 missing ctx.skills degrades gracefully while keeping all 6 tools active', async () => {
  const host = createHostStub({ withSkills: false })
  apply(host.ctx, Config({ servers: [] }))

  assert.deepEqual([...host.tools.keys()].sort(), EXPECTED_TOOLS)
  assert.equal(host.providers.size, 0)
  const listTool = host.tools.get('fast_https_server')
  const res = await listTool.execute({ action: 'list' }, { signal: new AbortController().signal })
  assert.equal(res.success, true)
  assert.deepEqual(res.data.servers, [])

  host.teardown()
  assert.equal(host.tools.size, 0)
})

test('SKREG-06 duplicate registration on the same skills registry is guarded and does not break active registration', async () => {
  const { registerSkills } = await import('../lib/skills.js')
  const host = createHostStub({ withSkills: true, providerMode: true, strictDuplicate: false })
  const skillsService = host.ctx.get('skills')
  const warnings = []
  const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }

  const disposeFirst = registerSkills(skillsService, { logger })
  assert.equal(host.providers.size, 1)

  // Second registration before first is disposed must be ignored, not duplicated.
  const disposeSecond = registerSkills(skillsService, { logger })
  assert.equal(host.providers.size, 1)
  assert.equal(warnings.length, 1)

  // Disposing the ignored second registration must not tear down the active first one.
  disposeSecond()
  assert.equal(host.providers.size, 1)
  assert.equal((await host.listSkills()).length, 6)

  // Disposing the original registration cleans up completely, enabling clean reload.
  disposeFirst()
  assert.equal(host.providers.size, 0)

  const disposeReloaded = registerSkills(skillsService, { logger })
  assert.equal(host.providers.size, 1)
  assert.equal((await host.listSkills()).length, 6)
  disposeReloaded()
  assert.equal(host.providers.size, 0)
})

test('SKREG-07 real Cordis Context mounts, unloads, reloads and handles late skills service attachment', async () => {
  const root = new Context()
  const registeredTools = new Map()
  const providers = new Map()

  class MockToolsService extends Service {
    constructor(ctx) {
      super(ctx, 'tools', true)
    }
    register(definition) {
      if (registeredTools.has(definition.name)) throw new Error(`duplicate tool ${definition.name}`)
      registeredTools.set(definition.name, definition)
      return () => registeredTools.delete(definition.name)
    }
  }

  class MockSkillsService extends Service {
    constructor(ctx) {
      super(ctx, 'skills', true)
    }
    registerProvider(factory) {
      const controller = new AbortController()
      const provider = factory({ signal: controller.signal, invalidate() {} })
      if (providers.has(provider.name)) {
        throw new Error(`a skill provider named "${provider.name}" is already registered`)
      }
      providers.set(provider.name, { provider, controller })
      return () => {
        controller.abort()
        if (providers.get(provider.name)?.provider === provider) providers.delete(provider.name)
      }
    }
  }

  root.provide('logger')
  root.set('logger', () => ({ info() {}, warn() {}, error() {} }))
  root.plugin(MockToolsService)
  await new Promise((resolve) => setTimeout(resolve, 15))

  // Mount plugin BEFORE skills service is provided: tools must mount immediately.
  const pluginDef = { name: pluginName, inject, apply }
  const fork = root.plugin(pluginDef, Config({ servers: [] }))
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.deepEqual([...registeredTools.keys()].sort(), EXPECTED_TOOLS)
  assert.equal(providers.size, 0)

  // Provide skills service later: optional ctx.inject(['skills']) must attach skills automatically.
  const skillsFork = root.plugin(MockSkillsService)
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.equal(providers.size, 1, 'late-mounted skills service must trigger bundled skill registration')
  const listed = await providers.get('dsh-connect-fast-https').provider.list()
  assert.equal(listed.candidates.length, 6)

  // Dispose plugin fork: both tools and skills must be removed.
  await fork.dispose()
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.equal(registeredTools.size, 0)
  assert.equal(providers.size, 0)

  // Reload plugin fork: both tools and skills must come back cleanly.
  const fork2 = root.plugin(pluginDef, Config({ servers: [] }))
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.equal(registeredTools.size, 7)
  assert.equal(providers.size, 1)

  // Disposing skills service tears down skill provider while keeping all 7 tools mounted.
  await skillsFork.dispose()
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.equal(registeredTools.size, 7)
  assert.equal(providers.size, 0)

  await fork2.dispose()
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.equal(registeredTools.size, 0)
  assert.equal(providers.size, 0)
})

test('SKREG-08 parseSkillMarkdown and loadBundledSkills reject malformed metadata and mismatched names', async () => {
  const { parseSkillMarkdown, loadBundledSkills } = await import('../lib/skills.js')

  assert.throws(() => parseSkillMarkdown('# no frontmatter\n'), /frontmatter/i)
  assert.throws(() => parseSkillMarkdown('---\nname: Bad_Name\ndescription: valid desc\n---\n# body\n'), /name/i)
  assert.throws(() => parseSkillMarkdown('---\nname: fast-https-overview\ndescription:\n---\n# body\n'), /description/i)
  assert.throws(
    () => parseSkillMarkdown('---\nname: fast-https-other\ndescription: valid desc\n---\n# body\n', { expectedName: 'fast-https-overview' }),
    /match/i,
  )
  assert.throws(() => parseSkillMarkdown('---\nname: fast-https-overview\ndescription: valid desc\n---\n   \n'), /empty/i)

  const dir = mkdtempSync(join(tmpdir(), 'fh-skills-bad-'))
  try {
    mkdirSync(join(dir, 'fast-https-overview'), { recursive: true })
    writeFileSync(join(dir, 'fast-https-overview', 'SKILL.md'), '# missing frontmatter\n')
    assert.throws(() => loadBundledSkills(dir), /frontmatter/i)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('SKREG-09 host-layer duplicate provider error and pre-aborted signals are handled safely', async () => {
  const { registerSkills } = await import('../lib/skills.js')
  const providers = new Map()
  const warnings = []
  const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }

  function createProxyRegistry() {
    return {
      registerProvider(factory) {
        const controller = new AbortController()
        const provider = factory({ signal: controller.signal, invalidate() {} })
        if (providers.has(provider.name)) {
          throw new Error(`a skill provider named "${provider.name}" is already registered`)
        }
        providers.set(provider.name, { provider, controller })
        return () => {
          controller.abort()
          if (providers.get(provider.name)?.provider === provider) providers.delete(provider.name)
        }
      },
    }
  }

  // Simulate two distinct Cordis child proxies pointing to the same host SkillRegistry layer.
  const dispose1 = registerSkills(createProxyRegistry(), { logger })
  const dispose2 = registerSkills(createProxyRegistry(), { logger })
  assert.equal(providers.size, 1)
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /already registered/i)

  const provider = providers.get('dsh-connect-fast-https').provider
  const ac = new AbortController()
  ac.abort(new Error('cancelled by test'))
  await assert.rejects(() => provider.list({ signal: ac.signal }), /cancelled by test/)
  await assert.rejects(() => provider.get({ name: 'fast-https-overview' }, { signal: ac.signal }), /cancelled by test/)
  assert.equal(await provider.get({ name: 'non-existent-skill' }), undefined)

  dispose2()
  assert.equal(providers.size, 1)
  dispose1()
  assert.equal(providers.size, 0)
})

test('SKREG-10 package manifest declares lib and skills payload for distribution', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.ok(Array.isArray(pkg.files))
  assert.ok(pkg.files.includes('index.js'))
  assert.ok(pkg.files.includes('lib'))
  assert.ok(pkg.files.includes('skills'))
  assert.equal(pkg.dsh?.bundle?.patch, './cordis.patch.yml')
})

test('SKREG-11 fallback register() unload isolates a single failing disposer without leaving other skills behind', async () => {
  const { registerSkills } = await import('../lib/skills.js')
  const runtimeSkills = new Map()
  const disposeCalls = []
  const warnings = []
  const syntheticSecret = '/tmp/synthetic-secret-key-r01-single'
  const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }

  const skillsRegistry = {
    register(definition) {
      runtimeSkills.set(definition.name, definition)
      return () => {
        disposeCalls.push(definition.name)
        if (definition.name === 'fast-https-logs') {
          throw new Error(`simulated dispose failure at ${syntheticSecret}`)
        }
        runtimeSkills.delete(definition.name)
      }
    },
  }

  const dispose = registerSkills(skillsRegistry, { logger })
  assert.equal(runtimeSkills.size, 6)

  // Normal unload must not abort when fast-https-logs throws; all 5 other skills must be disposed.
  assert.doesNotThrow(() => dispose())
  assert.equal(disposeCalls.length, 6, 'all 6 disposers must be attempted')
  assert.deepEqual([...runtimeSkills.keys()], ['fast-https-logs'], 'only the failed skill may remain; 5 others must be removed')
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /fast-https-logs/)
  assert.doesNotMatch(warnings[0], new RegExp(syntheticSecret))
  assert.doesNotMatch(warnings[0], /simulated dispose failure/)

  // Calling dispose() a second time must remain idempotent.
  assert.doesNotThrow(() => dispose())
  assert.equal(disposeCalls.length, 6, 'second dispose call must be a no-op')
  assert.equal(warnings.length, 1)
})

test('SKREG-12 fallback register() unload handles multiple failing disposers, cleans all others, and stays idempotent', async () => {
  const { registerSkills } = await import('../lib/skills.js')
  const runtimeSkills = new Map()
  const disposeCalls = []
  const warnings = []
  const failing = new Set(['fast-https-diagnose', 'fast-https-config', 'fast-https-overview'])
  const syntheticToken = 'SYNTHETIC_TOKEN_R01_MULTI_999'
  const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }

  const skillsRegistry = {
    register(definition) {
      runtimeSkills.set(definition.name, definition)
      return () => {
        disposeCalls.push(definition.name)
        if (failing.has(definition.name)) {
          throw new Error(`boom ${syntheticToken} ${definition.name}`)
        }
        runtimeSkills.delete(definition.name)
      }
    },
  }

  const dispose = registerSkills(skillsRegistry, { logger })
  assert.equal(runtimeSkills.size, 6)

  assert.doesNotThrow(() => dispose())
  assert.equal(disposeCalls.length, 6)
  assert.deepEqual(
    [...runtimeSkills.keys()].sort(),
    ['fast-https-config', 'fast-https-diagnose', 'fast-https-overview'],
  )
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /3/)
  assert.match(warnings[0], /fast-https-config/)
  assert.match(warnings[0], /fast-https-diagnose/)
  assert.match(warnings[0], /fast-https-overview/)
  assert.doesNotMatch(warnings[0], new RegExp(syntheticToken))

  // Second unload remains idempotent.
  assert.doesNotThrow(() => dispose())
  assert.equal(disposeCalls.length, 6)
  assert.equal(warnings.length, 1)
})

test('SKREG-13 partial fallback registration failure rolls back all prior skills even when a rollback disposer throws', async () => {
  const { registerSkills } = await import('../lib/skills.js')
  const runtimeSkills = new Map()
  const rollbackCalls = []
  const warnings = []
  const syntheticSecret = '/tmp/synthetic-rollback-secret-r01'
  const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }
  let failSiteCert = true

  const skillsRegistry = {
    register(definition) {
      if (failSiteCert && definition.name === 'fast-https-site-cert') {
        throw new Error('simulated registration failure')
      }
      runtimeSkills.set(definition.name, definition)
      return () => {
        rollbackCalls.push(definition.name)
        if (failSiteCert && definition.name === 'fast-https-service') {
          throw new Error(`rollback failed at ${syntheticSecret}`)
        }
        runtimeSkills.delete(definition.name)
      }
    },
  }

  assert.throws(
    () => registerSkills(skillsRegistry, { logger }),
    /simulated registration failure/,
  )
  assert.deepEqual(rollbackCalls, ['fast-https-config', 'fast-https-service', 'fast-https-overview'])
  assert.deepEqual([...runtimeSkills.keys()], ['fast-https-service'])
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /rollback/i)
  assert.match(warnings[0], /fast-https-service/)
  assert.doesNotMatch(warnings[0], new RegExp(syntheticSecret))

  // Registry lock must be released after rollback so a subsequent registration can succeed.
  failSiteCert = false
  runtimeSkills.clear()
  const dispose = registerSkills(skillsRegistry, { logger })
  assert.equal(runtimeSkills.size, 6)
  dispose()
  assert.equal(runtimeSkills.size, 0)
})

test('SKREG-14 re-registration after cleanup failure works safely on fallback register() and registerProvider() branches', async () => {
  const { registerSkills } = await import('../lib/skills.js')

  // 1) Fallback register() branch: DSH-style registry (ignores duplicate runtime skill, returns no-op).
  {
    const runtimeSkills = new Map()
    const warnings = []
    const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }
    let failLogsDisposeOnce = true

    const dshStyleRegistry = {
      register(definition) {
        if (runtimeSkills.has(definition.name)) {
          return () => {}
        }
        runtimeSkills.set(definition.name, definition)
        return () => {
          if (failLogsDisposeOnce && definition.name === 'fast-https-logs') {
            failLogsDisposeOnce = false
            throw new Error('transient dispose error /tmp/secret-a')
          }
          runtimeSkills.delete(definition.name)
        }
      },
    }

    const dispose1 = registerSkills(dshStyleRegistry, { logger })
    assert.equal(runtimeSkills.size, 6)
    dispose1()
    assert.deepEqual([...runtimeSkills.keys()], ['fast-https-logs'])

    // Re-registration after cleanup failure must not be deadlocked.
    const dispose2 = registerSkills(dshStyleRegistry, { logger })
    assert.equal(runtimeSkills.size, 6)
    dispose2()
    // Newly registered 5 skills are cleaned; lingering fast-https-logs from first run was not owned by dispose2.
    assert.deepEqual([...runtimeSkills.keys()], ['fast-https-logs'])
  }

  // 2) Fallback register() branch: strict registry that throws on lingering duplicate skill rolls back cleanly.
  {
    const runtimeSkills = new Map()
    const warnings = []
    const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }

    const strictRegistry = {
      register(definition) {
        if (runtimeSkills.has(definition.name)) {
          throw new Error(`duplicate skill ${definition.name}`)
        }
        runtimeSkills.set(definition.name, definition)
        return () => {
          if (definition.name === 'fast-https-logs') {
            throw new Error('stuck skill /tmp/secret-b')
          }
          runtimeSkills.delete(definition.name)
        }
      },
    }

    const dispose1 = registerSkills(strictRegistry, { logger })
    dispose1()
    assert.deepEqual([...runtimeSkills.keys()], ['fast-https-logs'])

    // Strict re-registration throws on fast-https-logs and rolls back the 4 newly added skills before it.
    assert.throws(() => registerSkills(strictRegistry, { logger }), /duplicate skill fast-https-logs/)
    assert.deepEqual([...runtimeSkills.keys()], ['fast-https-logs'])
  }

  // 3) Provider branch: failing provider dispose logs sanitized warning, stays idempotent, and releases local active lock.
  {
    const warnings = []
    const syntheticSecret = '/tmp/synthetic-provider-secret-r01'
    const logger = { info() {}, warn(msg) { warnings.push(String(msg)) }, error() {} }
    let providerDisposeCalls = 0
    let registeredCount = 0

    const providerRegistry = {
      registerProvider(factory) {
        const controller = new AbortController()
        factory({ signal: controller.signal, invalidate() {} })
        registeredCount += 1
        return () => {
          providerDisposeCalls += 1
          if (providerDisposeCalls === 1) {
            throw new Error(`provider dispose crashed at ${syntheticSecret}`)
          }
          controller.abort()
        }
      },
    }

    const dispose1 = registerSkills(providerRegistry, { logger })
    assert.equal(registeredCount, 1)
    assert.doesNotThrow(() => dispose1())
    assert.equal(providerDisposeCalls, 1)
    assert.equal(warnings.length, 1)
    assert.match(warnings[0], /dsh-connect-fast-https/)
    assert.doesNotMatch(warnings[0], new RegExp(syntheticSecret))
    assert.doesNotMatch(warnings[0], /provider dispose crashed/)

    // Second dispose stays idempotent.
    assert.doesNotThrow(() => dispose1())
    assert.equal(providerDisposeCalls, 1)

    // Local active lock was released so re-registration can proceed cleanly.
    const dispose2 = registerSkills(providerRegistry, { logger })
    assert.equal(registeredCount, 2)
    assert.doesNotThrow(() => dispose2())
    assert.equal(providerDisposeCalls, 2)
  }
})

/**
 * Mirrors `@deepseek-ai/dsh-skill`'s `waitWithAbort(promise, signal)` which
 * calls `promise.then(...)` directly whenever `signal !== undefined`.
 */
function hostWaitWithAbort(promise, signal) {
  if (signal === undefined) return promise
  if (signal.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error(String(signal.reason))
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      signal.removeEventListener('abort', onAbort)
      reject(signal.reason instanceof Error ? signal.reason : new Error(String(signal.reason)))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then((value) => {
      signal.removeEventListener('abort', onAbort)
      resolve(value)
    }, (error) => {
      signal.removeEventListener('abort', onAbort)
      reject(error instanceof Error ? error : new Error(String(error)))
    })
  })
}

test('SKREG-15 provider.list() and provider.get() must return real Promises compatible with DSH waitWithAbort(promise, signal)', async () => {
  const { createSkillProvider, loadBundledSkills } = await import('../lib/skills.js')
  const provider = createSkillProvider(loadBundledSkills())
  const { signal } = new AbortController()

  const listReturn = provider.list({ signal })
  assert.equal(typeof listReturn?.then, 'function', 'provider.list() must return a Promise/thenable')
  assert.ok(listReturn instanceof Promise, 'provider.list() must return a Promise instance')
  const observation = await hostWaitWithAbort(listReturn, signal)
  assert.equal(observation.complete, true)
  assert.equal(observation.candidates.length, 6)

  for (const candidate of observation.candidates) {
    const getReturn = provider.get(candidate, { signal })
    assert.equal(typeof getReturn?.then, 'function', `provider.get(${candidate.name}) must return a Promise/thenable`)
    assert.ok(getReturn instanceof Promise, `provider.get(${candidate.name}) must return a Promise instance`)
    const loaded = await hostWaitWithAbort(getReturn, signal)
    assert.ok(loaded, `provider.get(${candidate.name}) must resolve a SkillDefinition`)
    assert.equal(loaded.name, candidate.name)
    assert.equal(loaded.description, candidate.description)
    assert.equal(loaded.provider, 'dsh-connect-fast-https')
    assert.equal(loaded.source, 'bundled')
    assert.equal(loaded.resourceBase, undefined)
    assert.doesNotMatch(loaded.content, /^---\r?\n/)

    const raw = readRawSkill(candidate.name)
    const expectedBody = parseFrontmatterForTest(raw).body.replace(/^(?:\r?\n)+/, '').trimEnd()
    assert.equal(loaded.content, expectedBody, `loaded body for ${candidate.name} must match packaged SKILL.md`)
  }
})

test('SKREG-16 provider handles missing skills as undefined, aborts via rejected Promise, and survives unload/reload with live signals', async () => {
  const host = createHostStub({ withSkills: true, providerMode: true })
  const config = Config({ servers: [] })
  apply(host.ctx, config)

  const { signal } = new AbortController()
  const provider = host.providers.get('dsh-connect-fast-https').provider

  // Missing skill must resolve to undefined (matching DSH SkillRegistry.get `definition === void 0` check, not null).
  const missingPromise = provider.get({ name: 'non-existent-skill', locator: 'non-existent-skill' }, { signal })
  assert.ok(missingPromise instanceof Promise)
  const missingResult = await hostWaitWithAbort(missingPromise, signal)
  assert.equal(missingResult, undefined)

  // Pre-aborted signal must return a rejected Promise (never throw synchronously before Promise creation).
  const aborted = new AbortController()
  aborted.abort(new Error('aborted by host'))
  const abortedList = provider.list({ signal: aborted.signal })
  assert.ok(abortedList instanceof Promise)
  await assert.rejects(abortedList, /aborted by host/)

  const abortedGet = provider.get({ name: 'fast-https-overview', locator: 'fast-https-overview' }, { signal: aborted.signal })
  assert.ok(abortedGet instanceof Promise)
  await assert.rejects(abortedGet, /aborted by host/)

  // Unload removes provider; reload restores all 6 skills and keeps Promise contract intact.
  host.teardown()
  assert.equal(host.providers.size, 0)

  apply(host.ctx, config)
  const reloadedProvider = host.providers.get('dsh-connect-fast-https').provider
  const reloadedObs = await hostWaitWithAbort(reloadedProvider.list({ signal }), signal)
  assert.deepEqual(reloadedObs.candidates.map((c) => c.name).sort(), [...EXPECTED_SKILLS].sort())
  for (const cand of reloadedObs.candidates) {
    const def = await hostWaitWithAbort(reloadedProvider.get(cand, { signal }), signal)
    assert.equal(def.name, cand.name)
    assert.ok(def.content.length > 0)
  }
  host.teardown()
})
