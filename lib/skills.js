/**
 * Bundled Fast-Https skill metadata loader and DSH `ctx.skills` registration.
 *
 * DSH does not auto-discover `skills/` directories inside npm plugin bundles;
 * plugins must register bundled skills with the host's Cordis `ctx.skills`
 * service (`@deepseek-ai/dsh-skill`). We attach skills via an optional
 * `ctx.inject(['skills'], ...)` scope so all `fast_https_*` tools continue to
 * mount even on hosts or profiles where the `skills` service is disabled.
 *
 * Self-contained skills intentionally omit `resourceBase` so `dsh-tool-skill`'s
 * `usable()` check keeps them available on both local and host-locked sessions.
 *
 * @module dsh-connect-fast-https/lib/skills
 */

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const SKILL_PROVIDER_NAME = 'dsh-connect-fast-https'

/** Matches `@deepseek-ai/dsh-skill`'s `BUNDLED_SKILL_RANK`. */
export const BUNDLED_SKILL_RANK = 600

/** Matches `@deepseek-ai/dsh-tool-skill`'s `catalogDescriptionMaxLength`. */
export const MAX_SKILL_DESCRIPTION_LENGTH = 500

/** Matches `@deepseek-ai/dsh-skill`'s `isSkillName`. */
export const SKILL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/

export const BUNDLED_SKILL_NAMES = Object.freeze([
  'fast-https-overview',
  'fast-https-service',
  'fast-https-config',
  'fast-https-site-cert',
  'fast-https-logs',
  'fast-https-diagnose',
])

const DEFAULT_SKILLS_DIR = fileURLToPath(new URL('../skills', import.meta.url))

/**
 * Tracks active registrations per skills registry instance to prevent duplicate
 * registration on the same registry before disposal.
 * @type {WeakMap<object, Set<string>>}
 */
const ACTIVE_REGISTRATIONS = new WeakMap()

/** @type {ReadonlyArray<object> | null} */
let cachedDefaultSkills = null

/**
 * Decode a single-line YAML scalar value (plain, single-quoted, or double-quoted).
 *
 * @param {string} rawValue
 * @param {string} fieldName
 * @param {string} label
 * @returns {string}
 */
function parseYamlScalar(rawValue, fieldName, label) {
  const value = rawValue.trim()
  if (value.length === 0) return ''

  if (value.startsWith('"')) {
    if (!value.endsWith('"') || value.length < 2) {
      throw new Error(`${label}: unterminated double-quoted YAML value for "${fieldName}"`)
    }
    try {
      const parsed = JSON.parse(value)
      if (typeof parsed !== 'string') {
        throw new Error(`${label}: YAML field "${fieldName}" must be a string`)
      }
      return parsed.trim()
    } catch (error) {
      throw new Error(`${label}: invalid double-quoted YAML value for "${fieldName}": ${error.message}`)
    }
  }

  if (value.startsWith("'")) {
    if (!value.endsWith("'") || value.length < 2) {
      throw new Error(`${label}: unterminated single-quoted YAML value for "${fieldName}"`)
    }
    return value.slice(1, -1).replace(/''/g, "'").trim()
  }

  return value
}

/**
 * Parse and validate a `SKILL.md` document carrying YAML frontmatter.
 *
 * @param {string} raw
 * @param {{ expectedName?: string, filePath?: string }} [options]
 * @returns {{ name: string, description: string, content: string }}
 */
export function parseSkillMarkdown(raw, options = {}) {
  const label = options.filePath ?? options.expectedName ?? 'SKILL.md'
  if (typeof raw !== 'string') {
    throw new Error(`${label}: skill content must be a string`)
  }

  const normalized = raw.replace(/^\uFEFF/, '')
  const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n([\s\S]*))?$/)
  if (!match) {
    throw new Error(`${label}: missing valid YAML frontmatter delimited by ---`)
  }

  const frontmatterBlock = match[1]
  const body = (match[2] ?? '').replace(/^(?:\r?\n)+/, '').trimEnd()
  /** @type {Record<string, string>} */
  const fields = Object.create(null)

  for (const line of frontmatterBlock.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue
    const sep = line.indexOf(':')
    if (sep <= 0) {
      throw new Error(`${label}: malformed YAML frontmatter line`)
    }
    const key = line.slice(0, sep).trim()
    if (!/^[a-zA-Z0-9_-]+$/.test(key)) {
      throw new Error(`${label}: invalid YAML frontmatter key "${key}"`)
    }
    if (Object.prototype.hasOwnProperty.call(fields, key)) {
      throw new Error(`${label}: duplicate YAML frontmatter key "${key}"`)
    }
    fields[key] = parseYamlScalar(line.slice(sep + 1), key, label)
  }

  const skillName = fields.name ?? ''
  if (!SKILL_NAME_RE.test(skillName)) {
    throw new Error(`${label}: invalid skill name "${skillName}" (expected kebab-case)`)
  }
  if (options.expectedName && skillName !== options.expectedName) {
    throw new Error(`${label}: skill name "${skillName}" does not match directory "${options.expectedName}"`)
  }

  const description = fields.description ?? ''
  if (description.length === 0) {
    throw new Error(`${label}: missing non-empty YAML frontmatter description`)
  }
  if (description.length > MAX_SKILL_DESCRIPTION_LENGTH) {
    throw new Error(`${label}: description length ${description.length} exceeds ${MAX_SKILL_DESCRIPTION_LENGTH}`)
  }

  if (body.trim().length === 0) {
    throw new Error(`${label}: markdown body after frontmatter must not be empty`)
  }

  return Object.freeze({
    name: skillName,
    description,
    content: body,
  })
}

/**
 * Load and validate all bundled Fast-Https `SKILL.md` files.
 *
 * @param {string} [skillsDir]
 * @returns {ReadonlyArray<{ name: string, description: string, content: string, path: string }>}
 */
export function loadBundledSkills(skillsDir = DEFAULT_SKILLS_DIR) {
  const isDefaultDir = skillsDir === DEFAULT_SKILLS_DIR
  if (isDefaultDir && cachedDefaultSkills) return cachedDefaultSkills

  const loaded = []
  const seenNames = new Set()

  for (const expectedName of BUNDLED_SKILL_NAMES) {
    const filePath = join(skillsDir, expectedName, 'SKILL.md')
    const raw = readFileSync(filePath, 'utf8')
    const parsed = parseSkillMarkdown(raw, { expectedName, filePath })
    if (seenNames.has(parsed.name)) {
      throw new Error(`duplicate bundled skill name "${parsed.name}"`)
    }
    seenNames.add(parsed.name)
    loaded.push(Object.freeze({
      name: parsed.name,
      description: parsed.description,
      content: parsed.content,
      path: filePath,
    }))
  }

  const frozen = Object.freeze(loaded)
  if (isDefaultDir) cachedDefaultSkills = frozen
  return frozen
}

/**
 * Throw an AbortError if the supplied signal is already aborted.
 *
 * @param {AbortSignal | undefined} signal
 */
function checkAbort(signal) {
  if (!signal?.aborted) return
  if (signal.reason !== undefined) throw signal.reason
  const error = new Error('The operation was aborted.')
  error.name = 'AbortError'
  throw error
}

/**
 * Build a DSH `SkillProvider` serving the bundled Fast-Https skills.
 *
 * @param {ReadonlyArray<{ name: string, description: string, content: string, path: string }>} skillsList
 * @param {{ providerName?: string }} [options]
 */
export function createSkillProvider(skillsList, options = {}) {
  const providerName = options.providerName ?? SKILL_PROVIDER_NAME
  const byName = new Map(skillsList.map((skill) => [skill.name, skill]))

  return {
    name: providerName,
    async list(listOptions) {
      checkAbort(listOptions?.signal)
      const candidates = skillsList.map((skill) => ({
        name: skill.name,
        description: skill.description,
        invocation: { modelInvocable: true, userInvocable: true },
        source: 'bundled',
        provider: providerName,
        rank: BUNDLED_SKILL_RANK,
        locator: skill.name,
        path: skill.path,
      }))
      return { candidates, complete: true }
    },
    async get(candidate, getOptions) {
      checkAbort(getOptions?.signal)
      const key = typeof candidate?.locator === 'string'
        ? candidate.locator
        : typeof candidate?.name === 'string'
          ? candidate.name
          : ''
      const skill = byName.get(key)
      if (!skill) return undefined
      return {
        name: skill.name,
        description: skill.description,
        invocation: { modelInvocable: true, userInvocable: true },
        source: 'bundled',
        provider: providerName,
        path: skill.path,
        content: skill.content,
      }
    },
  }
}

/**
 * Dispose registered runtime skill entries in reverse order.
 *
 * Each disposer runs in its own try/catch so a single failure never blocks
 * remaining disposers. Logs only validated skill names (never raw errors,
 * paths, or sensitive details) when cleanup is incomplete.
 *
 * @param {Array<{ name: string, dispose: () => void }>} entries
 * @param {{ logger?: { warn?: Function }, phase: 'unload' | 'rollback' }} options
 * @returns {string[]} Skill names whose disposer threw.
 */
function disposeRegisteredEntries(entries, { logger, phase }) {
  /** @type {string[]} */
  const failedNames = []
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    const entry = entries[i]
    try {
      entry.dispose()
    } catch {
      failedNames.push(SKILL_NAME_RE.test(entry.name) ? entry.name : 'unknown-skill')
    }
  }
  entries.length = 0
  if (failedNames.length > 0) {
    logger?.warn?.(
      `failed to dispose ${failedNames.length} bundled skill(s) during ${phase} (${failedNames.join(', ')}); remaining skills were disposed and cleanup may be incomplete`,
    )
  }
  return failedNames
}

/**
 * Register all bundled Fast-Https skills on a DSH `SkillRegistry` (or compatible stub).
 *
 * Prefers `registerProvider` (the official bundled skill provider contract);
 * falls back to `register` if a host only exposes runtime skill registration.
 * Returns an idempotent disposer that removes every registered skill/provider.
 *
 * @param {object | null | undefined} skillsRegistry
 * @param {{
 *   skills?: ReadonlyArray<{ name: string, description: string, content: string, path: string }>,
 *   skillsDir?: string,
 *   providerName?: string,
 *   logger?: { info?: Function, warn?: Function, error?: Function },
 * }} [options]
 * @returns {() => void}
 */
export function registerSkills(skillsRegistry, options = {}) {
  const logger = options.logger
  const providerName = options.providerName ?? SKILL_PROVIDER_NAME

  if (!skillsRegistry || (typeof skillsRegistry.registerProvider !== 'function' && typeof skillsRegistry.register !== 'function')) {
    logger?.warn?.('ctx.skills does not expose registerProvider or register; skipping bundled skill registration')
    return () => {}
  }

  let activeSet = ACTIVE_REGISTRATIONS.get(skillsRegistry)
  if (!activeSet) {
    activeSet = new Set()
    ACTIVE_REGISTRATIONS.set(skillsRegistry, activeSet)
  }

  if (activeSet.has(providerName)) {
    logger?.warn?.(`skill provider "${providerName}" is already registered on this registry; ignoring duplicate registration`)
    return () => {}
  }

  const skillsList = options.skills ?? loadBundledSkills(options.skillsDir)
  activeSet.add(providerName)

  let cleaned = false
  const markInactive = () => {
    if (cleaned) return
    cleaned = true
    activeSet.delete(providerName)
  }

  if (typeof skillsRegistry.registerProvider === 'function') {
    let rawDispose
    try {
      rawDispose = skillsRegistry.registerProvider((control) => {
        control?.signal?.addEventListener?.('abort', markInactive, { once: true })
        return createSkillProvider(skillsList, { providerName })
      })
    } catch (error) {
      markInactive()
      if (error instanceof Error && /already registered/i.test(error.message)) {
        logger?.warn?.(`skill provider "${providerName}" is already registered in this host layer; ignoring duplicate registration`)
        return () => {}
      }
      throw error
    }

    let disposed = false
    return () => {
      if (disposed) return
      disposed = true
      try {
        if (typeof rawDispose === 'function') rawDispose()
      } catch {
        logger?.warn?.(`failed to dispose skill provider "${providerName}"; cleanup state may be incomplete`)
      } finally {
        markInactive()
      }
    }
  }

  // Fallback path for hosts exposing only `skills.register(skill)`.
  /** @type {Array<{ name: string, dispose: () => void }>} */
  const registeredEntries = []
  try {
    for (const skill of skillsList) {
      const dispose = skillsRegistry.register({
        name: skill.name,
        description: skill.description,
        invocation: { modelInvocable: true, userInvocable: true },
        path: skill.path,
        content: skill.content,
      })
      if (typeof dispose === 'function') {
        registeredEntries.push({ name: skill.name, dispose })
      }
    }
  } catch (error) {
    disposeRegisteredEntries(registeredEntries, { logger, phase: 'rollback' })
    markInactive()
    throw error
  }

  let disposed = false
  return () => {
    if (disposed) return
    disposed = true
    try {
      disposeRegisteredEntries(registeredEntries, { logger, phase: 'unload' })
    } finally {
      markInactive()
    }
  }
}

/**
 * Attach bundled Fast-Https skills to a Cordis context as an optional `skills`
 * service consumer. When `ctx.skills` is absent or disabled, tools stay mounted
 * without failing plugin activation.
 *
 * @param {object} ctx
 * @param {{ logger?: { info?: Function, warn?: Function, error?: Function } }} [options]
 */
export function attachSkills(ctx, options = {}) {
  const logger = options.logger

  if (typeof ctx.inject === 'function') {
    return ctx.inject(['skills'], (skillCtx) => {
      const registry = skillCtx.skills ?? skillCtx.get?.('skills')
      if (!registry) return
      if (typeof skillCtx.effect === 'function') {
        skillCtx.effect(() => registerSkills(registry, { logger }), 'dsh-connect-fast-https.skills')
      } else {
        return registerSkills(registry, { logger })
      }
    })
  }

  const registry = ctx.skills ?? ctx.get?.('skills')
  if (!registry) {
    logger?.info?.('ctx.skills service is not available; bundled Fast-Https skills are skipped while tools remain active')
    return () => {}
  }

  if (typeof ctx.effect === 'function') {
    ctx.effect(() => registerSkills(registry, { logger }), 'dsh-connect-fast-https.skills')
    return undefined
  }

  return registerSkills(registry, { logger })
}
