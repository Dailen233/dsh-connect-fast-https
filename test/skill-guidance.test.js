// Static checks for the packaged instructions. Model behavior needs a Web trace.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { registerTools } from '../lib/tools.js'

const queries = ['overview', 'service', 'config', 'site-cert', 'diagnose']
function skill(name) {
  return readFileSync(new URL(`../skills/fast-https-${name}/SKILL.md`, import.meta.url), 'utf8')
}

test('SKILL-01 documented tool/action pairs match the registered read tools', () => {
  const registered = new Set()
  registerTools({
    register(tool) {
      for (const action of tool.parameters.properties.action.enum) registered.add(`${tool.name} ${action}`)
      return () => {}
    },
  }, {})
  const documented = new Set()
  for (const name of [...queries, 'logs']) {
    const text = skill(name)
    for (const [, pair] of text.matchAll(/`(fast_https_\w+ \w+)`/g)) {
      assert.ok(registered.has(pair), `${name}: unsupported ${pair}`)
      documented.add(pair)
    }
    assert.doesNotMatch(text, /CONFIG_VALIDATION_FAILED/)
  }
  assert.deepEqual(documented, registered)
  assert.match(skill('logs'), /未注册.*fast_https_logs/)
})

test('SKILL-02 each query guide stops repeated calls on the same failed request', () => {
  for (const name of queries) {
    const text = skill(name)
    assert.match(text, /不[^。\n]*自动重试/, name)
    for (const code of ['COMMAND_NOT_ALLOWED', 'REMOTE_COMMAND_FAILED', 'PERMISSION_DENIED',
      'CAPABILITY_UNAVAILABLE', 'INVALID_ARGUMENT', 'OPERATION_TIMEOUT', 'AbortError']) {
      assert.ok(text.includes(code), `${name}: missing ${code}`)
    }
  }
})

test('SKILL-03 conflicting certificate evidence does not establish file existence', () => {
  for (const name of ['config', 'site-cert', 'diagnose']) {
    const text = skill(name)
    for (const term of ['CONFIG_INVALID', 'unreadable', 'checks.exists.ok', '无法确认']) {
      assert.ok(text.includes(term), `${name}: missing ${term}`)
    }
  }
})

test('SKILL-04 discovery, service state, runtime version and logs have distinct limits', () => {
  const overview = skill('overview')
  for (const field of ['id', 'label', 'mode', 'operations']) assert.ok(overview.includes('`' + field + '`'))
  assert.match(overview, /logRootApplied/)
  assert.match(overview, /cli_version/)
  assert.match(overview, /server_version/)
  assert.match(skill('service'), /stopped/)
  assert.match(skill('diagnose'), /未注册.*fast_https_logs/)
})
