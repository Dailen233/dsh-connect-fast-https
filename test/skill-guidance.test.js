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

test('SKILL-05 stale_pid and unknown vs runtime running conflict without hardcoded lab values', () => {
  for (const name of ['service', 'diagnose']) {
    const text = skill(name)
    assert.match(text, /stale_pid/, `${name}: missing stale_pid`)
    assert.match(text, /unknown/, `${name}: missing unknown`)
    assert.match(text, /runtime[\s\S]{0,40}running|运行状态[\s\S]{0,40}running/, `${name}: missing runtime running comparison`)
    assert.match(text, /冲突|不一致/, `${name}: must describe evidence conflict`)
    assert.match(text, /(不能|不得|无法)[^。\n]*(确认|认定|判定)[^。\n]*(PID|进程|损坏|失效)/, `${name}: must not treat stale_pid as confirmed PID mismatch`)
    assert.match(text, /(可能|或许)[^。\n]*(权限|跨用户|EPERM)/, `${name}: should note permission/cross-user EPERM as a possible cause`)
    assert.match(text, /(不|勿|不得)[^。\n]*(直接|立即)[^。\n]*重启/, `${name}: must not advise immediate restart on conflict`)
  }
  const forbiddenLabLiterals = [
    /\blocal-lab\b/, /\bssh-lab\b/, /\bssh-running\b/, /\bssh-running-fixed\b/,
    /\bfhreader\b/, /\bfhsvc\b/, /\b22223\b/, /\b22227\b/, /\b22228\b/,
    /\b18081\b/, /\b18082\b/, /\bPID\s*21\b/i, /\blab\.local\b/, /\blab-site\b/,
  ]
  for (const name of queries) {
    const text = skill(name)
    for (const pattern of forbiddenLabLiterals) {
      assert.doesNotMatch(text, pattern, `${name}: contains hardcoded lab literal ${pattern}`)
    }
  }
})

test('SKILL-06 explicit server parameter, SERVER_REQUIRED handling and failure scoping', () => {
  for (const name of queries) {
    const text = skill(name)
    assert.match(text, /SERVER_REQUIRED/, `${name}: missing SERVER_REQUIRED guidance`)
    assert.match(text, /SERVER_REQUIRED[\s\S]{0,80}(参数|漏传|补传|缺失)/, `${name}: must frame SERVER_REQUIRED as missing parameter`)
    assert.match(text, /(单次|单项|该动作|仅代表)[^。\n]*(失败|拒绝)[^。\n]*(不代表|不能推断|不等于)[^。\n]*(整台|全部|其他)/, `${name}: must scope single-action failures`)
  }
  const siteCert = skill('site-cert')
  assert.match(siteCert, /`name`[\s\S]{0,40}(不能|不得|勿)[\s\S]{0,40}`server`|`server`[\s\S]{0,40}(不能|不得|勿)[\s\S]{0,40}(`name`|站点名|域名)/, 'site-cert: must prevent confusing name/domain with server')
})

test('SKILL-07 diagnose evidence hierarchy, priority limits and metric caveats', () => {
  const diagnose = skill('diagnose')
  assert.match(diagnose, /P0/, 'diagnose: must guard against unsupported P0 escalation')
  assert.match(diagnose, /(业务影响|影响范围|SLA|流量)/, 'diagnose: priority must reference business impact/SLA/traffic')
  assert.match(diagnose, /(配置合法|valid)[\s\S]{0,40}(运行|running)[\s\S]{0,40}(可达|accessible|可访问)/, 'diagnose: must separate valid, running, reachable and accessible')
  assert.match(diagnose, /accepted[\s\S]{0,20}closed/, 'diagnose: should explain accepted vs closed counter caveat')
  assert.match(diagnose, /单次快照|单次指标|单次采样/, 'diagnose: should note single-snapshot runtime caveat')
  assert.match(diagnose, /(不|不得|不要)[^。\n]*(CONFIG_INVALID|PID|远端|执行失败)[^。\n]*(混为|等同|合并)/, 'diagnose: must not conflate unrelated failure classes')
})

test('SKILL-08 avoid redundant server list and duplicate calls while keeping safety checks', () => {
  for (const name of queries) {
    const text = skill(name)
    assert.match(text, /(已有|已知|本轮已)[^。\n]*(列表|目标|ID)[^。\n]*(不再|无需|不要|不重复)[^。\n]*(list|列举)/, `${name}: must avoid redundant server list`)
  }
  const diagnose = skill('diagnose')
  assert.match(diagnose, /(最少|最小必要|按需)[^。\n]*(调用|查询)/, 'diagnose: must emphasize minimal necessary calls')
  assert.match(diagnose, /(不|不得|不能)[^。\n]*(跳过|省略)[^。\n]*(权限|安全|确认|授权)/, 'diagnose: must not skip safety/auth checks to save calls')
  assert.match(diagnose, /(不重复|不再重复|不复用旧结果)[^。\n]*(同|相同|已取得|同一)/, 'diagnose: must avoid duplicate identical queries')
})
