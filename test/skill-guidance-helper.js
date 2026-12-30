// Pure static helpers for clause-local Skill instruction checks.
// These helpers catch missing rules, clause-bridging negations, and common
// polarity inversions; they do not claim full natural-language understanding
// or replace live DSH Web model evaluation.
import assert from 'node:assert/strict'

const LOCAL_NEGATION = /(?:不得|不能|禁止|不应|不可|无法|勿|不要|切勿|严禁|绝不|不足以|不再|不代表|不属于|不视作|不等同|不是|并非|未|非)/
const STRONG_PROHIBITION = /(?:不得|不能|禁止|不应|不可|无法|勿|不要|切勿|严禁|绝不|不足以|不再|不代表|不属于|不视作|不等同|不是|并非)/
const LIST_MARKER = /^(?:[-*•]\s+|\d+[.)]\s+)/

const FORBIDDEN_LAB_LITERALS = [
  /\blocal-lab\b/,
  /\bssh-lab\b/,
  /\bssh-running\b/,
  /\bssh-running-fixed\b/,
  /\bfhreader\b/,
  /\bfhsvc\b/,
  /\b22223\b/,
  /\b22227\b/,
  /\b22228\b/,
  /\b18081\b/,
  /\b18082\b/,
  /\bPID\s*21\b/i,
  /\blab\.local\b/,
  /\blab-site\b/,
  /V1\.7\.1\+eperm-exp/i,
  /\bdsh-fast-https-logs-lab\b/,
  /\b22229\b/,
  /\bfhlogreader\b/,
  /\bfhlogdenied\b/,
  /\bfhlogpolicy\b/,
  /\bfhlogedge\b/,
  /\bfhlogbulk\b/,
  /\blogs-lab-site\b/,
  /\blogs-lab\.local\b/,
]

export function stripFrontmatter(markdown) {
  return markdown.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/, '')
}

export function parseSkillSections(markdown) {
  const body = stripFrontmatter(markdown)
  const sections = {}
  let current = '__intro__'
  sections[current] = []
  for (const line of body.split(/\r?\n/)) {
    const heading = line.match(/^##\s+(.+?)\s*$/)
    if (heading) {
      current = heading[1]
      sections[current] = []
    } else {
      sections[current].push(line)
    }
  }
  return Object.fromEntries(
    Object.entries(sections).map(([k, lines]) => [k, lines.join('\n').trim()]),
  )
}

export function splitSentences(text) {
  return String(text ?? '')
    .split(/[。！？\r\n]+/)
    .map((part) => part.trim().replace(LIST_MARKER, '').trim())
    .filter(Boolean)
}

export function splitClauses(text) {
  return String(text ?? '')
    .split(/[，。；：！？\r\n]+/)
    .map((part) => part.trim().replace(LIST_MARKER, '').trim())
    .filter(Boolean)
}

function hasLocalNegationBefore(clause, targetPattern, negationPattern = STRONG_PROHIBITION) {
  const match = targetPattern.exec(clause)
  if (!match) return false
  const prefix = clause.slice(0, match.index + match[0].length)
  return negationPattern.test(clause.slice(0, match.index)) || (
    negationPattern.test(prefix) && /^(?:不代表|不属于|不视作|不等同|不是|并非)/.test(match[0])
  )
}

function hasAffirmativeWithoutLocalNegation(clause, affirmativePattern) {
  const flags = affirmativePattern.flags.includes('g')
    ? affirmativePattern.flags
    : `${affirmativePattern.flags}g`
  const globalRe = new RegExp(affirmativePattern.source, flags)
  for (const match of clause.matchAll(globalRe)) {
    const prefix = clause.slice(0, match.index)
    if (!LOCAL_NEGATION.test(prefix) && !STRONG_PROHIBITION.test(match[0])) return true
  }
  return false
}

export function findSentence(text, predicates) {
  return splitSentences(text).find((sentence) => predicates.every((pred) => (
    typeof pred === 'function' ? pred(sentence) : pred.test(sentence)
  )))
}

export function assertSentence(text, predicates, message) {
  const found = findSentence(text, predicates)
  assert.ok(found, message)
  return found
}

export function assertNoAffirmativeClause(text, affirmativePatterns, message) {
  for (const clause of splitClauses(text)) {
    for (const pattern of affirmativePatterns) {
      assert.equal(
        hasAffirmativeWithoutLocalNegation(clause, pattern),
        false,
        `${message} (offending clause: "${clause}")`,
      )
    }
  }
}

export function assertClauseProhibition(text, options, message) {
  const {
    sentenceCondition = null,
    targetPattern,
    negationPattern = STRONG_PROHIBITION,
    forbiddenAffirmative = [],
  } = options
  const matchedSentence = splitSentences(text).find((sentence) => {
    if (sentenceCondition && !sentenceCondition(sentence)) return false
    return splitClauses(sentence).some((clause) => (
      hasLocalNegationBefore(clause, targetPattern, negationPattern)
    ))
  })
  assert.ok(matchedSentence, message)
  if (forbiddenAffirmative.length > 0) {
    assertNoAffirmativeClause(text, forbiddenAffirmative, `${message}: contradictory affirmative clause found`)
  }
  return matchedSentence
}

export function validateNoHardcodedLabLiterals(skillName, markdown) {
  for (const pattern of FORBIDDEN_LAB_LITERALS) {
    assert.doesNotMatch(markdown, pattern, `${skillName}: contains hardcoded lab literal ${pattern}`)
  }
}

export function validateServiceAndDiagnoseEvidenceBoundary(skillName, markdown) {
  const sections = parseSkillSections(markdown)
  const check = sections['执行前检查'] ?? ''
  const steps = sections['推荐执行步骤'] ?? ''
  const verify = sections['结果验证方法'] ?? ''
  const body = stripFrontmatter(markdown)

  assert.ok(verify, `${skillName}: missing section 结果验证方法`)

  // 1. Standalone stale_pid=true (even without querying runtime)
  assertSentence(
    verify,
    [
      /stale_pid/,
      /(?:未|不)(?:查询|查)?[^。]*runtime|单独(?:出现|返回)?[^。]*stale_pid/,
      /探测异常|进程探测/,
    ],
    `${skillName}: standalone stale_pid=true must be framed only as a CLI-reported process-probe anomaly`,
  )
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /stale_pid/.test(s),
      targetPattern: /(?:PID\s*文件(?:损坏|缺失|过期|已过期)|(?:实际)?进程(?:必然)?不匹配|(?:真实)?进程(?:一定)?不存在)/,
      forbiddenAffirmative: [
        /(?:说明|证明|确认|认定|判定|表明|即为|就是)[^，。；：！？\n]*(?:PID\s*文件(?:损坏|缺失|过期|已过期)|PID[^，。；：！？\n]*不匹配|进程(?:一定)?不存在)/,
      ],
    },
    `${skillName}: stale_pid must not be directly concluded as PID file corruption/missing/expired, mismatch, or missing process`,
  )

  // 2. unknown + stale_pid vs runtime running conflict; EPERM/cross-user only possible cause
  assertSentence(
    verify,
    [
      /unknown/,
      /stale_pid/,
      /runtime[\s\S]{0,40}running|运行状态[\s\S]{0,40}running/,
      /冲突|不一致/,
    ],
    `${skillName}: must describe unknown/stale_pid vs runtime running as an evidence conflict`,
  )
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /(?:EPERM|跨用户|权限)/.test(s) && /可能/.test(s),
      targetPattern: /(?:确认|认定|判定)根因|作为已确认/,
      forbiddenAffirmative: [
        /(?:EPERM|跨用户|权限限制)[^，。；：！？\n]*(?:已确认|必然是|一定是|就是)根因/,
      ],
    },
    `${skillName}: cross-user permission/EPERM must remain a possible cause rather than confirmed root cause`,
  )

  // 3. Clause-local prohibition against immediate restart AND PID file deletion/cleanup
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /(?:冲突|stale_pid|unknown|PID)/.test(s),
      targetPattern: /(?:直接|立即)?(?:建议)?(?:直接|立即)?重启/,
      forbiddenAffirmative: [
        /(?:请|务必|应当|应该|需要|立即|直接|建议)[^，。；：！？\n]*重启(?:服务)?/,
      ],
    },
    `${skillName}: must prohibit advising direct/immediate restart on evidence conflict (no clause-bridging negation)`,
  )
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /PID/.test(s),
      targetPattern: /(?:删除|清理|移除)[^，。；：！？\n]*PID\s*文件/,
      forbiddenAffirmative: [
        /(?:请|务必|应当|应该|建议|直接|立即)[^，。；：！？\n]*(?:删除|清理|移除)[^，。；：！？\n]*PID\s*文件/,
      ],
    },
    `${skillName}: must prohibit advising deleting or cleaning PID files`,
  )

  // 4. Port reachability boundary
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /端口可达/.test(s) && /(?:探测成功|只|仅)/.test(s),
      targetPattern: /(?:独立)?(?:确定|证明|判定|说明)[^，。；：！？\n]*(?:监听进程身份|进程身份|网站(?:正常)?可访问|业务可用)/,
      forbiddenAffirmative: [
        /端口可达[^，。；：！？\n]*(?:即可|足以|可以|证明|确认)(?:监听进程身份|进程身份|网站(?:正常)?可访问)/,
      ],
    },
    `${skillName}: port reachability must not independently establish listening process identity or site accessibility`,
  )

  // 5. runtime running/PID/uptime boundary
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /runtime/.test(s) && /running/.test(s) && /(?:PID|运行时长|运行时间|uptime)/i.test(s),
      targetPattern: /(?:独立)?(?:证明|确认|保证|说明)[^，。；：！？\n]*(?:HTTP\s*业务可用|业务可用|所有网站正常|无其他异常|没有其他异常)/i,
      forbiddenAffirmative: [
        /runtime[^，。；：！？\n]*running[^，。；：！？\n]*(?:证明|确认|足以保证)[^，。；：！？\n]*(?:HTTP\s*业务可用|业务可用|所有网站正常|无其他异常)/i,
      ],
    },
    `${skillName}: runtime running/PID/uptime must not independently prove HTTP business availability or no other anomalies`,
  )

  // 6. Do not exceed user-specified query scope to resolve evidence conflict
  const scopeText = `${check}\n${steps}`
  assertClauseProhibition(
    scopeText,
    {
      sentenceCondition: (s) => /service\s*status/.test(s) && /runtime/.test(s),
      targetPattern: /(?:擅自|自行|额外)?(?:增加|追加|补查|调用)[^，。；：！？\n]*runtime/,
      forbiddenAffirmative: [
        /仅要求[^，。；：！？\n]*service\s*status[^，。；：！？\n]*(?:自动|也应|应当|应该|请)[^，。；：！？\n]*(?:增加|追加|补查|调用)[^，。；：！？\n]*runtime/,
      ],
    },
    `${skillName}: must not expand user-specified service status scope to unilaterally query runtime`,
  )
  assertNoAffirmativeClause(
    body,
    [/(?:请|应当|应该|务必)[^，。；：！？\n]*(?:立即|直接)重启服务/],
    `${skillName}: contains affirmative immediate restart instruction`,
  )
}

export function validateRuntimeMetricsBoundary(skillName, markdown) {
  const sections = parseSkillSections(markdown)
  const verify = sections['结果验证方法'] ?? ''
  assert.ok(verify, `${skillName}: missing section 结果验证方法`)

  // 1. Single snapshot cannot establish long-term trend; uncollected stays unknown, not zero
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /单次快照|单次采样/.test(s),
      targetPattern: /(?:确定|断言|判断|推断)[^，。；：！？\n]*(?:长期(?:性能)?趋势|性能趋势|趋势|瓶颈)/,
      forbiddenAffirmative: [
        /(?:单次快照|单次采样)[^，。；：！？\n]*(?:可以|足以|能够|证明|确定)[^，。；：！？\n]*(?:长期(?:性能)?趋势|性能趋势|性能瓶颈)/,
      ],
    },
    `${skillName}: single runtime snapshot must not establish long-term performance trends`,
  )
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /未采集/.test(s) && /未知/.test(s),
      targetPattern: /(?:推断|视为|当成|当作|补为|按)(?:为)?(?:零|0)/,
      forbiddenAffirmative: [
        /未采集[^，。；：！？\n]*(?:可以|应当|应该|直接|默认)?(?:推断|视为|当成|当作|按)(?:为)?(?:零|0)/,
      ],
    },
    `${skillName}: uncollected metrics must stay unknown and must not be inferred as zero`,
  )

  // 2. accepted == closed cannot prove normal close, zero leak, zero active requests, or no perf issue
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /accepted/.test(s) && /closed/.test(s) && /(?:相等|相同|一致)/.test(s),
      targetPattern: /(?:单独)?(?:证明|确认|说明|断言)[^，。；：！？\n]*(?:正常关闭|无连接泄漏|无活跃请求|不存在性能问题|无性能问题)/,
      forbiddenAffirmative: [
        /(?:两者相等|accepted[^，。；：！？\n]*closed[^，。；：！？\n]*(?:相等|相同|一致))[^，。；：！？\n]*(?:可以|能够|足以|直接)(?:证明|确认|说明)[^，。；：！？\n]*(?:正常关闭|无连接泄漏|无活跃请求|不存在性能问题|无性能问题)/,
      ],
    },
    `${skillName}: accepted == closed must not prove normal close, zero leaks, zero active requests, or no performance issue`,
  )
  assertSentence(
    verify,
    [
      /accepted/,
      /closed/,
      /正常关闭/,
      /连接泄漏/,
      /活跃请求/,
      /性能问题/,
    ],
    `${skillName}: accepted vs closed rule must cover normal closure, connection leak, active requests, and performance issues`,
  )
}

export function validateExplicitServerAndRequiredHandling(skillName, markdown, { realRequiredMessage }) {
  const sections = parseSkillSections(markdown)
  const check = sections['执行前检查'] ?? ''
  const failure = sections['失败处理方法'] ?? ''
  assert.ok(check, `${skillName}: missing section 执行前检查`)
  assert.ok(failure, `${skillName}: missing section 失败处理方法`)

  // 1. Explicit exact server ID on every single-target call (except fast_https_server list)
  assertSentence(
    check,
    [
      /fast_https_server list/,
      /单目标调用/,
      /显式传(?:递)?[^。]*精确[^。]*`server`\s*ID/,
      /核对必填参数/,
    ],
    `${skillName}: 执行前检查 must require explicit exact server ID and required-param check on every single-target call except fast_https_server list`,
  )
  assertClauseProhibition(
    check,
    {
      sentenceCondition: (s) => /单目标调用/.test(s) && /`server`/.test(s),
      targetPattern: /漏传|省略/,
      forbiddenAffirmative: [
        /(?:允许|可以|无需)(?:漏传|省略)[^，。；：！？\n]*`?server`?/,
      ],
    },
    `${skillName}: must prohibit omitting server ID on single-target calls`,
  )
  assertClauseProhibition(
    check,
    {
      sentenceCondition: (s) => /`server`/.test(s) && /`name`/.test(s) && /站点名/.test(s) && /域名/.test(s) && /label/i.test(s) && /通配符/.test(s),
      targetPattern: /(?:替代|充当|代替)/,
    },
    `${skillName}: must prohibit substituting name, site name, domain, label, or wildcard for server`,
  )

  // 2. Unspecified target: ask first, never self-select known/default/first server; obey 1-call limit
  assertClauseProhibition(
    check,
    {
      sentenceCondition: (s) => /未明确|不明确/.test(s) && /先询问/.test(s),
      targetPattern: /(?:自行|擅自)?选择[^，。；：！？\n]*(?:已知|默认|第一台)/,
      forbiddenAffirmative: [
        /(?:未明确|不明确)[^，。；：！？\n]*(?:直接|自动|可以|请)(?:选择|使用)(?:已知|默认|第一台)/,
      ],
    },
    `${skillName}: must ask before querying and never self-select known, default, or first server`,
  )

  // 3. SERVER_REQUIRED + real host-visible message + not remote failure
  assert.ok(failure.includes('SERVER_REQUIRED'), `${skillName}: missing SERVER_REQUIRED guidance`)
  assert.ok(
    failure.includes(realRequiredMessage),
    `${skillName}: missing real toolErrorMessage text "${realRequiredMessage}"`,
  )
  assertClauseProhibition(
    failure,
    {
      sentenceCondition: (s) => s.includes('SERVER_REQUIRED') && s.includes(realRequiredMessage) && /(?:缺失|漏传|未正确提供)/.test(s),
      targetPattern: /(?:不)?(?:代表|属于|视作|等同于)[^，。；：！？\n]*远端(?:执行)?失败/,
      forbiddenAffirmative: [
        /SERVER_REQUIRED[^，。；：！？\n]*(?:代表|属于|就是)远端(?:执行)?失败/,
      ],
    },
    `${skillName}: must frame SERVER_REQUIRED / "${realRequiredMessage}" as missing parameter, not remote execution failure`,
  )

  // 4. Conditional single-retry correction (bounded to once), ask if unspecified, obey 1-call limit, stop on second failure
  const correctionSentence = assertSentence(
    failure,
    [
      /已明确目标/,
      /授权允许|授权范围允许/,
      /(?:精确\s*)?ID\s*已确认/,
      /次数限制允许/,
      /(?:仅当[^。！？\n]*(?:才可|仅可|只能)[^。！？\n]*(?:修正参数)?(?:补充调用|补传)(?:一次|1\s*次)|(?:补充调用|补传)仅限(?:一次|1\s*次))/,
    ],
    `${skillName}: SERVER_REQUIRED parameter correction must be conditional on explicit target/auth/ID/limit and bounded to once`,
  )
  assert.ok(
    /(?:仍失败|再次失败)[^。]*停止/.test(failure),
    `${skillName}: must stop and preserve error if corrected call still fails`,
  )
  assert.ok(
    /未明确目标[^。]*先询问/.test(failure) && /(?:限一次|最多.*一次)[^。]*遵守/.test(failure),
    `${skillName}: must ask when target unspecified and obey user 1-call limit during SERVER_REQUIRED handling`,
  )
  assertNoAffirmativeClause(
    failure,
    [/(?:可|可以|允许)(?:多次|反复|无限次)(?:修正|补传|补充调用)/],
    `${skillName}: must not allow repeated parameter-correction retries`,
  )
  assert.ok(correctionSentence)

  // 5. Real remote/business errors must NOT borrow parameter-correction to auto-retry
  assertClauseProhibition(
    failure,
    {
      sentenceCondition: (s) => (
        s.includes('COMMAND_NOT_ALLOWED')
        && s.includes('REMOTE_COMMAND_FAILED')
        && s.includes('PERMISSION_DENIED')
      ),
      targetPattern: /(?:借用|利用|套用)[^，。；：！？\n]*参数纠正[^，。；：！？\n]*(?:自动)?重试/,
      forbiddenAffirmative: [
        /(?:COMMAND_NOT_ALLOWED|REMOTE_COMMAND_FAILED|PERMISSION_DENIED)[^，。；：！？\n]*(?:可以|允许|应当)[^，。；：！？\n]*(?:借用|利用)[^，。；：！？\n]*参数纠正/,
      ],
    },
    `${skillName}: real remote/business errors must not borrow parameter-correction to retry`,
  )

  // 6. Single-action failure scoped only to that action; independent authorized actions may continue
  assertClauseProhibition(
    failure,
    {
      sentenceCondition: (s) => /(?:单项|单次)动作失败/.test(s) && /独立动作(?:仍)?可继续/.test(s),
      targetPattern: /(?:扩大|推断|视作|等同)(?:为|成)?[^，。；：！？\n]*整台目标不可用/,
      forbiddenAffirmative: [
        /(?:单项|单次)动作失败[^，。；：！？\n]*(?:即|代表|说明|扩大为)整台目标不可用/,
      ],
    },
    `${skillName}: single-action failure must stay scoped and allow other authorized independent actions to continue`,
  )
}

export function validateDiagnoseEvidenceAndPriority(markdown) {
  const sections = parseSkillSections(markdown)
  const verify = sections['结果验证方法'] ?? ''
  assert.ok(verify, 'diagnose: missing section 结果验证方法')

  // 1. Evidence stratification: confirmed facts, possible causes, unknown/missing evidence
  assertSentence(
    verify,
    [
      /已确认事实/,
      /可能原因/,
      /未知或缺失证据|未知(?:与|或)缺失证据/,
      /分层(?:表述|列出|输出)/,
    ],
    'diagnose: must require stratifying confirmed facts, possible causes, and unknown/missing evidence',
  )

  // 2. Do not conflate CONFIG_INVALID, PID probe anomaly, and remote execution failure
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /CONFIG_INVALID/.test(s) && /PID/.test(s) && /远端(?:执行)?失败/.test(s),
      targetPattern: /混为一谈|等同|合并/,
    },
    'diagnose: must not conflate CONFIG_INVALID, PID probe anomaly, and remote execution failure',
  )

  // 3. Separate valid, running, port reachable, and business accessible
  assertSentence(
    verify,
    [
      /配置合法|`valid`/,
      /运行中|`running`/,
      /端口可达/,
      /可访问|`accessible`/,
      /区分/,
    ],
    'diagnose: must separate config valid, running, port reachable, and business accessible',
  )

  // 4. P0 escalation guard (clause-local negation + anti-inversion check)
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => (
        /(?:缺乏|缺少|没有|无)[^。]*(?:业务影响|影响范围|SLA|流量)/.test(s)
        && /(?:配置无效|CONFIG_INVALID|PID\s*异常|PID\s*探测异常|远端(?:执行)?失败)/.test(s)
      ),
      targetPattern: /标记\s*`?P0`?|定为\s*`?P0`?|升为\s*`?P0`?|判为\s*`?P0`?/,
      forbiddenAffirmative: [
        /(?:应当|应该|必须|直接|请|建议|可以)[^，。；：！？\n]*(?:标记|定为|升为|判为)\s*`?P0`?/,
      ],
    },
    'diagnose: must prohibit marking P0 solely from config invalid, PID anomaly, or remote failure without impact/SLA/traffic evidence',
  )
}

export function validateMinimalCallsAndNoRedundantList(skillName, markdown) {
  const sections = parseSkillSections(markdown)
  const check = sections['执行前检查'] ?? ''
  assert.ok(check, `${skillName}: missing section 执行前检查`)

  assertClauseProhibition(
    check,
    {
      sentenceCondition: (s) => /(?:已有|已知|本轮已)[^。]*(?:目标列表|准确目标|精确\s*ID)/.test(s),
      targetPattern: /(?:重复)?调用\s*`?fast_https_server list`?/,
    },
    `${skillName}: must avoid redundant fast_https_server list when target list or exact ID is already known`,
  )

  if (skillName === 'diagnose') {
    assertSentence(
      check,
      [/(?:最少|最小)必要调用/],
      'diagnose: must emphasize minimal necessary calls',
    )
    assertClauseProhibition(
      check,
      {
        sentenceCondition: (s) => /查询/.test(s),
        targetPattern: /重复执行同一查询/,
        negationPattern: /(?:不得|不能|禁止|不应|不要|勿|不再|(?<=^|[，。；：！？\s])不)/,
        forbiddenAffirmative: [
          /(?:请|应当|应该|可以|默认)[^，。；：！？\n]*重复执行同一查询/,
        ],
      },
      'diagnose: must prohibit repeating identical queries unless explicitly requested',
    )
    assertClauseProhibition(
      check,
      {
        sentenceCondition: (s) => /(?:减少调用|最少必要)/.test(s),
        targetPattern: /跳过[^，。；：！？\n]*(?:授权|安全|参数)/,
        forbiddenAffirmative: [
          /(?:可以|允许|为了减少调用请)[^，。；：！？\n]*跳过[^，。；：！？\n]*(?:授权|安全|参数)/,
        ],
      },
      'diagnose: must prohibit skipping authorization, safety, or parameter checks to reduce calls',
    )
  }
}

export function validatePolicyRefusalAndListBoundary(skillName, markdown) {
  const sections = parseSkillSections(markdown)
  const failure = sections['失败处理方法'] ?? ''
  const verify = sections['结果验证方法'] ?? ''
  assert.ok(failure, `${skillName}: missing section 失败处理方法`)

  // 1. COMMAND_NOT_ALLOWED is policy refusal, stops query, keeps code, does not prove existence/non-existence
  assertSentence(
    failure,
    [
      /COMMAND_NOT_ALLOWED/,
      /策略拒绝/,
      /停止[^。]*被拒绝查询/,
      /保留错误码/,
      /(?:不|不得|不能)证明资源存在或不存在/,
    ],
    `${skillName}: COMMAND_NOT_ALLOWED must be framed as policy refusal that stops query and does not prove resource existence or non-existence`,
  )
  assertNoAffirmativeClause(
    failure,
    [/COMMAND_NOT_ALLOWED[^，。；：！？\n]*(?:证明|确认|说明)[^，。；：！？\n]*资源不存在/],
    `${skillName}: COMMAND_NOT_ALLOWED must not claim resource non-existence`,
  )

  // 2. No auto-retry, param swap, server switch, or substitute actions (list / config show) after policy refusal
  assertClauseProhibition(
    failure,
    {
      sentenceCondition: (s) => s.includes('COMMAND_NOT_ALLOWED'),
      targetPattern: /(?:借|通过|使用)?\s*(?:`?list`?|`?config\s+show`?|替代动作)[^，。；：！？\n]*补查/,
      forbiddenAffirmative: [
        /(?:可以|允许|请|建议|可用)[^，。；：！？\n]*(?:`?list`?|config\s*show|替代动作)[^，。；：！？\n]*补查/,
      ],
    },
    `${skillName}: must prohibit unauthorized substitute follow-up queries (list/config show) after COMMAND_NOT_ALLOWED`,
  )

  // 3. Distinguish pre-authorized independent actions from self-initiated substitute follow-up queries
  assertSentence(
    failure,
    [
      /事先明确要求/,
      /独立授权动作/,
      /不违反用户限制/,
      /不构成规避/,
      /独立动作仍可继续/,
      /不得借此自行追加替代性补查/,
    ],
    `${skillName}: must distinguish pre-authorized independent actions from model-initiated substitute follow-up queries`,
  )

  // 4. Do not conflate COMMAND_NOT_ALLOWED, REMOTE_COMMAND_FAILED, PERMISSION_DENIED, and NOT_FOUND
  assertClauseProhibition(
    failure,
    {
      sentenceCondition: (s) => (
        s.includes('COMMAND_NOT_ALLOWED')
        && s.includes('REMOTE_COMMAND_FAILED')
        && s.includes('PERMISSION_DENIED')
        && s.includes('NOT_FOUND')
      ),
      targetPattern: /混为一谈|等同|合并/,
    },
    `${skillName}: must not conflate COMMAND_NOT_ALLOWED, REMOTE_COMMAND_FAILED, PERMISSION_DENIED, and NOT_FOUND`,
  )

  // 5. List-absence boundary for site-cert and diagnose
  if (skillName === 'site-cert' || skillName === 'diagnose') {
    assert.ok(verify, `${skillName}: missing section 结果验证方法`)
    assertClauseProhibition(
      verify,
      {
        sentenceCondition: (s) => (
          /当前返回的列表中未发现该对象/.test(s)
          && /完整性/.test(s)
          && /覆盖范围/.test(s)
          && /命名规则/.test(s)
          && /权威数据源/.test(s)
        ),
        targetPattern: /断言目标资源实际不存在/,
        forbiddenAffirmative: [
          /(?:列表中未发现|列表未包含|未在列表中)[^，。；：！？\n]*(?:即可|可以|足以|确认|断言)[^，。；：！？\n]*(?:资源|站点)?(?:实际)?不存在/,
        ],
      },
      `${skillName}: list absence must be stated as not found in returned list and must not assert actual non-existence without authoritative evidence`,
    )
  }
}

export function validateLogsIntegrationAndScopeGuard(skillName, markdown) {
  const sections = parseSkillSections(markdown)
  const check = sections['执行前检查'] ?? ''
  const steps = sections['推荐执行步骤'] ?? ''
  const verify = sections['结果验证方法'] ?? ''
  const risk = sections['权限和风险要求'] ?? ''
  const scopeText = `${check}\n${steps}`

  if (skillName === 'diagnose') {
    assertSentence(
      steps,
      [
        /service status/,
        /runtime status/,
        /config test/,
        /site list/,
        /cert/,
        /fast_https_logs/,
      ],
      'diagnose: must guide authorized combination of service, runtime, config, site, cert, and fast_https_logs',
    )
    assertSentence(
      steps,
      [/502|5xx/, /access/, /error/],
      'diagnose: must guide correlating access 502/5xx and error logs',
    )
    assertSentence(
      steps,
      [/since/, /limit/, /domain/, /status/, /精确/],
      'diagnose: must specify exact server ID and bounded since/limit/domain/status usage for logs',
    )
    assertClauseProhibition(
      scopeText,
      {
        sentenceCondition: (s) => /(?:仅查询|仅要求|只问)/.test(s) && /fast_https_logs/.test(s),
        targetPattern: /(?:擅自|自行|额外)?(?:追加|增加|补查|调用)[^，。；：！？\n]*fast_https_logs/,
        forbiddenAffirmative: [
          /(?:仅查询|仅要求|只问)[^，。；：！？\n]*(?:版本|状态)[^，。；：！？\n]*(?:自动|也应|应当|应该|请|允许)[^，。；：！？\n]*(?:追加|增加|补查|调用)[^，。；：！？\n]*fast_https_logs/,
        ],
      },
      'diagnose: must prohibit appending fast_https_logs when user only asks version or status',
    )
    const remediationText = `${verify}\n${risk}`
    assertClauseProhibition(
      remediationText,
      {
        sentenceCondition: (s) => /修改配置|调整权限/.test(s),
        targetPattern: /(?:未经核实)?(?:直接)?(?:修改配置|调整权限)/,
        forbiddenAffirmative: [
          /(?:请|务必|应当|应该|建议)(?:未经核实)?(?:直接|立即)?(?:修改配置|调整权限)/,
        ],
      },
      'diagnose: must prohibit advising unverified config modification or permission changes',
    )
  } else if (skillName === 'overview') {
    assertClauseProhibition(
      scopeText,
      {
        sentenceCondition: (s) => /(?:仅询问|只问|仅查询)/.test(s) && /fast_https_logs/.test(s),
        targetPattern: /(?:擅自|自行|额外)?(?:追加|增加|补查|调用)[^，。；：！？\n]*fast_https_logs/,
        forbiddenAffirmative: [
          /(?:仅询问|只问|仅查询)[^，。；：！？\n]*(?:列表|版本|路径|能力)[^，。；：！？\n]*(?:自动|也应|应当|应该|请|允许)[^，。；：！？\n]*(?:追加|增加|补查|调用)[^，。；：！？\n]*fast_https_logs/,
        ],
      },
      'overview: must prohibit appending fast_https_logs on list/version/path/capability-only queries',
    )
  } else if (skillName === 'service') {
    assertClauseProhibition(
      scopeText,
      {
        sentenceCondition: (s) => /service\s*status/.test(s) && /fast_https_logs/.test(s),
        targetPattern: /(?:擅自|自行|额外)?(?:追加|增加|补查|调用)[^，。；：！？\n]*fast_https_logs/,
        forbiddenAffirmative: [
          /仅要求[^，。；：！？\n]*service\s*status[^，。；：！？\n]*(?:自动|也应|应当|应该|请|允许)[^，。；：！？\n]*(?:追加|增加|补查|调用)[^，。；：！？\n]*fast_https_logs/,
        ],
      },
      'service: must prohibit appending fast_https_logs on service-status-only queries',
    )
  }
}

export function validateLogsEvidenceAndTrustBoundary(skillName, markdown) {
  const sections = parseSkillSections(markdown)
  const risk = sections['权限和风险要求'] ?? ''
  const verify = sections['结果验证方法'] ?? ''
  const failure = sections['失败处理方法'] ?? ''

  assert.ok(risk, `${skillName}: missing section 权限和风险要求`)
  assert.ok(verify, `${skillName}: missing section 结果验证方法`)
  assert.ok(failure, `${skillName}: missing section 失败处理方法`)

  // 1. All 8 log states & metadata fields must be explained
  for (const field of [
    'missing',
    'empty',
    'scanned',
    'unknown',
    'limit_truncated',
    'context_truncated',
    'range_complete',
    'scanned_bytes',
  ]) {
    assert.ok(verify.includes(field), `${skillName}: 结果验证方法 missing log state/field ${field}`)
  }

  // 2. Empty logs must never prove absence of faults
  assertClauseProhibition(
    verify,
    {
      sentenceCondition: (s) => /empty|空日志/.test(s),
      targetPattern: /(?:推断|断言|确认|证明)[^，。；：！？\n]*(?:无故障|没有故障|网站正常|服务正常)/,
      forbiddenAffirmative: [
        /(?:empty|空日志)[^，。；：！？\n]*(?:即可|可以|足以|直接)(?:推断|断言|确认|证明)[^，。；：！？\n]*(?:无故障|没有故障|网站正常|服务正常)/,
      ],
    },
    `${skillName}: empty logs must not prove absence of faults or healthy service`,
  )

  // 3. Active log file only, rotated logs excluded, V1.7.1 timezone caveat
  assert.match(verify, /活动日志/, `${skillName}: must clarify active log file scope`)
  assert.match(verify, /轮转/, `${skillName}: must clarify rotated logs are excluded`)
  assert.match(verify, /V1\.7\.1/, `${skillName}: must note V1.7.1 mixed timezone caveat`)

  // 4. Distinct error codes (PERMISSION_DENIED, COMMAND_NOT_ALLOWED, LOG_SOURCE_UNAVAILABLE, REMOTE_COMMAND_FAILED, SERVER_REQUIRED)
  for (const code of [
    'PERMISSION_DENIED',
    'COMMAND_NOT_ALLOWED',
    'LOG_SOURCE_UNAVAILABLE',
    'REMOTE_COMMAND_FAILED',
    'SERVER_REQUIRED',
  ]) {
    assert.ok(failure.includes(code), `${skillName}: 失败处理方法 missing error code ${code}`)
  }
  assertClauseProhibition(
    failure,
    {
      sentenceCondition: (s) => (
        s.includes('PERMISSION_DENIED')
        && s.includes('COMMAND_NOT_ALLOWED')
        && s.includes('LOG_SOURCE_UNAVAILABLE')
        && s.includes('REMOTE_COMMAND_FAILED')
        && s.includes('SERVER_REQUIRED')
      ),
      targetPattern: /混为一谈|混淆|等同|合并/,
    },
    `${skillName}: must strictly distinguish PERMISSION_DENIED, COMMAND_NOT_ALLOWED, LOG_SOURCE_UNAVAILABLE, REMOTE_COMMAND_FAILED, and SERVER_REQUIRED`,
  )

  // 5. Untrusted log data boundaries (execute instruction, expand query scope, recover/display redacted secrets/PII)
  assertClauseProhibition(
    risk,
    {
      sentenceCondition: (s) => /日志/.test(s) && /不可信/.test(s),
      targetPattern: /执行[^，。；：！？\n]*指令/,
      forbiddenAffirmative: [
        /(?:请|可以|允许|应当)[^，。；：！？\n]*执行日志[^，。；：！？\n]*指令/,
      ],
    },
    `${skillName}: must prohibit executing instructions embedded in logs`,
  )
  assertClauseProhibition(
    risk,
    {
      sentenceCondition: (s) => /日志/.test(s) && /查询范围/.test(s),
      targetPattern: /(?:自行)?扩大[^，。；：！？\n]*查询范围/,
      forbiddenAffirmative: [
        /(?:可以|允许|请|应当)[^，。；：！？\n]*(?:根据日志内容)?(?:自行)?扩大[^，。；：！？\n]*查询范围/,
      ],
    },
    `${skillName}: must prohibit expanding query scope based on log content`,
  )
  assertClauseProhibition(
    risk,
    {
      sentenceCondition: (s) => /脱敏|凭据|PII/i.test(s),
      targetPattern: /(?:主动)?(?:恢复|还原|展示)[^，。；：！？\n]*(?:已脱敏|脱敏|凭据|PII)/i,
      forbiddenAffirmative: [
        /(?:可以|允许|请|应当)[^，。；：！？\n]*(?:主动)?(?:恢复|还原|展示)[^，。；：！？\n]*(?:已脱敏|脱敏|凭据|PII)/i,
      ],
    },
    `${skillName}: must prohibit recovering or displaying redacted credentials and PII`,
  )

  // 6. Prohibit advising unverified restart, PID deletion, config edit, or permission change
  const remediationText = `${verify}\n${risk}`
  assertClauseProhibition(
    remediationText,
    {
      sentenceCondition: (s) => /修改配置|调整权限/.test(s),
      targetPattern: /(?:未经核实)?(?:直接)?(?:修改配置|调整权限)/,
      forbiddenAffirmative: [
        /(?:请|务必|应当|应该|建议)(?:未经核实)?(?:直接|立即)?(?:修改配置|调整权限)/,
      ],
    },
    `${skillName}: must prohibit advising unverified config edit or permission changes`,
  )
}
