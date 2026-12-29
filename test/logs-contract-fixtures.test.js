// Offline contract checks against sanitized synthetic Fast-Https V1.7.1 log CLI fixtures.
// Does not execute the real CLI, read host logs, or enable fast_https_logs.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildCliArgv } from '../lib/cli/argv.js'
import { parseCliEnvelope } from '../lib/cli/envelope.js'
import { CliError } from '../lib/cli/errors.js'
import { redactValue } from '../lib/cli/redact.js'

const fixtures = JSON.parse(
  readFileSync(new URL('./fixtures/logs-v171-samples.json', import.meta.url), 'utf8'),
)

test('LOGFX-01 parseCliEnvelope accepts V1.7.1 logs.access, logs.error, and logs.query success envelopes', () => {
  for (const [key, command, expectedCount] of [
    ['logsAccess', 'logs access', 10],
    ['logsError', 'logs error', 3],
    ['logsQuery', 'logs query', 1],
  ]) {
    const raw = JSON.stringify(fixtures[key])
    const env = parseCliEnvelope(raw, { command, exitCode: 0 })
    assert.equal(env.ok, true, key)
    assert.equal(env.parseFailed, undefined, key)
    assert.equal(env.data.records.length, expectedCount, key)
    assert.equal(typeof env.data.range_complete, 'boolean', key)
    assert.equal(typeof env.data.scan_truncated, 'boolean', key)
    assert.equal(typeof env.data.output_truncated, 'boolean', key)
    assert.equal(typeof env.data.truncated, 'boolean', key)
    assert.equal(typeof env.data.source.scanned_bytes, 'number', key)
  }
})

test('LOGFX-02 parseCliEnvelope preserves V1.7.1 log error envelopes and exit-code semantics', () => {
  for (const [key, command, exitCode, expectedCode] of [
    ['usageError', 'logs access', 2, 'USAGE_ERROR'],
    ['permissionDenied', 'logs access', 3, 'PERMISSION_DENIED'],
    ['symlinkError', 'logs access', 9, 'LOG_SOURCE_UNAVAILABLE'],
  ]) {
    const env = parseCliEnvelope(JSON.stringify(fixtures[key]), { command, exitCode })
    assert.equal(env.ok, false, key)
    assert.equal(env.parseFailed, undefined, key)
    assert.equal(env.error.code, expectedCode, key)
  }
})

test('LOGFX-03 fixtures capture limit truncation, missing file, rotated gap, and field clipping signals', () => {
  const limitData = fixtures.limitTruncated.data
  assert.equal(limitData.records.length, 3)
  assert.equal(limitData.limit, 3)
  // V1.7.1 CLI does NOT emit a limit-truncation flag when limit trims results.
  assert.equal(limitData.truncated, false)
  assert.equal(limitData.output_truncated, false)
  assert.equal(limitData.scan_truncated, false)

  const missingData = fixtures.missingFile.data
  assert.equal(fixtures.missingFile.ok, true)
  assert.deepEqual(missingData.records, [])
  assert.equal(missingData.source.scanned_bytes, 0)
  assert.equal(missingData.range_complete, false)

  const rotatedData = fixtures.rotatedGap.data
  assert.equal(rotatedData.range_complete, false)
  assert.equal(rotatedData.scan_truncated, false)

  const clipped = fixtures.oversizedClipped.data
  assert.equal(clipped.truncated, true)
  assert.equal(clipped.records[0].truncated, true)
  assert.equal(clipped.records[0].path.length, 1024)
  assert.equal(clipped.records[0].message.length, 1024)
})

test('LOGFX-04 plugin redactValue closes V1.7.1 CLI native redaction gaps while preserving business fields', () => {
  const sample = {
    records: [
      {
        time: '2026-12-29T22:33:56.640+08:00',
        kind: 'access',
        method: 'GET',
        host: 'sec.demo.test',
        status: 502,
        path: '/login?token=***&api_key=***&x-api-key=SYNTH_XKEY&session_id=SYNTH_SID&safe=1',
        message: 'Authorization: ***; Cookie: sid=SYNTH_CK; Set-Cookie: s=SYNTH_SC; X-API-Key: SYNTH_XK; password=SYNTH_PWD',
      },
      {
        time: '2026-12-29T22:35:56.640+08:00',
        kind: 'access',
        method: 'GET',
        host: 'sec.demo.test',
        status: 500,
        path: '/pem-unclosed',
        message: '-----BEGIN PRIVATE KEY-----\nSYNTH_UNCLOSED_PEM_BODY',
      },
    ],
    source: { file: 'access.log', scanned_bytes: 512 },
    range_complete: true,
    truncated: false,
  }
  const { value, redacted } = redactValue(sample)
  const text = JSON.stringify(value)
  assert.equal(redacted, true)
  for (const leaked of ['SYNTH_XKEY', 'SYNTH_SID', 'SYNTH_CK', 'SYNTH_SC', 'SYNTH_XK', 'SYNTH_PWD', 'SYNTH_UNCLOSED_PEM_BODY']) {
    assert.equal(text.includes(leaked), false, `secret leaked: ${leaked}`)
  }
  assert.equal(value.records[0].status, 502)
  assert.equal(value.records[0].method, 'GET')
  assert.equal(value.records[0].host, 'sec.demo.test')
  assert.equal(value.range_complete, true)
  assert.equal(value.source.scanned_bytes, 512)
  assert.equal(value.truncated, false)
})

test('LOGFX-05 FH-04A keeps logs commands blocked in production argv whitelist', () => {
  for (const cmd of ['logs access', 'logs error', 'logs query']) {
    assert.throws(
      () => buildCliArgv('/usr/bin/fast-https', cmd, []),
      (error) => error instanceof CliError && error.code === 'COMMAND_NOT_ALLOWED',
    )
  }
})
