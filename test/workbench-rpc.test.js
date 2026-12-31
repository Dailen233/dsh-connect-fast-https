/**
 * Unit tests for the protected read-only Host RPC bridge (`lib/workbench-rpc.js`).
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Config } from '../lib/config.js'
import { ServerRegistry } from '../lib/service.js'
import {
  attachWorkbenchRpc,
  createWorkbenchRpcHandler,
  WORKBENCH_RPC_CHANNEL,
  WORKBENCH_RPC_ENDPOINTS,
} from '../lib/workbench-rpc.js'

const ownerPeer = { principal: { kind: 'owner' } }
const guestPeer = { principal: { kind: 'viewer' } }

function makeRegistry({ respond, allowRead = true } = {}) {
  const calls = []
  const subprocess = {
    async resolveExecutable(bin) {
      return bin
    },
    spawn(options) {
      calls.push(options)
      const ac = new AbortController()
      if (options.signal?.aborted) ac.abort()
      const reply = respond ? respond(options) : { exitCode: 0, stdout: JSON.stringify({ ok: true, data: {} }), stderr: '' }
      return {
        done: Promise.resolve({ exitCode: reply.exitCode ?? 0 }),
        terminate() {},
        collected: {
          stdout: { readFrom: () => ({ text: reply.stdout ?? '', lossy: false }) },
          stderr: { readFrom: () => ({ text: reply.stderr ?? '', lossy: false }) },
        },
      }
    },
  }

  const config = Config({
    servers: [
      {
        id: 'ssh-alpha',
        label: 'Alpha Node',
        mode: 'ssh',
        cliPath: '/usr/bin/fast-https',
        ssh: {
          host: '127.0.0.1',
          port: 22229,
          user: 'secret-ops-user',
          privateKeyPath: '/home/lab/secret_id_ed25519',
          knownHostsFile: '/home/lab/known_hosts',
          connectTimeoutSecs: 10,
        },
        allow: { read: allowRead, writeConfig: false, lifecycle: false },
      },
      {
        id: 'ssh-hidden',
        label: 'Hidden Node',
        mode: 'ssh',
        cliPath: '/usr/bin/fast-https',
        ssh: {
          host: '127.0.0.1',
          port: 22230,
          user: 'hidden-user',
          privateKeyPath: '/home/lab/hidden_key',
          knownHostsFile: '/home/lab/known_hosts',
          connectTimeoutSecs: 10,
        },
        allow: { read: false, writeConfig: false, lifecycle: false },
      },
    ],
    defaultServer: 'ssh-alpha',
    maxReadBytes: 262144,
    commandTimeoutSecs: 30,
  })

  return { registry: new ServerRegistry({ config, subprocess: () => subprocess }), calls }
}

test('WBRPC-01 non-owner peers and missing peers are rejected with FORBIDDEN', async () => {
  const { registry, calls } = makeRegistry()
  const handler = createWorkbenchRpcHandler(registry)

  for (const peer of [undefined, null, {}, guestPeer]) {
    const res = await handler('servers/list', {}, new AbortController().signal, peer)
    assert.equal(res.ok, false)
    assert.equal(res.error.code, 'FORBIDDEN')
  }
  assert.equal(calls.length, 0)
})

test('WBRPC-02 unknown endpoints and write/path parameters are rejected before subprocess launch', async () => {
  const { registry, calls } = makeRegistry()
  const handler = createWorkbenchRpcHandler(registry)
  const signal = new AbortController().signal

  for (const ep of ['config/apply', 'service/restart', 'shell/exec', 'logs/query/../config']) {
    const res = await handler(ep, { server: 'ssh-alpha' }, signal, ownerPeer)
    assert.equal(res.ok, false)
    assert.equal(res.error.code, 'METHOD_NOT_FOUND')
  }

  for (const badPayload of [
    { server: 'ssh-alpha', action: 'access', file: '/etc/passwd' },
    { server: 'ssh-alpha', action: 'access', config: '/etc/fast-https/fast-https.json' },
    { server: 'ssh-alpha', action: 'access', logRoot: '/var/log' },
    { server: 'ssh-alpha', action: 'query' },
  ]) {
    const res = await handler('logs/query', badPayload, signal, ownerPeer)
    assert.equal(res.ok, false)
    assert.equal(res.error.code, 'INVALID_ARGUMENT')
  }
  assert.equal(calls.length, 0)
  assert.equal(WORKBENCH_RPC_ENDPOINTS.length, 11)
})

test('WBRPC-03 servers/list projects only authorized read-only public fields with zero secret paths', async () => {
  const { registry } = makeRegistry()
  const handler = createWorkbenchRpcHandler(registry)
  const res = await handler('servers/list', {}, new AbortController().signal, ownerPeer)

  assert.equal(res.ok, true)
  assert.equal(res.value.servers.length, 1)
  assert.equal(res.value.servers[0].id, 'ssh-alpha')
  assert.equal(res.value.servers[0].permissions.read, true)
  assert.equal(res.value.servers[0].permissions.writeConfig, false)
  assert.equal(res.value.servers[0].permissions.lifecycle, false)
  assert.equal(res.value.host.readonly, true)

  const serialized = JSON.stringify(res)
  assert.doesNotMatch(serialized, /ssh-hidden|secret_id_ed25519|secret-ops-user|known_hosts|22229/)
})

test('WBRPC-04 unknown and read-denied targets return indistinguishable SERVER_UNAVAILABLE', async () => {
  const { registry, calls } = makeRegistry()
  const handler = createWorkbenchRpcHandler(registry)
  const signal = new AbortController().signal

  const unknown = await handler('server/probe', { server: 'no-such-id' }, signal, ownerPeer)
  const denied = await handler('server/probe', { server: 'ssh-hidden' }, signal, ownerPeer)

  assert.equal(unknown.ok, false)
  assert.equal(denied.ok, false)
  assert.equal(unknown.error.code, 'SERVER_UNAVAILABLE')
  assert.equal(denied.error.code, 'SERVER_UNAVAILABLE')
  assert.equal(
    unknown.error.message.replace('no-such-id', '<ID>'),
    denied.error.message.replace('ssh-hidden', '<ID>'),
  )
  assert.equal(calls.length, 0)
})

test('WBRPC-05 logs/query forwards read-only query, preserves source_state & truncations, and respects abort', async () => {
  const { registry } = makeRegistry({
    respond: () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'logs.access',
        cli_version: 'V1.7.1',
        data: {
          records: [
            { kind: 'access', time: '2026-12-31T06:00:00Z', status: 502, method: 'GET', host: 'api.test', path: '/a?token=SECRET123' },
            { kind: 'access', time: '2026-12-31T06:01:00Z', status: 200, method: 'GET', host: 'api.test', path: '/b' },
          ],
          source: { file: 'access.log', scanned_bytes: 512 },
          time_range: {},
          range_complete: false,
          scan_truncated: false,
          output_truncated: false,
          truncated: false,
          limit: 2,
        },
        warnings: [],
      }),
      stderr: '',
    }),
  })
  const handler = createWorkbenchRpcHandler(registry)

  const res = await handler(
    'logs/query',
    { server: 'ssh-alpha', action: 'access', since: '30m', limit: 1 },
    new AbortController().signal,
    ownerPeer,
  )
  assert.equal(res.ok, true)
  assert.equal(res.value.success, true)
  assert.equal(res.value.server_id, 'ssh-alpha')
  assert.equal(res.value.data.source_state, 'scanned')
  assert.equal(res.value.data.limit_truncated, true)
  assert.equal(res.value.data.records.length, 1)
  assert.doesNotMatch(JSON.stringify(res), /SECRET123/)

  // Pre-aborted request stops immediately.
  const ac = new AbortController()
  ac.abort()
  const aborted = await handler('server/probe', { server: 'ssh-alpha' }, ac.signal, ownerPeer)
  assert.equal(aborted.ok, false)
  assert.equal(aborted.error.code, 'ABORTED')
})

test('WBRPC-06 attachWorkbenchRpc mounts via ctx.inject and safely skips stripped hosts', () => {
  const { registry } = makeRegistry()
  // Stripped host without inject() does not throw.
  assert.equal(attachWorkbenchRpc({}, registry), undefined)

  let registeredChannel = null
  let disposed = false
  const fakeCtx = {
    inject(deps, cb) {
      assert.deepEqual(deps, ['connection', 'webServer'])
      const effectCleanup = cb({
        get(name) {
          if (name === 'connection') {
            return {
              rpc: {
                handle(channel, handler) {
                  registeredChannel = channel
                  assert.equal(typeof handler, 'function')
                  return () => {
                    disposed = true
                  }
                },
              },
            }
          }
          return {}
        },
        effect(fn) {
          const cleanup = fn()
          cleanup?.()
        },
      })
      return effectCleanup
    },
  }

  attachWorkbenchRpc(fakeCtx, registry)
  assert.equal(registeredChannel, WORKBENCH_RPC_CHANNEL)
  assert.equal(disposed, true)
})

test('WBRPC-07 config/show applies defense-in-depth sanitized projection', async () => {
  const synthSecret = ['SYNTH', 'WB', 'API', 'KEY'].join('_')
  const { registry } = makeRegistry({
    respond: () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'config.show',
        request_id: null,
        data: {
          source: 'disk',
          config_file: '/etc/fast-https/fast-https.json',
          files: ['/etc/fast-https/fast-https.json', '/home/lab/.ssh/id_ed25519'],
          config: {
            log_root: '/var/log/fast-https',
            waf: { mode: 'monitor' },
            api_token: synthSecret,
            ssl_key_file: '/etc/fast-https/cert/site.key',
            nested: {
              cert_key_path: '/etc/fast-https/cert/priv.key',
              note: `Authorization: Bearer ${synthSecret}`,
            },
          },
          sites: [
            {
              name: 'lab-site',
              server: {
                server_name: 'lab.local',
                listen: [18081],
                private_key: '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----',
                key_path: '/etc/fast-https/cert/lab.key',
              },
            },
          ],
          extra_raw: 'should-not-pass-through',
        },
        warnings: [],
      }),
    }),
  })
  const handler = createWorkbenchRpcHandler(registry)
  const res = await handler('config/show', { server: 'ssh-alpha' }, undefined, ownerPeer)
  assert.equal(res.ok, true)
  assert.equal(res.value.success, true)
  const data = res.value.data
  assert.equal(data.projection_mode, 'sanitized-structured')
  assert.equal(data.redacted, true)
  assert.equal(Object.hasOwn(data, 'extra_raw'), false)
  assert.equal(Object.hasOwn(data.config, 'api_token'), false)
  assert.equal(Object.hasOwn(data.config, 'ssl_key_file'), false)
  assert.equal(Object.hasOwn(data.config.nested, 'cert_key_path'), false)
  assert.equal(Object.hasOwn(data.sites[0].server, 'private_key'), false)
  assert.equal(Object.hasOwn(data.sites[0].server, 'key_path'), false)
  const json = JSON.stringify(data)
  assert.doesNotMatch(json, new RegExp(synthSecret))
  assert.doesNotMatch(json, /id_ed25519|site\.key|priv\.key|lab\.key|BEGIN PRIVATE KEY/)
  assert.equal(data.files[1], '[redacted-path]')
  assert.equal(data.config.waf.mode, 'monitor')
})

test('WBRPC-08 site/show, cert/list, and cert/check strip key material and sensitive paths', async () => {
  const synthPem = 'SYNTH_PRIVATE_BODY_999'
  const replies = [
    {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'site.show',
        request_id: null,
        data: {
          name: 'lab-site',
          source: '/etc/fast-https/conf.d/lab-site.json',
          merged: false,
          server: {
            listen: [443],
            server_name: 'tls.example',
            tls: true,
            ssl_key: '/etc/fast-https/cert/tls.key',
            location: [{ url: '/', type: 'proxy', proxy_pass: 'http://127.0.0.1:8080' }],
          },
        },
        warnings: [],
      }),
    },
    {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'cert.list',
        request_id: null,
        data: {
          renew_before_days: 30,
          certificates: [
            {
              domain: 'tls.example',
              issuer: "Let's Encrypt",
              key_pem: `-----BEGIN PRIVATE KEY-----\n${synthPem}\n-----END PRIVATE KEY-----`,
              key_file: '/etc/fast-https/cert/tls.key',
              days_left: 42,
            },
          ],
        },
        warnings: [],
      }),
    },
    {
      exitCode: 0,
      stdout: JSON.stringify({
        ok: true,
        command: 'cert.check',
        request_id: null,
        data: {
          domain: 'tls.example',
          passed: true,
          status: 'valid',
          private_key_path: '/etc/fast-https/cert/tls.key',
        },
        warnings: [],
      }),
    },
  ]
  let idx = 0
  const { registry } = makeRegistry({ respond: () => replies[idx++] })
  const handler = createWorkbenchRpcHandler(registry)

  const siteRes = await handler('site/show', { server: 'ssh-alpha', name: 'lab-site' }, undefined, ownerPeer)
  assert.equal(siteRes.ok, true)
  assert.equal(Object.hasOwn(siteRes.value.data.server, 'ssl_key'), false)
  assert.equal(siteRes.value.data.redacted, true)
  assert.equal(siteRes.value.data.server.location[0].type, 'proxy')

  const certRes = await handler('cert/list', { server: 'ssh-alpha' }, undefined, ownerPeer)
  assert.equal(certRes.ok, true)
  assert.equal(Object.hasOwn(certRes.value.data.certificates[0], 'key_pem'), false)
  assert.equal(Object.hasOwn(certRes.value.data.certificates[0], 'key_file'), false)
  assert.doesNotMatch(JSON.stringify(certRes), new RegExp(synthPem))

  const checkRes = await handler('cert/check', { server: 'ssh-alpha', domain: 'tls.example' }, undefined, ownerPeer)
  assert.equal(checkRes.ok, true)
  assert.equal(Object.hasOwn(checkRes.value.data, 'private_key_path'), false)
  assert.equal(checkRes.value.data.passed, true)
})
