/**
 * SSH transport hardening and error-classification regression tests (SSH-01..SSH-22).
 *
 * Uses simulated subprocess stubs only — never connects to real remote hosts,
 * never reads user SSH keys or ~/.ssh/config, and never modifies known_hosts.
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { toolErrorMessage } from '@deepseek-ai/dsh-tools/pipeline'
import { apply, Config } from '../index.js'
import { ErrorCodes } from '../lib/cli/errors.js'
import { classifySshFailure, isHostKeyFailure, runCli } from '../lib/cli/run.js'
import { ServerRegistry } from '../lib/service.js'
import { createSshTarget, shellQuote, sshArgv, validateSshConfig } from '../lib/ssh-target.js'

const signal = new AbortController().signal

/**
 * Create a stubbed SSH subprocess with full call tracking.
 *
 * @param {(ctx: { argv: string[], index: number, signal?: AbortSignal }) => {
 *   exitCode?: number,
 *   stdout?: string,
 *   stderr?: string,
 *   stdoutLossy?: boolean,
 *   stderrLossy?: boolean,
 *   delayMs?: number,
 *   hang?: boolean,
 * }} handler
 * @param {{ resolveError?: Error, resolveDelayMs?: number }} [options]
 */
function createSshSubprocess(handler, options = {}) {
  /** @type {string[]} */
  const resolved = []
  /** @type {string[][]} */
  const calls = []
  let terminateCalls = 0

  return {
    resolved,
    calls,
    get terminateCalls() {
      return terminateCalls
    },
    async resolveExecutable(name, _env, execSignal) {
      resolved.push(name)
      if (options.resolveDelayMs) {
        await new Promise((resolve) => setTimeout(resolve, options.resolveDelayMs))
      }
      if (execSignal?.aborted) {
        throw new DOMException('aborted', 'AbortError')
      }
      if (options.resolveError) {
        throw options.resolveError
      }
      return `/usr/bin/${name}`
    },
    spawn({ argv, signal: spawnSignal }) {
      const index = calls.length
      calls.push([...argv])
      const outcome = handler({ argv, index, signal: spawnSignal })
      if (outcome.hang) {
        let finish = () => {}
        const done = new Promise((resolve) => {
          finish = () => resolve({ exitCode: null, signal: 'SIGTERM' })
        })
        spawnSignal?.addEventListener('abort', finish, { once: true })
        return {
          done,
          terminate() {
            terminateCalls += 1
            finish()
          },
          collected: {
            stdout: { readFrom: () => ({ text: outcome.stdout ?? '', nextOffset: 0, lossy: Boolean(outcome.stdoutLossy) }) },
            stderr: { readFrom: () => ({ text: outcome.stderr ?? '', nextOffset: 0, lossy: Boolean(outcome.stderrLossy) }) },
          },
        }
      }

      const done = outcome.delayMs
        ? new Promise((resolve) => setTimeout(() => resolve({ exitCode: outcome.exitCode ?? 0 }), outcome.delayMs))
        : Promise.resolve({ exitCode: outcome.exitCode ?? 0 })

      return {
        done,
        terminate() {
          terminateCalls += 1
        },
        collected: {
          stdout: { readFrom: () => ({ text: outcome.stdout ?? '', nextOffset: (outcome.stdout ?? '').length, lossy: Boolean(outcome.stdoutLossy) }) },
          stderr: { readFrom: () => ({ text: outcome.stderr ?? '', nextOffset: (outcome.stderr ?? '').length, lossy: Boolean(outcome.stderrLossy) }) },
        },
      }
    },
  }
}

/**
 * Helper to create a ServerRegistry with one or more SSH targets.
 */
function createRegistry(servers, subprocess, extraConfig = {}) {
  return new ServerRegistry({
    config: Config({ servers, ...extraConfig }),
    subprocess: () => subprocess,
  })
}

/**
 * Helper to mount the full plugin through `apply()` for DSH tool execute/render tests.
 */
function mountPlugin(servers, subprocess, extraConfig = {}) {
  const registered = new Map()
  const effects = []
  const ctx = {
    registered,
    tools: {
      register(definition) {
        registered.set(definition.name, definition)
        return () => registered.delete(definition.name)
      },
    },
    effect(factory) {
      effects.push(factory())
    },
    get(service) {
      return service === 'subprocess' ? subprocess : undefined
    },
    logger() {
      return { info() {}, warn() {}, error() {} }
    },
    teardown() {
      for (const dispose of effects) if (typeof dispose === 'function') dispose()
    },
  }
  apply(ctx, Config({ servers, ...extraConfig }))
  return ctx
}

function sshServer(overrides = {}) {
  return {
    id: 'edge-1',
    label: 'Edge SSH 1',
    mode: 'ssh',
    cliPath: '/usr/bin/fast-https',
    ssh: {
      host: 'edge-1.example.org',
      port: 22,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: '',
      privateKeyPath: '',
      passwordEnv: '',
      passphraseEnv: '',
      extraArgs: [],
      ...(overrides.ssh ?? {}),
    },
    allow: { read: true, writeConfig: false, lifecycle: false, ...(overrides.allow ?? {}) },
    ...Object.fromEntries(Object.entries(overrides).filter(([k]) => k !== 'ssh' && k !== 'allow')),
  }
}

function extractOptionValues(argv) {
  const opts = []
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--') break
    if (argv[i] === '-o' && i + 1 < argv.length) {
      opts.push(argv[i + 1])
      i += 1
    }
  }
  return opts
}

test('SSH-01 legal remote command argv structure, quoting, and host compatibility (domain, IPv4, IPv6, alias)', () => {
  const remoteArgv = ['/usr/bin/fast-https', 'site', 'show', "demo'site; uname -a", '--json']
  const argv = sshArgv({
    host: 'edge-1.example.org',
    port: 2222,
    user: 'fhreader',
    connectTimeoutSecs: 15,
    knownHostsFile: '/etc/fast-https-ops/known_hosts',
    privateKeyPath: '/etc/fast-https-ops/id_ed25519',
    passwordEnv: '',
    passphraseEnv: '',
    extraArgs: [],
  }, remoteArgv)

  const sep = argv.indexOf('--')
  assert.ok(sep > 0, 'must separate ssh options from target and remote command using --')
  assert.equal(argv[sep + 1], 'fhreader@edge-1.example.org')
  assert.deepEqual(argv.slice(sep + 2), remoteArgv.map(shellQuote))
  assert.ok(argv.slice(0, sep).includes('-p'))
  assert.equal(argv[argv.indexOf('-p') + 1], '2222')
  assert.ok(extractOptionValues(argv).includes('IdentityFile=/etc/fast-https-ops/id_ed25519'))
  assert.equal(argv.slice(0, sep)[argv.slice(0, sep).indexOf('-F') + 1], 'none')

  // Default port 22 omits -p so SSH aliases with custom Port in ssh_config remain compatible.
  for (const host of ['lab.example.org', '192.0.2.10', '2001:db8::1', 'fe80::1%eth0', 'prod-edge-alias']) {
    const compatArgv = sshArgv({
      host,
      port: 22,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: '',
      privateKeyPath: '',
      extraArgs: [],
    }, ['fast-https', 'service', 'version', '--json'])
    const mark = compatArgv.indexOf('--')
    assert.equal(compatArgv[mark + 1], `fhreader@${host}`)
    assert.equal(compatArgv.slice(0, mark).includes('-p'), false)
  }
})

test('SSH-02 strict host key checking and hardened non-interactive OpenSSH options', () => {
  const argv = sshArgv({
    host: '192.0.2.10',
    port: 22,
    user: 'fhreader',
    connectTimeoutSecs: 10,
    knownHostsFile: '/var/lib/ops/known_hosts',
    privateKeyPath: '',
    extraArgs: [],
  }, ['fast-https', 'service', 'status', '--json'])

  const opts = extractOptionValues(argv)
  for (const required of [
    'ConnectTimeout=10',
    'StrictHostKeyChecking=yes',
    'BatchMode=yes',
    'PasswordAuthentication=no',
    'KbdInteractiveAuthentication=no',
    'ForwardAgent=no',
    'ClearAllForwardings=yes',
    'RequestTTY=no',
    'ControlMaster=no',
    'ControlPath=none',
    'PermitLocalCommand=no',
    'UserKnownHostsFile=/var/lib/ops/known_hosts',
  ]) {
    assert.ok(opts.includes(required), `expected OpenSSH option ${required}`)
  }

  for (const bypassPath of ['/dev/null', '//dev/null', 'none', 'NONE', '/tmp/kh /dev/null', '/tmp/kh none']) {
    assert.throws(
      () => sshArgv({
        host: '192.0.2.10',
        port: 22,
        user: 'fhreader',
        connectTimeoutSecs: 10,
        knownHostsFile: bypassPath,
        privateKeyPath: '',
        extraArgs: [],
      }, ['fast-https', 'service', 'version', '--json']),
      /knownHostsFile|host key/i,
      `must reject knownHostsFile bypass: ${bypassPath}`,
    )
  }

  assert.throws(
    () => sshArgv({
      host: '192.0.2.10',
      port: 22,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: '',
      privateKeyPath: '',
      extraArgs: ['-o', 'StrictHostKeyChecking=accept-new'],
    }, ['fast-https', 'service', 'version', '--json']),
    /host key checking/i,
  )
})

test('SSH-03 unknown host key fails with CONNECTION_FAILED and stops subsequent info/discover commands', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: "The authenticity of host '192.0.2.10 (192.0.2.10)' can't be established.\nED25519 key fingerprint is SHA256:abcdef.\nHost key verification failed.\n",
  }))
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.info('edge-1', signal)

  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.match(res.error.message, /host key/i)
  assert.equal(res.error.message.includes('192.0.2.10'), false)
  assert.equal(subprocess.calls.length, 1, 'must stop immediately without issuing config path')
})

test('SSH-04 changed host key fails with CONNECTION_FAILED, identifies key change, redacts known_hosts path, and stops', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: [
      '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@',
      '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @',
      '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@',
      'Offending ED25519 key in /home/secret-admin/.ssh/known_hosts:42',
      'Host key verification failed.',
    ].join('\n'),
  }))
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.info('edge-1', signal)

  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.match(res.error.message, /changed|mismatch/i)
  assert.equal(res.error.message.includes('/home/secret-admin'), false)
  assert.equal(res.error.message.includes('known_hosts:42'), false)
  assert.equal(subprocess.calls.length, 1)
  assert.equal(isHostKeyFailure('REMOTE HOST IDENTIFICATION HAS CHANGED!'), true)
})

test('SSH-05 DNS resolution failure maps to CONNECTION_FAILED without leaking internal hostname', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: 'ssh: Could not resolve hostname internal-secret.corp.local: Name or service not known\n',
  }))
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.probe('edge-1', signal)

  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.match(res.error.message, /DNS|resolve/i)
  assert.equal(res.error.message.includes('internal-secret.corp.local'), false)
})

test('SSH-06 connection refused (external review scenario 1) maps to CONNECTION_FAILED instead of INVALID_ARGUMENT', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: 'ssh: connect to host 192.0.2.10 port 22: Connection refused\n',
  }))
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.serviceStatus('edge-1', signal)

  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.match(res.error.message, /refused/i)
  assert.equal(res.error.message.includes('192.0.2.10'), false)
})

test('SSH-07 SSH connect timeout (external review scenario 2) maps to CONNECTION_FAILED instead of INVALID_ARGUMENT', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: 'ssh: connect to host 192.0.2.10 port 22: Connection timed out\n',
  }))
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.serviceStatus('edge-1', signal)

  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.match(res.error.message, /timed out/i)
  assert.equal(res.error.message.includes('192.0.2.10'), false)
})

test('SSH-08 network unreachable and unexpected disconnect map to CONNECTION_FAILED', async () => {
  for (const [stderr, expectedPattern] of [
    ['ssh: connect to host 198.51.100.5 port 22: Network is unreachable\n', /unreachable|route/i],
    ['ssh: connect to host 198.51.100.5 port 22: No route to host\n', /unreachable|route/i],
    ['Connection closed by remote host\n', /closed|interrupted|disconnect/i],
    ['kex_exchange_identification: read: Connection reset by peer\n', /closed|interrupted|disconnect/i],
    ['client_loop: send disconnect: Broken pipe\n', /closed|interrupted|disconnect/i],
  ]) {
    const subprocess = createSshSubprocess(() => ({ exitCode: 255, stdout: '', stderr }))
    const registry = createRegistry([sshServer()], subprocess)
    const res = await registry.serviceStatus('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'edge-1')
    assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
    assert.match(res.error.message, expectedPattern)
    assert.equal(res.error.message.includes('198.51.100.5'), false)
  }
})

test('SSH-09 public key authentication failure maps to PERMISSION_DENIED without exposing key paths', async () => {
  for (const stderr of [
    'fhreader@192.0.2.10: Permission denied (publickey).\n',
    'Permission denied (publickey,keyboard-interactive).\n',
    'Received disconnect from 192.0.2.10 port 22:2: Too many authentication failures\n',
    'Load key "/home/secret/.ssh/prod_ed25519": bad permissions\nPermission denied (publickey).\n',
  ]) {
    const subprocess = createSshSubprocess(() => ({ exitCode: 255, stdout: '', stderr }))
    const registry = createRegistry([sshServer()], subprocess)
    const res = await registry.probe('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'edge-1')
    assert.equal(res.error.code, ErrorCodes.PERMISSION_DENIED)
    assert.match(res.error.message, /authentication|public key/i)
    assert.equal(res.error.message.includes('/home/secret/.ssh/prod_ed25519'), false)
    assert.equal(res.error.message.includes('192.0.2.10'), false)
  }
})

test('SSH-10 missing local ssh executable maps to CONNECTION_FAILED with zero spawns and no host leak', async () => {
  const enoent = Object.assign(new Error('spawn ssh ENOENT PATH=/secret/bin token=secret-tok'), { code: 'ENOENT' })
  const subprocess = createSshSubprocess(() => assert.fail('spawn must not run'), { resolveError: enoent })
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.probe('edge-1', signal)

  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.match(res.error.message, /local ssh/i)
  assert.equal(res.error.message.includes('/secret/bin'), false)
  assert.equal(res.error.message.includes('secret-tok'), false)
  assert.equal(subprocess.calls.length, 0)
})

test('SSH-11 missing remote fast-https executable (external review scenario 3) maps to CLI_NOT_FOUND', async () => {
  for (const stderr of [
    'bash: line 1: fast-https: command not found\n',
    'sh: 1: /usr/bin/fast-https: not found\n',
    'zsh:1: no such file or directory: /opt/custom/fast-https\n',
    '',
  ]) {
    const subprocess = createSshSubprocess(() => ({ exitCode: 127, stdout: '', stderr }))
    const registry = createRegistry([sshServer()], subprocess)
    const res = await registry.probe('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'edge-1')
    assert.equal(res.error.code, 'CLI_NOT_FOUND')
    assert.match(res.error.message, /remote fast-https/i)
    assert.equal(res.error.message.includes('/opt/custom/fast-https'), false)
  }
})

test('SSH-12 remote CLI permission denied (126) maps to PERMISSION_DENIED and unsupported CLI maps to CAPABILITY_UNAVAILABLE', async () => {
  const permSubprocess = createSshSubprocess(() => ({
    exitCode: 126,
    stdout: '',
    stderr: 'bash: /usr/local/secret/fast-https: Permission denied\n',
  }))
  const permRegistry = createRegistry([sshServer()], permSubprocess)
  const permRes = await permRegistry.serviceStatus('edge-1', signal)
  assert.equal(permRes.success, false)
  assert.equal(permRes.server_id, 'edge-1')
  assert.equal(permRes.error.code, ErrorCodes.PERMISSION_DENIED)
  assert.match(permRes.error.message, /remote fast-https/i)
  assert.equal(permRes.error.message.includes('/usr/local/secret/fast-https'), false)

  for (const [exitCode, stderr] of [
    [1, 'Error: unknown command "runtime" for "fast-https"\n'],
    [2, 'Error: unknown flag: --json\n'],
    [1, 'flag provided but not defined: -json\n'],
  ]) {
    const unsupSubprocess = createSshSubprocess(() => ({ exitCode, stdout: '', stderr }))
    const unsupRegistry = createRegistry([sshServer()], unsupSubprocess)
    const unsupRes = await unsupRegistry.runtimeStatus('edge-1', signal)
    assert.equal(unsupRes.success, false)
    assert.equal(unsupRes.server_id, 'edge-1')
    assert.equal(unsupRes.error.code, 'CAPABILITY_UNAVAILABLE')
    assert.match(unsupRes.error.message, /does not support|version/i)
  }
})

test('SSH-13 valid Fast-Https business error codes are preserved even when stderr has noisy SSH-like text', async () => {
  for (const [exitCode, code, message, stderr] of [
    [5, 'CONFIG_INVALID', 'missing certificate file', 'lookup upstream: Name or service not known\n'],
    [9, 'NOT_FOUND', 'domain not found', 'Warning: connection refused to secondary peer\n'],
    [11, 'NOT_SUPPORTED', 'runtime endpoint disabled', 'Permission denied reading optional cache\n'],
  ]) {
    const subprocess = createSshSubprocess(() => ({
      exitCode,
      stdout: JSON.stringify({
        ok: false,
        command: 'config.validate',
        request_id: null,
        error: { code, message },
      }),
      stderr,
    }))
    const registry = createRegistry([sshServer()], subprocess)
    const res = await registry.configTest('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'edge-1')
    assert.equal(res.error.code, code)
    assert.equal(res.error.message, message)
  }
})

test('SSH-14 business stdout containing SSH diagnostic phrases is never misclassified as SSH error', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 0,
    stdout: JSON.stringify({
      ok: true,
      command: 'service.status',
      request_id: null,
      data: {
        status: 'running',
        note: 'Host key verification failed; Connection refused; Connection timed out; Permission denied (publickey); command not found; Name or service not known',
      },
      warnings: [],
    }),
    stderr: 'Warning: Permanently added notice from ssh banner\n',
  }))
  const registry = createRegistry([sshServer()], subprocess)
  const res = await registry.serviceStatus('edge-1', signal)

  assert.equal(res.success, true)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.data.status, 'running')
  assert.match(res.data.note, /Host key verification failed/)
})

test('SSH-15 invalid port, connectTimeoutSecs, host, user, paths, extraArgs, and cliPath are rejected', () => {
  const base = {
    host: 'edge.example.org',
    port: 22,
    user: 'fhreader',
    connectTimeoutSecs: 10,
    knownHostsFile: '',
    privateKeyPath: '',
    passwordEnv: '',
    passphraseEnv: '',
    extraArgs: [],
  }

  for (const port of [0, -1, 65536, 22.5, Number.NaN, Number.POSITIVE_INFINITY, '22']) {
    assert.throws(() => validateSshConfig({ ...base, port }, 'edge-1'), /port/i, `port ${String(port)} must be rejected`)
    assert.throws(() => sshArgv({ ...base, port }, ['fast-https', 'service', 'version', '--json']), /port/i)
  }

  for (const connectTimeoutSecs of [0, -5, 301, 1.5, Number.NaN, Number.POSITIVE_INFINITY, '10']) {
    assert.throws(() => validateSshConfig({ ...base, connectTimeoutSecs }, 'edge-1'), /connectTimeoutSecs/i, `timeout ${String(connectTimeoutSecs)} must be rejected`)
    assert.throws(() => sshArgv({ ...base, connectTimeoutSecs }, ['fast-https', 'service', 'version', '--json']), /connectTimeoutSecs/i)
  }

  for (const host of ['', '   ', ' bad.example', 'bad host', 'bad\nhost', 'bad\x00host', '-oProxyCommand=id', 'root@example.org', 'a/b']) {
    assert.throws(() => validateSshConfig({ ...base, host }, 'edge-1'), /host/i, `host ${JSON.stringify(host)} must be rejected`)
  }

  for (const user of ['', '   ', ' ops', 'ops user', 'ops\nroot', 'ops\x00', '-root', 'a@b', 'a:b', 'a/b']) {
    assert.throws(() => validateSshConfig({ ...base, user }, 'edge-1'), /user/i, `user ${JSON.stringify(user)} must be rejected`)
  }

  for (const privateKeyPath of ['   ', '/etc/key\nnext', '/etc/key\x00']) {
    assert.throws(() => validateSshConfig({ ...base, privateKeyPath }, 'edge-1'), /privateKeyPath/i)
  }

  for (const knownHostsFile of ['   ', '/etc/kh\nnext', '/etc/kh\x00', '/dev/null', 'none']) {
    assert.throws(() => validateSshConfig({ ...base, knownHostsFile }, 'edge-1'), /knownHostsFile|host key/i)
  }

  assert.throws(() => validateSshConfig({ ...base, extraArgs: ['-v'] }, 'edge-1'), /Custom SSH arguments/i)

  // Invalid cliPath with control characters must be rejected before spawning
  assert.throws(
    () => createSshTarget({
      config: sshServer({ cliPath: '/usr/bin/fast-https\nrm -rf /' }),
      subprocess: () => createSshSubprocess(() => assert.fail('must not spawn')),
      limits: { maxReadBytes: 4096, commandTimeoutSecs: 10 },
    }),
    /cliPath/i,
  )

  // Validation errors must not echo raw sensitive paths, hosts, or users
  assert.throws(
    () => validateSshConfig({ ...base, privateKeyPath: '/secret/private/key\nline2' }, 'edge-1'),
    (error) => /privateKeyPath/i.test(error.message) && !error.message.includes('/secret/private/key'),
  )
  assert.throws(
    () => validateSshConfig({ ...base, host: 'secret.internal\nHost *' }, 'edge-1'),
    (error) => /host/i.test(error.message) && !error.message.includes('secret.internal'),
  )
})

test('SSH-16 invalid connection config and passwordEnv trigger zero external side effects and tools cannot override ssh params', async () => {
  const subprocess = createSshSubprocess(() => assert.fail('must never spawn'))

  assert.throws(
    () => createRegistry([sshServer({ ssh: { port: 70000 } })], subprocess),
    /port/i,
  )
  assert.throws(
    () => createRegistry([sshServer({ ssh: { connectTimeoutSecs: 0 } })], subprocess),
    /connectTimeoutSecs/i,
  )
  assert.equal(subprocess.resolved.length, 0)
  assert.equal(subprocess.calls.length, 0)

  // Declared passwordEnv refuses before resolveExecutable/spawn
  const pwRegistry = createRegistry([sshServer({ ssh: { passwordEnv: 'SSH_SECRET_PW' } })], subprocess)
  await assert.rejects(() => pwRegistry.probe('edge-1', signal), /password authentication is not supported/i)
  assert.equal(subprocess.resolved.length, 0)
  assert.equal(subprocess.calls.length, 0)

  // Tool layer cannot accept or override host/port/user/cliPath/privateKeyPath/extraArgs
  const okSubprocess = createSshSubprocess(() => ({
    exitCode: 0,
    stdout: JSON.stringify({
      ok: true,
      command: 'service.version',
      request_id: null,
      data: { cli_version: 'V1.7.1', server_version: null },
      warnings: [],
    }),
  }))
  const ctx = mountPlugin([sshServer()], okSubprocess)
  try {
    const serverTool = ctx.registered.get('fast_https_server')
    const propNames = Object.keys(serverTool.parameters.properties ?? {})
    for (const forbidden of ['host', 'port', 'user', 'ssh', 'cliPath', 'privateKeyPath', 'knownHostsFile', 'extraArgs']) {
      assert.equal(propNames.includes(forbidden), false)
    }
    // Even if extra fields are passed at runtime, ssh argv uses only admin-configured values
    const res = await serverTool.execute({
      action: 'probe',
      server: 'edge-1',
      host: 'attacker.example',
      user: 'root',
      cliPath: '/bin/sh',
    }, { signal })
    assert.equal(res.success, true)
    assert.ok(okSubprocess.calls[0].includes('fhreader@edge-1.example.org'))
    assert.equal(okSubprocess.calls[0].some((arg) => arg.includes('attacker.example') || arg.includes('/bin/sh')), false)
  } finally {
    ctx.teardown()
  }
})

test('SSH-17 explicit privateKeyPath enforces IdentitiesOnly=yes while omitted key keeps ssh-agent compatibility', () => {
  const withKey = sshArgv({
    host: 'edge-1.example.org',
    port: 22,
    user: 'fhreader',
    connectTimeoutSecs: 10,
    knownHostsFile: '',
    privateKeyPath: '/etc/ops/edge-1.key',
    extraArgs: [],
  }, ['fast-https', 'service', 'version', '--json'])
  const withKeyOpts = extractOptionValues(withKey)
  assert.equal(withKey[withKey.indexOf('-F') + 1], 'none')
  assert.ok(withKeyOpts.includes('IdentitiesOnly=yes'))
  assert.ok(withKeyOpts.includes('IdentityAgent=none'))
  assert.ok(withKeyOpts.includes('CertificateFile=none'))
  assert.ok(withKeyOpts.includes('IdentityFile=/etc/ops/edge-1.key'))
  assert.ok(withKeyOpts.includes('ForwardAgent=no'))
  assert.ok(withKeyOpts.includes('ControlMaster=no'))
  assert.ok(withKeyOpts.includes('ControlPath=none'))

  const agentMode = sshArgv({
    host: 'edge-2.example.org',
    port: 22,
    user: 'fhreader',
    connectTimeoutSecs: 10,
    knownHostsFile: '',
    privateKeyPath: '',
    extraArgs: [],
  }, ['fast-https', 'service', 'version', '--json'])
  const agentOpts = extractOptionValues(agentMode)
  assert.equal(agentMode.slice(0, agentMode.indexOf('--')).includes('-F'), false)
  assert.equal(agentOpts.includes('IdentitiesOnly=yes'), false, 'must keep ssh-agent compatibility when privateKeyPath is unset')
  assert.equal(agentOpts.some((opt) => opt.startsWith('IdentityFile=')), false)
  assert.equal(agentMode.includes('-i'), false)
  assert.ok(agentOpts.includes('ForwardAgent=no'))
  assert.ok(agentOpts.includes('ControlMaster=no'))
  assert.ok(agentOpts.includes('ControlPath=none'))
})

test('SSH-18 user abort and overall timeout preserve AbortError / OPERATION_TIMEOUT without claiming remote exit', { timeout: 5000 }, async () => {
  // 1. Pre-aborted signal -> AbortError, 0 calls
  const preSubprocess = createSshSubprocess(() => assert.fail('must not spawn'))
  const preRegistry = createRegistry([sshServer()], preSubprocess)
  const preCtrl = new AbortController()
  preCtrl.abort()
  await assert.rejects(
    () => preRegistry.probe('edge-1', preCtrl.signal),
    (error) => error instanceof Error && error.name === 'AbortError',
  )
  assert.equal(preSubprocess.calls.length, 0)

  // 2. In-flight abort -> AbortError, terminates local ssh once, does not falsely claim remote command stopped
  const abortSubprocess = createSshSubprocess(() => ({ hang: true }))
  const abortRegistry = createRegistry([sshServer()], abortSubprocess, { commandTimeoutSecs: 5 })
  const midCtrl = new AbortController()
  setTimeout(() => midCtrl.abort(), 15)
  await assert.rejects(
    () => abortRegistry.serviceStatus('edge-1', midCtrl.signal),
    (error) => error instanceof Error
      && error.name === 'AbortError'
      && error.terminationState === 'local-exited'
      && /remote command exit is unknown/i.test(error.message),
  )
  assert.equal(abortSubprocess.calls.length, 1)

  // 3. Unresponsive local ssh process on abort -> bounded AbortError with hostResponded=false
  const { spawnCollected } = await import('../lib/cli/spawn.js')
  const stuckCtrl = new AbortController()
  let stuckTerminate = 0
  const stuckSubprocess = {
    spawn() {
      return {
        done: new Promise(() => {}),
        terminate() { stuckTerminate += 1 },
        collected: {
          stdout: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
          stderr: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
        },
      }
    },
  }
  setTimeout(() => stuckCtrl.abort(), 10)
  await assert.rejects(
    () => spawnCollected({
      subprocess: stuckSubprocess,
      argv: ['/usr/bin/ssh', '--', 'fhreader@edge-1.example.org', "'fast-https'"],
      cwd: process.cwd(),
      signal: stuckCtrl.signal,
      maxReadBytes: 4096,
      timeoutSecs: 5,
      graceMs: 15,
      remoteTransport: true,
    }),
    (error) => error instanceof Error
      && error.name === 'AbortError'
      && error.hostResponded === false
      && error.terminationState === 'grace-timeout'
      && /local SSH and remote command exit states are unknown/i.test(error.message),
  )
  assert.equal(stuckTerminate, 1)

  // 4. Overall command timeout -> OPERATION_TIMEOUT, terminates local ssh once, does not claim remote process exited
  const timeoutSubprocess = createSshSubprocess(() => ({ hang: true }))
  const timeoutRegistry = createRegistry([sshServer()], timeoutSubprocess, { commandTimeoutSecs: 0.02 })
  const timedOut = await timeoutRegistry.serviceStatus('edge-1', signal)
  assert.equal(timedOut.success, false)
  assert.equal(timedOut.server_id, 'edge-1')
  assert.equal(timedOut.error.code, ErrorCodes.OPERATION_TIMEOUT)
  assert.match(timedOut.error.message, /remote command exit is unknown/i)
  assert.equal(timeoutSubprocess.calls.length, 1)
  assert.equal(timeoutSubprocess.terminateCalls, 1)
})

test('SSH-19 SSH exception messages and tool render redact secrets, key paths, tokens, and preserve server_id', async () => {
  const secretMarkers = [
    '/etc/private/secret_ed25519',
    '/var/secret/known_hosts',
    'SYNTH_SSH_TOKEN_999',
    'SYNTH_PEM_BODY_888',
    '10.99.88.77',
    'secret-pass-777',
  ]
  const leakyStderr = [
    'Load key "/etc/private/secret_ed25519": bad permissions',
    'Offending key in /var/secret/known_hosts:7',
    'Authorization: Bearer SYNTH_SSH_TOKEN_999',
    '-----BEGIN PRIVATE KEY-----\nSYNTH_PEM_BODY_888\n-----END PRIVATE KEY-----',
    'ssh: connect to host 10.99.88.77 port 22: Permission denied (publickey).',
    'password="secret-pass-777"',
  ].join('\n')

  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: leakyStderr,
  }))
  const ctx = mountPlugin([sshServer({
    id: 'prod-ssh-a',
    ssh: {
      host: '10.99.88.77',
      user: 'fhreader',
      knownHostsFile: '/var/secret/known_hosts',
      privateKeyPath: '/etc/private/secret_ed25519',
    },
  })], subprocess)

  try {
    const svcTool = ctx.registered.get('fast_https_service')
    const result = await svcTool.execute({ action: 'status', server: 'prod-ssh-a' }, { signal })
    const rendered = svcTool.output.render({ action: 'status', server: 'prod-ssh-a' }, result)[0].text

    assert.equal(result.success, false)
    assert.equal(result.server_id, 'prod-ssh-a')
    assert.equal(result.error.code, ErrorCodes.CONNECTION_FAILED)
    assert.match(rendered, /\[untrusted data\]/)
    assert.match(rendered, /prod-ssh-a: CONNECTION_FAILED/)

    const combined = JSON.stringify(result) + '\n' + rendered
    for (const marker of secretMarkers) {
      assert.equal(combined.includes(marker), false, `SSH error leaked marker: ${marker}`)
    }
  } finally {
    ctx.teardown()
  }
})

test('SSH-20 interleaved multi-SSH executions keep identity, options, failures, and server_id strictly isolated', async () => {
  const subprocess = createSshSubprocess(({ argv }) => {
    const sep = argv.indexOf('--')
    const dest = argv[sep + 1]
    if (dest === 'ops-a@alpha.example.org') {
      return {
        delayMs: 35,
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          command: 'service.status',
          request_id: null,
          data: { status: 'running', node: 'alpha' },
          warnings: [],
        }),
      }
    }
    if (dest === 'ops-b@beta.example.org') {
      return {
        delayMs: 5,
        exitCode: 255,
        stdout: '',
        stderr: 'ssh: connect to host beta.example.org port 2222: Connection refused\n',
      }
    }
    if (dest === 'ops-c@gamma.example.org') {
      return {
        delayMs: 15,
        exitCode: 0,
        stdout: JSON.stringify({
          ok: true,
          command: 'service.status',
          request_id: null,
          data: { status: 'stopped', node: 'gamma' },
          warnings: [],
        }),
      }
    }
    throw new Error(`unexpected destination: ${dest}`)
  })

  const registry = createRegistry([
    sshServer({
      id: 'ssh-alpha',
      ssh: {
        host: 'alpha.example.org',
        user: 'ops-a',
        port: 22,
        privateKeyPath: '/etc/keys/alpha.key',
        knownHostsFile: '/etc/kh/alpha',
      },
    }),
    sshServer({
      id: 'ssh-beta',
      ssh: {
        host: 'beta.example.org',
        user: 'ops-b',
        port: 2222,
        privateKeyPath: '/etc/keys/beta.key',
        knownHostsFile: '/etc/kh/beta',
      },
    }),
    sshServer({
      id: 'ssh-gamma',
      ssh: {
        host: 'gamma.example.org',
        user: 'ops-c',
        port: 22,
        privateKeyPath: '',
        knownHostsFile: '',
      },
    }),
  ], subprocess)

  const [resA, resB, resC] = await Promise.all([
    registry.serviceStatus('ssh-alpha', signal),
    registry.serviceStatus('ssh-beta', signal),
    registry.serviceStatus('ssh-gamma', signal),
  ])

  assert.equal(resA.success, true)
  assert.equal(resA.server_id, 'ssh-alpha')
  assert.equal(resA.data.node, 'alpha')

  assert.equal(resB.success, false)
  assert.equal(resB.server_id, 'ssh-beta')
  assert.equal(resB.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.equal(resB.error.message.includes('alpha'), false)
  assert.equal(resB.error.message.includes('beta.example.org'), false)

  assert.equal(resC.success, true)
  assert.equal(resC.server_id, 'ssh-gamma')
  assert.equal(resC.data.node, 'gamma')

  // Verify each call carried only its own key and known_hosts
  const alphaCall = subprocess.calls.find((c) => c.includes('ops-a@alpha.example.org'))
  const betaCall = subprocess.calls.find((c) => c.includes('ops-b@beta.example.org'))
  const gammaCall = subprocess.calls.find((c) => c.includes('ops-c@gamma.example.org'))

  assert.ok(alphaCall.includes('IdentityFile=/etc/keys/alpha.key'))
  assert.equal(alphaCall.some((arg) => arg.includes('/etc/keys/beta.key')), false)
  assert.ok(alphaCall.includes('IdentitiesOnly=yes'))
  assert.ok(alphaCall.includes('IdentityAgent=none'))
  assert.ok(alphaCall.includes('UserKnownHostsFile=/etc/kh/alpha'))

  assert.ok(betaCall.includes('IdentityFile=/etc/keys/beta.key'))
  assert.equal(betaCall.some((arg) => arg.includes('/etc/keys/alpha.key')), false)
  assert.ok(betaCall.includes('IdentitiesOnly=yes'))
  assert.ok(betaCall.includes('IdentityAgent=none'))
  assert.ok(betaCall.includes('UserKnownHostsFile=/etc/kh/beta'))

  assert.equal(gammaCall.includes('-i'), false)
  assert.equal(gammaCall.includes('IdentitiesOnly=yes'), false)
  assert.equal(gammaCall.some((arg) => arg.includes('/etc/keys/')), false)
})

test('SSH-21 truncated stdout and truncated stderr never leak split secrets while keeping accurate classification', async () => {
  // 1. Truncated stdout -> INVALID_ARGUMENT, never leaks payload
  const truncOutSub = createSshSubprocess(() => ({
    exitCode: 0,
    stdout: '{"ok":true,"data":{"token":"TRUNCATED_OUT_SECRET_111"',
    stdoutLossy: true,
    stderr: '',
  }))
  const resOut = await createRegistry([sshServer()], truncOutSub).configShow('edge-1', signal)
  assert.equal(resOut.success, false)
  assert.equal(resOut.server_id, 'edge-1')
  assert.equal(resOut.error.code, ErrorCodes.INVALID_ARGUMENT)
  assert.equal(JSON.stringify(resOut).includes('TRUNCATED_OUT_SECRET_111'), false)

  // 2. Truncated stderr with exit 255 -> CONNECTION_FAILED, omits raw stderr tail
  const trunc255Sub = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: 'SPLIT_KEY_TAIL_222 ssh: connect to host 10.1.2.3: Connection refused',
    stderrLossy: true,
  }))
  const res255 = await createRegistry([sshServer()], trunc255Sub).probe('edge-1', signal)
  assert.equal(res255.success, false)
  assert.equal(res255.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.equal(JSON.stringify(res255).includes('SPLIT_KEY_TAIL_222'), false)

  // 3. Truncated stderr with exit 127 -> CLI_NOT_FOUND, omits raw stderr tail
  const trunc127Sub = createSshSubprocess(() => ({
    exitCode: 127,
    stdout: '',
    stderr: 'SPLIT_KEY_TAIL_333 fast-https: command not found',
    stderrLossy: true,
  }))
  const res127 = await createRegistry([sshServer()], trunc127Sub).probe('edge-1', signal)
  assert.equal(res127.success, false)
  assert.equal(res127.error.code, 'CLI_NOT_FOUND')
  assert.equal(JSON.stringify(res127).includes('SPLIT_KEY_TAIL_333'), false)

  // 4. Truncated stderr with exit 126 -> PERMISSION_DENIED, omits raw stderr tail
  const trunc126Sub = createSshSubprocess(() => ({
    exitCode: 126,
    stdout: '',
    stderr: 'SPLIT_KEY_TAIL_444 permission denied',
    stderrLossy: true,
  }))
  const res126 = await createRegistry([sshServer()], trunc126Sub).probe('edge-1', signal)
  assert.equal(res126.success, false)
  assert.equal(res126.error.code, ErrorCodes.PERMISSION_DENIED)
  assert.equal(JSON.stringify(res126).includes('SPLIT_KEY_TAIL_444'), false)

  // 5. Truncated stderr alongside valid complete JSON stdout -> succeeds without leaking stderr
  const validWithTruncStderr = createSshSubprocess(() => ({
    exitCode: 0,
    stdout: JSON.stringify({
      ok: true,
      command: 'service.status',
      request_id: null,
      data: { status: 'running' },
      warnings: [],
    }),
    stderr: 'SPLIT_KEY_TAIL_555',
    stderrLossy: true,
  }))
  const resValid = await createRegistry([sshServer()], validWithTruncStderr).serviceStatus('edge-1', signal)
  assert.equal(resValid.success, true)
  assert.equal(JSON.stringify(resValid).includes('SPLIT_KEY_TAIL_555'), false)
})

test('SSH-22 plugin never retries, never switches servers, never falls back to HTTP or shell utilities', async (t) => {
  const fetchMock = t.mock.method(globalThis, 'fetch', () => assert.fail('HTTP fallback must never run'))
  const subprocess = createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '',
    stderr: 'ssh: connect to host edge-1.example.org port 22: Connection refused\n',
  }))

  const registry = createRegistry([
    sshServer({ id: 'edge-1', apiBaseUrl: 'https://edge-1.example.org/api' }),
    sshServer({ id: 'edge-2', ssh: { host: 'edge-2.example.org', user: 'fhreader' } }),
  ], subprocess)

  const res = await registry.serviceStatus('edge-1', signal)
  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
  assert.equal(subprocess.calls.length, 1, 'must execute exactly once without retry or failover')
  assert.equal(fetchMock.mock.callCount(), 0)

  const argvText = subprocess.calls[0].join(' ')
  assert.equal(argvText.includes('edge-2.example.org'), false)
  for (const banned of ['cat ', 'tail ', 'grep ', 'ls ', 'find ', 'systemctl ']) {
    assert.equal(argvText.includes(banned), false, `must never invoke shell utility ${banned}`)
  }

  // Direct runCli check on unclassified non-zero exit with non-JSON stdout (e.g. exit 2 crash) stays INVALID_ARGUMENT (not CONNECTION_FAILED)
  const crashTarget = {
    mode: 'ssh',
    async execCli() {
      return { exitCode: 2, stdout: 'unexpected non-json panic', stderr: 'internal panic', timedOut: false }
    },
  }
  const crashRes = await runCli(crashTarget, ['fast-https', 'service', 'status', '--json'], signal)
  assert.equal(crashRes.envelope.ok, false)
  assert.equal(crashRes.envelope.error.code, ErrorCodes.INVALID_ARGUMENT)
  assert.equal(crashRes.envelope.parseFailed, true)
})

test('SSH classifier unit tests and DSH tool execute/render end-to-end coverage', async () => {
  assert.equal(classifySshFailure({ exitCode: 255, stderr: 'Connection refused' })?.code, ErrorCodes.CONNECTION_FAILED)
  assert.equal(classifySshFailure({ exitCode: 255, stderr: 'Connection timed out' })?.code, ErrorCodes.CONNECTION_FAILED)
  assert.equal(classifySshFailure({ exitCode: 255, stderr: 'Permission denied (publickey).' })?.code, ErrorCodes.PERMISSION_DENIED)
  assert.equal(classifySshFailure({ exitCode: 127, stderr: 'sh: 1: fast-https: not found' })?.code, 'CLI_NOT_FOUND')
  assert.equal(classifySshFailure({ exitCode: 126, stderr: 'bash: /usr/bin/fast-https: Permission denied' })?.code, ErrorCodes.PERMISSION_DENIED)
  assert.equal(classifySshFailure({ exitCode: 1, stderr: 'Error: unknown flag: --json' })?.code, 'CAPABILITY_UNAVAILABLE')
  assert.equal(classifySshFailure({ exitCode: 5, stderr: 'ordinary error' }), null)
  assert.equal(classifySshFailure({ exitCode: 0, stderr: 'Host key verification failed.' }), null)

  // End-to-end DSH tool registration, execute, and render for remote CLI missing
  const subprocess = createSshSubprocess(() => ({
    exitCode: 127,
    stdout: '',
    stderr: 'bash: line 1: fast-https: command not found\n',
  }))
  const ctx = mountPlugin([sshServer({ id: 'remote-node' })], subprocess)
  try {
    const serverTool = ctx.registered.get('fast_https_server')
    const listed = await serverTool.execute({ action: 'list' }, { signal })
    assert.equal(listed.success, true)
    assert.deepEqual(listed.data.servers, [
      { id: 'remote-node', label: 'Edge SSH 1', mode: 'ssh', operations: 'read-only' },
    ])

    const probed = await serverTool.execute({ action: 'probe', server: 'remote-node' }, { signal })
    assert.equal(probed.success, false)
    assert.equal(probed.server_id, 'remote-node')
    assert.equal(probed.error.code, 'CLI_NOT_FOUND')
    const rendered = serverTool.output.render({ action: 'probe', server: 'remote-node' }, probed)[0].text
    assert.match(rendered, /\[untrusted data\]/)
    assert.match(rendered, /remote-node: CLI_NOT_FOUND/)
  } finally {
    ctx.teardown()
  }
})

function hasOpenSshClient() {
  const probe = spawnSync('ssh', ['-V'], { encoding: 'utf8' })
  return !probe.error && (probe.status === 0 || /OpenSSH/i.test(`${probe.stdout ?? ''}${probe.stderr ?? ''}`))
}

function parseSshG(stdout) {
  /** @type {Map<string, string[]>} */
  const map = new Map()
  for (const rawLine of String(stdout ?? '').split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    const space = line.indexOf(' ')
    if (space <= 0) continue
    const key = line.slice(0, space).toLowerCase()
    const val = line.slice(space + 1)
    if (!map.has(key)) map.set(key, [])
    map.get(key).push(val)
  }
  return map
}

test('R01-01 explicit privateKeyPath enforces -F none isolation and rejects bare SSH host aliases', () => {
  const argv = sshArgv({
    host: '192.0.2.10',
    port: 22,
    user: 'fhreader',
    connectTimeoutSecs: 10,
    knownHostsFile: '/etc/ops/known_hosts',
    privateKeyPath: '/etc/ops/edge.key',
    extraArgs: [],
  }, ['fast-https', 'service', 'version', '--json'])

  const sep = argv.indexOf('--')
  const head = argv.slice(0, sep)
  const opts = extractOptionValues(argv)

  assert.equal(head[head.indexOf('-F') + 1], 'none', 'explicit privateKeyPath mode must pass -F none')
  assert.equal(head.includes('-i'), false, 'explicit privateKeyPath mode must use -o IdentityFile= instead of -i to prevent silent default key fallback')
  assert.equal(head[head.indexOf('-p') + 1], '22', 'isolated key mode must pass explicit -p port')
  for (const required of [
    'IdentityFile=/etc/ops/edge.key',
    'IdentitiesOnly=yes',
    'IdentityAgent=none',
    'CertificateFile=none',
    'PreferredAuthentications=publickey',
    'PubkeyAuthentication=yes',
    'HostbasedAuthentication=no',
    'GSSAPIAuthentication=no',
    'ForwardX11=no',
    'ForwardX11Trusted=no',
    'UpdateHostKeys=no',
    'ConnectionAttempts=1',
    'Tunnel=no',
    'StrictHostKeyChecking=yes',
  ]) {
    assert.ok(opts.includes(required), `expected option ${required}`)
  }

  // Bare SSH aliases combined with privateKeyPath must be explicitly rejected rather than silently misconnecting under -F none.
  for (const alias of ['prod-edge', 'web1', 'h']) {
    assert.throws(
      () => validateSshConfig({
        host: alias,
        port: 22,
        user: 'fhreader',
        connectTimeoutSecs: 10,
        knownHostsFile: '',
        privateKeyPath: '/etc/ops/edge.key',
        extraArgs: [],
      }, 'edge-alias'),
      /alias|FQDN|IP|privateKeyPath/i,
      `must reject bare alias ${alias} combined with privateKeyPath`,
    )
  }

  // Host compatibility mode (empty privateKeyPath) omits -F none, accepts bare aliases, and still locks hardened options.
  const compatArgv = sshArgv({
    host: 'prod-edge',
    port: 22,
    user: 'fhreader',
    connectTimeoutSecs: 10,
    knownHostsFile: '',
    privateKeyPath: '',
    extraArgs: [],
  }, ['fast-https', 'service', 'version', '--json'])
  const compatOpts = extractOptionValues(compatArgv)
  assert.equal(compatArgv.slice(0, compatArgv.indexOf('--')).includes('-F'), false)
  for (const locked of [
    'ForwardX11=no',
    'ForwardX11Trusted=no',
    'UpdateHostKeys=no',
    'ConnectionAttempts=1',
    'GSSAPIAuthentication=no',
    'HostbasedAuthentication=no',
    'PreferredAuthentications=publickey',
    'Tunnel=no',
  ]) {
    assert.ok(compatOpts.includes(locked), `compatibility mode must lock ${locked}`)
  }
})

test('R01-02 OpenSSH ssh -G offline effective configuration verifies strict identity isolation and option locking', {
  skip: hasOpenSshClient() ? false : 'OpenSSH client (ssh) is not installed on this platform',
}, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fh-ssh-g-test-'))
  try {
    const keyA = join(dir, 'key_a')
    const keyB = join(dir, 'key_b')
    const missingKey = join(dir, 'missing_key_a')
    const knownHosts = join(dir, 'known_hosts')
    const syntheticConfig = join(dir, 'synthetic_ssh_config')

    await writeFile(keyA, 'SYNTHETIC-PLACEHOLDER-NOT-A-REAL-KEY-A\n', { mode: 0o600 })
    await writeFile(keyB, 'SYNTHETIC-PLACEHOLDER-NOT-A-REAL-KEY-B\n', { mode: 0o600 })
    await writeFile(knownHosts, '')
    // Synthetic config with no Match exec or external commands.
    await writeFile(syntheticConfig, [
      'Host *',
      `  IdentityFile ${keyB}`,
      '  ForwardAgent yes',
      '  ForwardX11 yes',
      '  ForwardX11Trusted yes',
      '  UpdateHostKeys yes',
      '  ConnectionAttempts 4',
      '  ControlMaster auto',
      `  ControlPath ${join(dir, 'cm-%r@%h:%p')}`,
      '  RequestTTY force',
      '  PermitLocalCommand yes',
      '  PasswordAuthentication yes',
      '  KbdInteractiveAuthentication yes',
      '  GSSAPIAuthentication yes',
      '  HostbasedAuthentication yes',
      '  Tunnel yes',
      '  StrictHostKeyChecking no',
      '',
      'Host prod-alias',
      '  HostName 192.0.2.55',
      '  Port 2222',
      '  ProxyJump jump.example.org',
      '',
    ].join('\n'))

    // 1. Explicit privateKeyPath=keyA -> ssh -G effective identityfile must contain ONLY keyA (never keyB or ~/.ssh/id_*).
    const explicitArgv = sshArgv({
      host: '192.0.2.10',
      port: 2222,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: knownHosts,
      privateKeyPath: keyA,
      extraArgs: [],
    }, ['fast-https', 'service', 'version', '--json'])
    const explicitSep = explicitArgv.indexOf('--')
    const res1 = spawnSync('ssh', ['-G', ...explicitArgv.slice(0, explicitSep + 2)], { encoding: 'utf8' })
    assert.equal(res1.status, 0, res1.stderr)
    const cfg1 = parseSshG(res1.stdout)
    assert.deepEqual(cfg1.get('identityfile'), [keyA])
    assert.deepEqual(cfg1.get('identitiesonly'), ['yes'])
    assert.deepEqual(cfg1.get('identityagent'), ['none'])
    assert.deepEqual(cfg1.get('certificatefile'), ['none'])
    assert.deepEqual(cfg1.get('preferredauthentications'), ['publickey'])
    assert.deepEqual(cfg1.get('stricthostkeychecking'), ['true'])
    assert.deepEqual(cfg1.get('updatehostkeys'), ['false'])
    assert.deepEqual(cfg1.get('connectionattempts'), ['1'])
    assert.deepEqual(cfg1.get('forwardx11'), ['no'])
    assert.deepEqual(cfg1.get('forwardx11trusted'), ['no'])
    assert.deepEqual(cfg1.get('forwardagent'), ['no'])
    assert.deepEqual(cfg1.get('clearallforwardings'), ['yes'])
    assert.deepEqual(cfg1.get('controlmaster'), ['false'])
    assert.deepEqual(cfg1.get('requesttty'), ['false'])
    assert.deepEqual(cfg1.get('tunnel'), ['false'])
    assert.deepEqual(cfg1.get('permitlocalcommand'), ['no'])
    assert.deepEqual(cfg1.get('gssapiauthentication'), ['no'])
    assert.deepEqual(cfg1.get('hostbasedauthentication'), ['no'])
    assert.deepEqual(cfg1.get('passwordauthentication'), ['no'])
    assert.deepEqual(cfg1.get('kbdinteractiveauthentication'), ['no'])
    assert.deepEqual(cfg1.get('userknownhostsfile'), [knownHosts])
    assert.deepEqual(cfg1.get('port'), ['2222'])

    // 2. Explicit privateKeyPath=missingKey -> must NOT fall back to ~/.ssh/id_rsa or keyB.
    const missingArgv = sshArgv({
      host: '192.0.2.10',
      port: 22,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: knownHosts,
      privateKeyPath: missingKey,
      extraArgs: [],
    }, ['fast-https', 'service', 'version', '--json'])
    const missingSep = missingArgv.indexOf('--')
    const res2 = spawnSync('ssh', ['-G', ...missingArgv.slice(0, missingSep + 2)], { encoding: 'utf8' })
    assert.equal(res2.status, 0, res2.stderr)
    const cfg2 = parseSshG(res2.stdout)
    assert.deepEqual(cfg2.get('identityfile'), [missingKey])
    assert.deepEqual(cfg2.get('identityagent'), ['none'])
    assert.deepEqual(cfg2.get('identitiesonly'), ['yes'])

    // 2b. Explicit privateKeyPath containing spaces is quoted safely for -o IdentityFile= without OpenSSH parse errors.
    const spacedKey = join(dir, 'key with space')
    await writeFile(spacedKey, 'SYNTHETIC-PLACEHOLDER-SPACED\n', { mode: 0o600 })
    const spacedArgv = sshArgv({
      host: '192.0.2.10',
      port: 22,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: knownHosts,
      privateKeyPath: spacedKey,
      extraArgs: [],
    }, ['fast-https', 'service', 'version', '--json'])
    const spacedSep = spacedArgv.indexOf('--')
    const res2b = spawnSync('ssh', ['-G', ...spacedArgv.slice(0, spacedSep + 2)], { encoding: 'utf8' })
    assert.equal(res2b.status, 0, res2b.stderr)
    const cfg2b = parseSshG(res2b.stdout)
    assert.deepEqual(cfg2b.get('identityfile'), [spacedKey])

    // 3. Compatibility mode (no privateKeyPath) against synthetic config -> keeps alias HostName/Port/ProxyJump while overriding unsafe options.
    const compatArgv = sshArgv({
      host: 'prod-alias',
      port: 22,
      user: 'fhreader',
      connectTimeoutSecs: 10,
      knownHostsFile: '',
      privateKeyPath: '',
      extraArgs: [],
    }, ['fast-https', 'service', 'version', '--json'])
    const compatSep = compatArgv.indexOf('--')
    const res3 = spawnSync('ssh', ['-G', '-F', syntheticConfig, ...compatArgv.slice(0, compatSep + 2)], { encoding: 'utf8' })
    assert.equal(res3.status, 0, res3.stderr)
    const cfg3 = parseSshG(res3.stdout)
    assert.deepEqual(cfg3.get('hostname'), ['192.0.2.55'])
    assert.deepEqual(cfg3.get('port'), ['2222'])
    assert.deepEqual(cfg3.get('proxyjump'), ['jump.example.org'])
    assert.deepEqual(cfg3.get('stricthostkeychecking'), ['true'])
    assert.deepEqual(cfg3.get('updatehostkeys'), ['false'])
    assert.deepEqual(cfg3.get('connectionattempts'), ['1'])
    assert.deepEqual(cfg3.get('forwardx11'), ['no'])
    assert.deepEqual(cfg3.get('forwardx11trusted'), ['no'])
    assert.deepEqual(cfg3.get('forwardagent'), ['no'])
    assert.deepEqual(cfg3.get('clearallforwardings'), ['yes'])
    assert.deepEqual(cfg3.get('controlmaster'), ['false'])
    assert.deepEqual(cfg3.get('requesttty'), ['false'])
    assert.deepEqual(cfg3.get('tunnel'), ['false'])
    assert.deepEqual(cfg3.get('permitlocalcommand'), ['no'])
    assert.deepEqual(cfg3.get('gssapiauthentication'), ['no'])
    assert.deepEqual(cfg3.get('hostbasedauthentication'), ['no'])
    assert.deepEqual(cfg3.get('passwordauthentication'), ['no'])
    assert.deepEqual(cfg3.get('kbdinteractiveauthentication'), ['no'])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('R02-01 SSH host runtime errors and AbortErrors never leak secrets through apply -> execute -> render -> DSH toolErrorMessage', async () => {
  const markers = [
    '/etc/secret-keys/prod_ed25519',
    '10.88.77.66',
    'SYNTH_TOKEN_R02_AAA',
    'SYNTH_SECRET_R02_BBB',
  ]
  const leakyDetail = `EIO reading ${markers[0]} for ${markers[1]} Bearer ${markers[2]} secret=${markers[3]}`

  const assertNoLeak = (payload) => {
    const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload)
    for (const marker of markers) {
      assert.equal(serialized.includes(marker), false, `leaked sensitive marker: ${marker}`)
    }
  }

  // 1. resolveExecutable throws generic EIO -> structured CONNECTION_FAILED (subprocess not started), zero leak
  const subResolveEio = {
    async resolveExecutable() {
      const err = Object.assign(new Error(leakyDetail), { code: 'EIO', cause: new Error(leakyDetail) })
      throw err
    },
    spawn() { assert.fail('spawn must not run') },
  }
  const ctx1 = mountPlugin([sshServer()], subResolveEio)
  try {
    const tool = ctx1.registered.get('fast_https_service')
    const res = await tool.execute({ action: 'status', server: 'edge-1' }, { signal })
    const rendered = tool.output.render({ action: 'status', server: 'edge-1' }, res)[0].text
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'edge-1')
    assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
    assert.match(res.error.message, /not started/i)
    assertNoLeak(res)
    assertNoLeak(rendered)
  } finally {
    ctx1.teardown()
  }

  // 2. subprocess.spawn throws generic EIO -> structured CONNECTION_FAILED (subprocess not started), zero leak
  const subSpawnEio = {
    async resolveExecutable(name) { return `/usr/bin/${name}` },
    spawn() {
      const err = Object.assign(new Error(leakyDetail), { code: 'EIO', cause: new Error(leakyDetail) })
      throw err
    },
  }
  const ctx2 = mountPlugin([sshServer()], subSpawnEio)
  try {
    const tool = ctx2.registered.get('fast_https_service')
    const res = await tool.execute({ action: 'status', server: 'edge-1' }, { signal })
    const rendered = tool.output.render({ action: 'status', server: 'edge-1' }, res)[0].text
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
    assert.match(res.error.message, /not started/i)
    assertNoLeak(res)
    assertNoLeak(rendered)
  } finally {
    ctx2.teardown()
  }

  // 3. handle.done rejects with generic EIO -> structured CONNECTION_FAILED (exit states unknown), zero leak
  const subDoneReject = {
    async resolveExecutable(name) { return `/usr/bin/${name}` },
    spawn() {
      return {
        done: Promise.reject(Object.assign(new Error(leakyDetail), { code: 'EIO', cause: new Error(leakyDetail) })),
        terminate() {},
        collected: {
          stdout: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
          stderr: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
        },
      }
    },
  }
  const ctx3 = mountPlugin([sshServer()], subDoneReject)
  try {
    const tool = ctx3.registered.get('fast_https_service')
    const res = await tool.execute({ action: 'status', server: 'edge-1' }, { signal })
    const rendered = tool.output.render({ action: 'status', server: 'edge-1' }, res)[0].text
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
    assert.match(res.error.message, /unknown/i)
    assertNoLeak(res)
    assertNoLeak(rendered)
  } finally {
    ctx3.teardown()
  }

  // 4. AbortSignal with custom string reason containing secrets -> AbortError without leaking reason via toolErrorMessage
  const customReasonCtrl = new AbortController()
  customReasonCtrl.abort(`user cancelled ${leakyDetail}`)
  const ctx4 = mountPlugin([sshServer()], createSshSubprocess(() => assert.fail('must not spawn')))
  try {
    const tool = ctx4.registered.get('fast_https_service')
    let caught
    try {
      await tool.execute({ action: 'status', server: 'edge-1' }, { signal: customReasonCtrl.signal })
    } catch (error) {
      caught = error
    }
    assert.ok(caught instanceof Error && caught.name === 'AbortError')
    assert.equal('cause' in caught && caught.cause !== undefined, false)
    const dshMsg = toolErrorMessage(caught)
    assertNoLeak(dshMsg)
    assert.match(dshMsg, /before starting/i)
  } finally {
    ctx4.teardown()
  }

  // 5. resolveExecutable throws AbortError carrying sensitive message -> sanitized AbortError via toolErrorMessage
  const subLeakyAbort = {
    async resolveExecutable() {
      throw new DOMException(`aborted ${leakyDetail}`, 'AbortError')
    },
    spawn() { assert.fail('must not spawn') },
  }
  const ctx5 = mountPlugin([sshServer()], subLeakyAbort)
  try {
    const tool = ctx5.registered.get('fast_https_service')
    let caught
    try {
      await tool.execute({ action: 'status', server: 'edge-1' }, { signal })
    } catch (error) {
      caught = error
    }
    assert.ok(caught instanceof Error && caught.name === 'AbortError')
    assert.equal('cause' in caught && caught.cause !== undefined, false)
    const dshMsg = toolErrorMessage(caught)
    assertNoLeak(dshMsg)
    assert.match(dshMsg, /before starting/i)
  } finally {
    ctx5.teardown()
  }

  // 6. DSH SUBPROCESS_SPAWN_NOT_FOUND maps cleanly to CONNECTION_FAILED without leaking raw detail
  const subSpawnNotFound = {
    async resolveExecutable(name) { return `/usr/bin/${name}` },
    spawn() {
      throw Object.assign(new Error(`cannot start "ssh": ${leakyDetail}`), { code: 'SUBPROCESS_SPAWN_NOT_FOUND' })
    },
  }
  const ctx6 = mountPlugin([sshServer()], subSpawnNotFound)
  try {
    const tool = ctx6.registered.get('fast_https_service')
    const res = await tool.execute({ action: 'status', server: 'edge-1' }, { signal })
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.CONNECTION_FAILED)
    assert.match(res.error.message, /local ssh/i)
    assertNoLeak(res)
  } finally {
    ctx6.teardown()
  }
})

test('R02-02 SSH abort and timeout distinguish not-started, local-exited, host-error, and grace-timeout states', { timeout: 5000 }, async () => {
  // 1. In-flight abort where handle.done rejects -> hostResponded=true, MUST NOT claim local process exited
  const rejectCtrl = new AbortController()
  const rejectSub = {
    async resolveExecutable(name) { return `/usr/bin/${name}` },
    spawn({ signal: spawnSignal }) {
      let fail = () => {}
      const done = new Promise((_, reject) => { fail = reject })
      spawnSignal?.addEventListener('abort', () => fail(new Error('host IPC error /etc/secret')), { once: true })
      return {
        done,
        terminate() {},
        collected: {
          stdout: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
          stderr: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
        },
      }
    },
  }
  const regReject = createRegistry([sshServer()], rejectSub, { commandTimeoutSecs: 5 })
  setTimeout(() => rejectCtrl.abort('sensitive-reason-marker'), 10)
  let caught
  try {
    await regReject.serviceStatus('edge-1', rejectCtrl.signal)
  } catch (error) {
    caught = error
  }
  assert.ok(caught instanceof Error && caught.name === 'AbortError')
  assert.equal(caught.hostResponded, true)
  assert.equal(caught.terminationState, 'host-error')
  assert.equal(caught.message.includes('sensitive-reason-marker'), false)
  assert.equal(caught.message.includes('/etc/secret'), false)
  assert.equal(/local SSH process exited/i.test(caught.message), false, 'host error must not be reported as confirmed local process exit')
  assert.match(caught.message, /host reported an error/i)
  assert.match(caught.message, /local SSH and remote command exit states are unknown/i)

  // 2. Overall timeout where handle.done rejects -> OPERATION_TIMEOUT noting host error and unknown local/remote exit
  const timeoutRejectSub = {
    async resolveExecutable(name) { return `/usr/bin/${name}` },
    spawn() {
      let fail = () => {}
      const done = new Promise((_, reject) => { fail = reject })
      return {
        done,
        terminate() {
          setTimeout(() => fail(new Error('host EIO /secret/key')), 5)
        },
        collected: {
          stdout: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
          stderr: { readFrom: () => ({ text: '', nextOffset: 0, lossy: false }) },
        },
      }
    },
  }
  const regTimeoutReject = createRegistry([sshServer()], timeoutRejectSub, { commandTimeoutSecs: 0.015 })
  const timeoutRes = await regTimeoutReject.serviceStatus('edge-1', signal)
  assert.equal(timeoutRes.success, false)
  assert.equal(timeoutRes.error.code, ErrorCodes.OPERATION_TIMEOUT)
  assert.equal(timeoutRes.error.message.includes('/secret/key'), false)
  assert.match(timeoutRes.error.message, /host reported an error/i)
  assert.match(timeoutRes.error.message, /unknown/i)
})

test('R03-01 incomplete error/success JSON envelopes never override SSH failures or pass as valid business output', async () => {
  // 1. SSH exitCode=255, stdout={"ok":false}, stderr=Host key verification failed. -> CONNECTION_FAILED
  const r1 = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '{"ok":false}',
    stderr: 'Host key verification failed.\n',
  }))).serviceStatus('edge-1', signal)
  assert.equal(r1.success, false)
  assert.equal(r1.error.code, ErrorCodes.CONNECTION_FAILED)

  // 2. SSH exitCode=255, stdout={"ok":false,"error":{}}, stderr=Permission denied (publickey). -> PERMISSION_DENIED
  const r2 = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 255,
    stdout: '{"ok":false,"error":{}}',
    stderr: 'Permission denied (publickey).\n',
  }))).serviceStatus('edge-1', signal)
  assert.equal(r2.success, false)
  assert.equal(r2.error.code, ErrorCodes.PERMISSION_DENIED)

  // 3. SSH exitCode=127, stdout={"ok":false} -> CLI_NOT_FOUND
  const r3 = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 127,
    stdout: '{"ok":false}',
    stderr: 'bash: line 1: fast-https: command not found\n',
  }))).serviceStatus('edge-1', signal)
  assert.equal(r3.success, false)
  assert.equal(r3.error.code, 'CLI_NOT_FOUND')

  // 4. service status exitCode=0, stdout={"ok":true} -> must NOT succeed
  const r4 = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 0,
    stdout: '{"ok":true}',
    stderr: '',
  }))).serviceStatus('edge-1', signal)
  assert.equal(r4.success, false)
  assert.equal(r4.error.code, ErrorCodes.INVALID_ARGUMENT)

  // 5. service status receiving success response for another command -> must be rejected
  for (const wrongPayload of [
    { ok: true, command: 'config.validate', data: { valid: true } },
    { ok: true, command: 'site.list', data: { status: 'running', sites: [] } },
    { ok: true, data: { valid: true } },
  ]) {
    const r5 = await createRegistry([sshServer()], createSshSubprocess(() => ({
      exitCode: 0,
      stdout: JSON.stringify(wrongPayload),
      stderr: '',
    }))).serviceStatus('edge-1', signal)
    assert.equal(r5.success, false, `must reject mismatched service status payload: ${JSON.stringify(wrongPayload)}`)
    assert.equal(r5.error.code, ErrorCodes.INVALID_ARGUMENT)
  }
})

test('SSH-ERR-01 lab ForceCommand sample (exit 64, empty stdout, FH_LAB_POLICY_DENIED) maps conservatively to REMOTE_COMMAND_FAILED instead of INVALID_ARGUMENT', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'FH_LAB_POLICY_DENIED\n',
  }))
  const res = await createRegistry([sshServer()], subprocess).runtimeStatus('edge-1', signal)
  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED')
  assert.notEqual(res.error.code, ErrorCodes.INVALID_ARGUMENT)
  assert.notEqual(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
  assert.equal(/valid JSON/i.test(res.error.message), false)
  assert.equal(res.error.message.includes('FH_LAB_POLICY_DENIED'), false)
  assert.match(res.error.message, /without returning a valid business response/i)
})

test('SSH-ERR-02 exit 64 with empty stdout and generic unknown stderr never maps to COMMAND_NOT_ALLOWED', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'some unexpected wrapper failure on host-secret.internal\n',
  }))
  const res = await createRegistry([sshServer()], subprocess).configShow('edge-1', signal)
  assert.equal(res.success, false)
  assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED')
  assert.notEqual(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
  assert.equal(res.error.message.includes('host-secret.internal'), false)
})

test('SSH-ERR-03 other non-zero exit codes with empty stdout and empty stderr return REMOTE_COMMAND_FAILED', async () => {
  for (const exitCode of [1, 2, 13, 42, 77]) {
    const subprocess = createSshSubprocess(() => ({
      exitCode,
      stdout: '',
      stderr: '',
    }))
    const res = await createRegistry([sshServer()], subprocess).siteList('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED', `exitCode ${exitCode} with empty stdout/stderr must map to REMOTE_COMMAND_FAILED`)
    assert.equal(/valid JSON/i.test(res.error.message), false)
  }
})

test('SSH-ERR-04 non-zero exit with whitespace-only stdout matches empty stdout handling', async () => {
  for (const blankStdout of ['   ', '\n\r\n', ' \t \n ']) {
    const subprocess = createSshSubprocess(() => ({
      exitCode: 64,
      stdout: blankStdout,
      stderr: 'FH_LAB_POLICY_DENIED\n',
    }))
    const res = await createRegistry([sshServer()], subprocess).certList('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED')
  }

  // Whitespace-only stdout with explicit controlled policy marker still maps to COMMAND_NOT_ALLOWED.
  const policySub = createSshSubprocess(() => ({
    exitCode: 64,
    stdout: ' \n\t ',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
  }))
  const policyRes = await createRegistry([sshServer()], policySub).certList('edge-1', signal)
  assert.equal(policyRes.success, false)
  assert.equal(policyRes.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
})

test('SSH-ERR-05 non-empty invalid JSON stays INVALID_ARGUMENT while empty stdout non-zero exit maps to REMOTE_COMMAND_FAILED', async () => {
  const nonEmptyInvalid = createSshSubprocess(() => ({
    exitCode: 1,
    stdout: '{not valid json',
    stderr: '',
  }))
  const resInvalid = await createRegistry([sshServer()], nonEmptyInvalid).serviceStatus('edge-1', signal)
  assert.equal(resInvalid.success, false)
  assert.equal(resInvalid.error.code, ErrorCodes.INVALID_ARGUMENT)

  // Even when stderr carries a policy marker, non-empty malformed stdout stays INVALID_ARGUMENT.
  const nonEmptyWithMarker = createSshSubprocess(() => ({
    exitCode: 64,
    stdout: 'partial-cli-output',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
  }))
  const resMixed = await createRegistry([sshServer()], nonEmptyWithMarker).serviceStatus('edge-1', signal)
  assert.equal(resMixed.success, false)
  assert.equal(resMixed.error.code, ErrorCodes.INVALID_ARGUMENT)

  // Zero exit with empty stdout stays INVALID_ARGUMENT (expected JSON on success).
  const zeroEmpty = createSshSubprocess(() => ({
    exitCode: 0,
    stdout: '',
    stderr: '',
  }))
  const resZeroEmpty = await createRegistry([sshServer()], zeroEmpty).serviceStatus('edge-1', signal)
  assert.equal(resZeroEmpty.success, false)
  assert.equal(resZeroEmpty.error.code, ErrorCodes.INVALID_ARGUMENT)

  // Non-zero exit with empty stdout maps to REMOTE_COMMAND_FAILED.
  const nonZeroEmpty = createSshSubprocess(() => ({
    exitCode: 1,
    stdout: '',
    stderr: '',
  }))
  const resEmpty = await createRegistry([sshServer()], nonZeroEmpty).serviceStatus('edge-1', signal)
  assert.equal(resEmpty.success, false)
  assert.equal(resEmpty.error.code, 'REMOTE_COMMAND_FAILED')
})

test('SSH-ERR-06 controlled policy denial marker requires exact match and rejects substrings, spoofed affixes, generic denied text, and file permission errors', async () => {
  const validMarkers = [
    'FAST_HTTPS_SSH_POLICY_DENIED\n',
    '\r\nFAST_HTTPS_SSH_POLICY_DENIED: COMMAND_NOT_ALLOWED\r\n',
    'ForceCommand: command not allowed\n',
    'SSH ForceCommand: command not allowed.\n',
    'restricted shell: command not allowed\n',
    'Command rejected by SSH execution policy.\n',
    'Command rejected by ForceCommand\n',
  ]
  for (const stderr of validMarkers) {
    const res = await createRegistry([sshServer()], createSshSubprocess(() => ({
      exitCode: 1,
      stdout: '',
      stderr,
    }))).configShow('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED, `expected COMMAND_NOT_ALLOWED for marker: ${JSON.stringify(stderr)}`)
    assert.match(res.error.message, /execution policy/i)
    assert.match(res.error.message, /do not retry/i)
  }

  // Must NOT match substrings, spoofed affixes, similar strings, or broad words.
  const rejectedNonPolicy = [
    'FH_LAB_POLICY_DENIED\n',
    'MY_FAST_HTTPS_SSH_POLICY_DENIED\n',
    'FAST_HTTPS_SSH_POLICY_DENIED_EXTRA\n',
    'prefix FAST_HTTPS_SSH_POLICY_DENIED\n',
    'FAST_HTTPS_SSH_POLICY_DENIED trailing text\n',
    'FAST_HTTPS_SSH_POLICY_DENIED: \n',
    'denied\n',
    'access denied\n',
    'command denied\n',
    'not allowed\n',
    'error: command not allowed\n',
    'error: something failed\n',
  ]
  for (const stderr of rejectedNonPolicy) {
    const res = await createRegistry([sshServer()], createSshSubprocess(() => ({
      exitCode: 64,
      stdout: '',
      stderr,
    }))).configShow('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED', `must NOT classify as COMMAND_NOT_ALLOWED: ${JSON.stringify(stderr)}`)
  }

  // Regular file permission errors must stay PERMISSION_DENIED, never COMMAND_NOT_ALLOWED.
  const filePermRes = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 1,
    stdout: '',
    stderr: 'open /etc/fast-https/cert/localhost.pem: permission denied\n',
  }))).configShow('edge-1', signal)
  assert.equal(filePermRes.success, false)
  assert.equal(filePermRes.error.code, ErrorCodes.PERMISSION_DENIED)
  assert.equal(filePermRes.error.message.includes('/etc/fast-https/cert/localhost.pem'), false)
})

test('SSH-ERR-07 valid CONFIG_INVALID business envelope takes precedence over policy-denial text in stderr', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 5,
    stdout: JSON.stringify({
      ok: false,
      command: 'config.validate',
      request_id: null,
      error: { code: 'CONFIG_INVALID', message: 'invalid listen directive', details: [] },
    }),
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\nForceCommand: command not allowed\n',
  }))
  const res = await createRegistry([sshServer()], subprocess).configTest('edge-1', signal)
  assert.equal(res.success, false)
  assert.equal(res.error.code, 'CONFIG_INVALID')
  assert.match(res.error.message, /invalid listen directive/)
})

test('SSH-ERR-08 valid NOT_FOUND, PERMISSION_DENIED, and other official CLI business errors remain intact', async () => {
  for (const [exitCode, code] of [[9, 'NOT_FOUND'], [3, 'PERMISSION_DENIED'], [4, 'SERVICE_UNREACHABLE'], [11, 'NOT_SUPPORTED']]) {
    const subprocess = createSshSubprocess(() => ({
      exitCode,
      stdout: JSON.stringify({
        ok: false,
        command: 'runtime.status',
        request_id: null,
        error: { code, message: `official ${code} message`, details: [] },
      }),
      stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
    }))
    const res = await createRegistry([sshServer()], subprocess).runtimeStatus('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, code)
    assert.match(res.error.message, new RegExp(code))
  }
})

test('SSH-ERR-09 valid success JSON with warning or policy-denial text in stderr still succeeds', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 0,
    stdout: JSON.stringify({
      ok: true,
      command: 'service.status',
      request_id: null,
      data: {
        status: 'stopped',
        note: 'FAST_HTTPS_SSH_POLICY_DENIED text inside business payload',
        observed_at: '2026-12-27T00:00:00Z',
        source: 'pid_file+port_probe',
        ports: [],
      },
      warnings: [],
    }),
    stderr: 'WARNING: FAST_HTTPS_SSH_POLICY_DENIED\nFAST_HTTPS_SSH_POLICY_DENIED\n',
  }))
  const res = await createRegistry([sshServer()], subprocess).serviceStatus('edge-1', signal)
  assert.equal(res.success, true)
  assert.equal(res.data.status, 'stopped')
  assert.equal(res.data.note, 'FAST_HTTPS_SSH_POLICY_DENIED text inside business payload')
})

test('SSH-ERR-10 local mode never triggers SSH policy-denial or REMOTE_COMMAND_FAILED classification', async () => {
  const localServer = {
    id: 'local-1',
    label: 'Local Target',
    mode: 'local',
    cliPath: '/usr/bin/fast-https',
    allow: { read: true, writeConfig: false, lifecycle: false },
  }
  for (const stderr of ['FAST_HTTPS_SSH_POLICY_DENIED\n', 'FH_LAB_POLICY_DENIED\n', '']) {
    const subprocess = createSshSubprocess(() => ({
      exitCode: 64,
      stdout: '',
      stderr,
    }))
    const res = await createRegistry([localServer], subprocess).runtimeStatus('local-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.INVALID_ARGUMENT)
    assert.notEqual(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
    assert.notEqual(res.error.code, 'REMOTE_COMMAND_FAILED')
  }
})

test('SSH-ERR-11 existing 255, 126, and 127 SSH classifications stay backward-compatible even if stderr contains policy text', async () => {
  const cases = [
    { exitCode: 255, stderr: 'Host key verification failed.\nFAST_HTTPS_SSH_POLICY_DENIED\n', expected: ErrorCodes.CONNECTION_FAILED },
    { exitCode: 255, stderr: 'Permission denied (publickey).\nFAST_HTTPS_SSH_POLICY_DENIED\n', expected: ErrorCodes.PERMISSION_DENIED },
    { exitCode: 127, stderr: 'bash: fast-https: command not found\nFAST_HTTPS_SSH_POLICY_DENIED\n', expected: 'CLI_NOT_FOUND' },
    { exitCode: 126, stderr: 'bash: /usr/bin/fast-https: Permission denied\nFAST_HTTPS_SSH_POLICY_DENIED\n', expected: ErrorCodes.PERMISSION_DENIED },
  ]
  for (const item of cases) {
    const res = await createRegistry([sshServer()], createSshSubprocess(() => ({
      exitCode: item.exitCode,
      stdout: '',
      stderr: item.stderr,
    }))).serviceStatus('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, item.expected)
  }
})

test('SSH-ERR-12 timeout, abort, stdout truncation, and stderr truncation preserve existing priorities', { timeout: 5000 }, async () => {
  // 1. Pre-aborted signal -> AbortError with zero spawns.
  const preAborted = new AbortController()
  preAborted.abort('secret-abort-reason')
  const abortSub = createSshSubprocess(() => assert.fail('must not spawn'))
  await assert.rejects(
    () => createRegistry([sshServer()], abortSub).configShow('edge-1', preAborted.signal),
    (error) => error instanceof Error && error.name === 'AbortError' && !error.message.includes('secret-abort-reason'),
  )
  assert.equal(abortSub.calls.length, 0)

  // 2. Overall timeout -> OPERATION_TIMEOUT.
  const timeoutSub = createSshSubprocess(() => ({ hang: true }))
  const timeoutRes = await createRegistry([sshServer()], timeoutSub, { commandTimeoutSecs: 0.015 }).configShow('edge-1', signal)
  assert.equal(timeoutRes.success, false)
  assert.equal(timeoutRes.error.code, ErrorCodes.OPERATION_TIMEOUT)

  // 3. Truncated stdout -> INVALID_ARGUMENT even if stderr has policy marker.
  const truncOutSub = createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '{"ok":false',
    stdoutLossy: true,
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
  }))
  const truncOutRes = await createRegistry([sshServer()], truncOutSub).configShow('edge-1', signal)
  assert.equal(truncOutRes.success, false)
  assert.equal(truncOutRes.error.code, ErrorCodes.INVALID_ARGUMENT)

  // 4. Signal termination (exitCode < 0) never classifies as COMMAND_NOT_ALLOWED.
  const signalTermSub = createSshSubprocess(() => ({
    exitCode: -1,
    stdout: '',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\n',
  }))
  const signalTermRes = await createRegistry([sshServer()], signalTermSub).configShow('edge-1', signal)
  assert.equal(signalTermRes.success, false)
  assert.equal(signalTermRes.error.code, 'REMOTE_COMMAND_FAILED')
})

test('SSH-ERR-13 truncated stderr is never trusted as a complete policy-denial marker and never leaks raw tail', async () => {
  const truncPolicySub = createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\nSECRET_TAIL_998877',
    stderrLossy: true,
  }))
  const res = await createRegistry([sshServer()], truncPolicySub).configShow('edge-1', signal)
  assert.equal(res.success, false)
  assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED')
  assert.notEqual(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
  assert.match(res.error.message, /truncated and omitted/i)
  assert.equal(JSON.stringify(res).includes('SECRET_TAIL_998877'), false)
  assert.equal(JSON.stringify(res).includes('FAST_HTTPS_SSH_POLICY_DENIED'), false)
})

test('SSH-ERR-14 sensitive details, paths, tokens, and other server info never leak through policy or remote command failures', async () => {
  const sensitiveServer = sshServer({
    id: 'edge-alpha',
    ssh: {
      host: '192.0.2.55',
      port: 22229,
      user: 'ops-secret-user',
      privateKeyPath: '/isolated/secret-dir/alpha_ed25519',
      knownHostsFile: '/isolated/secret-dir/alpha_known_hosts',
    },
  })
  const otherServer = sshServer({
    id: 'edge-beta-hidden',
    allow: { read: false, writeConfig: false, lifecycle: false },
  })

  for (const stderr of [
    'FAST_HTTPS_SSH_POLICY_DENIED\n/isolated/secret-dir/alpha_ed25519 Bearer tok_secret_123\n',
    'FH_LAB_POLICY_DENIED /isolated/secret-dir/alpha_known_hosts ops-secret-user@192.0.2.55\n',
  ]) {
    const ctx = mountPlugin([sensitiveServer, otherServer], createSshSubprocess(() => ({
      exitCode: 64,
      stdout: '',
      stderr,
    })))
    try {
      const tool = ctx.registered.get('fast_https_config')
      const res = await tool.execute({ action: 'show', server: 'edge-alpha' }, { signal })
      const rendered = tool.output.render({ action: 'show', server: 'edge-alpha' }, res)[0].text
      const combined = `${JSON.stringify(res)}\n${rendered}`
      for (const secret of [
        '/isolated/secret-dir/alpha_ed25519',
        '/isolated/secret-dir/alpha_known_hosts',
        'ops-secret-user',
        '192.0.2.55',
        '22229',
        'tok_secret_123',
        'edge-beta-hidden',
        'FH_LAB_POLICY_DENIED',
        'FAST_HTTPS_SSH_POLICY_DENIED',
      ]) {
        assert.equal(combined.includes(secret), false, `output must not leak ${secret}`)
      }
    } finally {
      ctx.teardown()
    }
  }
})

test('SSH-ERR-15 full apply -> execute -> output.render boundary preserves error code, server_id, untrusted tag, and safe guidance', async () => {
  // 1. Controlled policy denial -> COMMAND_NOT_ALLOWED
  const ctxPolicy = mountPlugin([sshServer({ id: 'ssh-edge' })], createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED: READONLY_WHITELIST\n',
  })))
  try {
    const tool = ctxPolicy.registered.get('fast_https_site')
    const res = await tool.execute({ action: 'list', server: 'ssh-edge' }, { signal })
    const rendered = tool.output.render({ action: 'list', server: 'ssh-edge' }, res)[0].text
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'ssh-edge')
    assert.equal(res.untrusted, true)
    assert.equal(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
    assert.match(rendered, /\[untrusted data\]/)
    assert.match(rendered, /ssh-edge: COMMAND_NOT_ALLOWED/)
    assert.match(rendered, /execution policy/i)
    assert.match(rendered, /do not retry/i)
  } finally {
    ctxPolicy.teardown()
  }

  // 2. Unclassified remote command failure -> REMOTE_COMMAND_FAILED
  const ctxGeneric = mountPlugin([sshServer({ id: 'ssh-edge' })], createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'FH_LAB_POLICY_DENIED\n',
  })))
  try {
    const tool = ctxGeneric.registered.get('fast_https_runtime')
    const res = await tool.execute({ action: 'status', server: 'ssh-edge' }, { signal })
    const rendered = tool.output.render({ action: 'status', server: 'ssh-edge' }, res)[0].text
    assert.equal(res.success, false)
    assert.equal(res.server_id, 'ssh-edge')
    assert.equal(res.untrusted, true)
    assert.equal(res.error.code, 'REMOTE_COMMAND_FAILED')
    assert.match(rendered, /\[untrusted data\]/)
    assert.match(rendered, /ssh-edge: REMOTE_COMMAND_FAILED/)
    assert.match(rendered, /without returning a valid business response/i)
  } finally {
    ctxGeneric.teardown()
  }
})

test('SSH-ERR-16 deterministic policy denial and remote command failure trigger zero internal retries', async () => {
  for (const stderr of ['FAST_HTTPS_SSH_POLICY_DENIED\n', 'FH_LAB_POLICY_DENIED\n']) {
    const subprocess = createSshSubprocess(() => ({
      exitCode: 64,
      stdout: '',
      stderr,
    }))
    const res = await createRegistry([sshServer()], subprocess).certList('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(subprocess.calls.length, 1, 'plugin must execute SSH subprocess exactly once without internal retries')
    assert.equal(subprocess.resolved.length, 1)
  }
})

test('SSH-MIX-01 stderr with both unknown command and controlled policy marker classifies as CAPABILITY_UNAVAILABLE per priority order', async () => {
  const subprocess = createSshSubprocess(() => ({
    exitCode: 1,
    stdout: '',
    stderr: 'Error: unknown command "runtime" for "fast-https"\nFAST_HTTPS_SSH_POLICY_DENIED\n',
  }))
  const res = await createRegistry([sshServer()], subprocess).runtimeStatus('edge-1', signal)
  assert.equal(res.success, false)
  assert.equal(res.server_id, 'edge-1')
  assert.equal(res.error.code, 'CAPABILITY_UNAVAILABLE')
  assert.equal(subprocess.calls.length, 1)
  assert.equal(res.error.message.includes('FAST_HTTPS_SSH_POLICY_DENIED'), false)
})

test('SSH-MIX-02 stderr with both controlled policy marker and permission error classifies as COMMAND_NOT_ALLOWED when untruncated and PERMISSION_DENIED on 126/255 or truncated stderr', async () => {
  // 1. Untruncated non-255/127/126 exit with empty stdout: explicit policy denial precedes generic permission-denied stderr fallback.
  const policyRes = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\npermission denied: /etc/fast-https/secret.key\n',
  }))).configShow('edge-1', signal)
  assert.equal(policyRes.success, false)
  assert.equal(policyRes.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
  assert.equal(policyRes.error.message.includes('/etc/fast-https/secret.key'), false)

  // 2. Truncated stderr distrusts policy marker so generic permission-denied stderr fallback applies without leaking tail.
  const truncRes = await createRegistry([sshServer()], createSshSubprocess(() => ({
    exitCode: 64,
    stdout: '',
    stderr: 'FAST_HTTPS_SSH_POLICY_DENIED\npermission denied: /etc/fast-https/secret.key',
    stderrLossy: true,
  }))).configShow('edge-1', signal)
  assert.equal(truncRes.success, false)
  assert.equal(truncRes.error.code, ErrorCodes.PERMISSION_DENIED)
  assert.match(truncRes.error.message, /truncated and omitted/i)
  assert.equal(truncRes.error.message.includes('/etc/fast-https/secret.key'), false)

  // 3. Exit 126 and exit 255 auth failure keep higher priority over policy marker.
  for (const [exitCode, stderr] of [
    [126, 'FAST_HTTPS_SSH_POLICY_DENIED\nbash: /usr/bin/fast-https: Permission denied\n'],
    [255, 'FAST_HTTPS_SSH_POLICY_DENIED\nPermission denied (publickey).\n'],
  ]) {
    const res = await createRegistry([sshServer()], createSshSubprocess(() => ({
      exitCode,
      stdout: '',
      stderr,
    }))).configShow('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.PERMISSION_DENIED)
  }
})

test('SSH-MIX-03 truncated stderr with incomplete controlled policy marker falls back conservatively to REMOTE_COMMAND_FAILED', async () => {
  for (const partialStderr of [
    'FAST_HTTPS_SSH_POLICY_DEN',
    'ForceCommand: command not all',
    'Command rejected by SSH execut',
  ]) {
    const subprocess = createSshSubprocess(() => ({
      exitCode: 64,
      stdout: '',
      stderr: partialStderr,
      stderrLossy: true,
    }))
    const res = await createRegistry([sshServer()], subprocess).siteList('edge-1', signal)
    assert.equal(res.success, false)
    assert.equal(res.error.code, ErrorCodes.REMOTE_COMMAND_FAILED)
    assert.notEqual(res.error.code, ErrorCodes.COMMAND_NOT_ALLOWED)
    assert.match(res.error.message, /truncated and omitted/i)
    assert.equal(res.error.message.includes(partialStderr), false)
  }
})

test('SSH-MIX-04 valid official CLI business error envelope always takes precedence over contradictory SSH/CLI/policy stderr', async () => {
  const contradictoryStderrs = [
    'Error: unknown command "validate"\n',
    'Host key verification failed.\n',
    'Permission denied (publickey).\n',
    'FAST_HTTPS_SSH_POLICY_DENIED\n',
    'open /etc/fast-https/fast-https.json: permission denied\n',
  ]
  for (const [exitCode, code] of [[5, 'CONFIG_INVALID'], [3, 'PERMISSION_DENIED'], [9, 'NOT_FOUND']]) {
    for (const stderr of contradictoryStderrs) {
      const subprocess = createSshSubprocess(() => ({
        exitCode,
        stdout: JSON.stringify({
          ok: false,
          command: 'config.validate',
          request_id: null,
          error: { code, message: `official ${code} failure`, details: [] },
        }),
        stderr,
      }))
      const res = await createRegistry([sshServer()], subprocess).configTest('edge-1', signal)
      assert.equal(res.success, false)
      assert.equal(res.server_id, 'edge-1')
      assert.equal(res.error.code, code, `official ${code} must survive contradictory stderr: ${JSON.stringify(stderr)}`)
      assert.match(res.error.message, new RegExp(`official ${code} failure`))
    }
  }
})
