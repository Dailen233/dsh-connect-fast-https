# Fast-Https for DSH

[中文](README.md) · [Design](docs/00-开发方案.md) · [Setup](docs/05-安装与配置.md) · [Testing](docs/07-开发与测试.md)

**Development probe 0.0.1. Use an isolated profile without production access.** The plugin supports multiple local and SSH targets, exposes only read-authorized targets in `list`, and requires an exact server ID per single-target call in multi-server setups. Offline V1.7.1 contract checks, local real-CLI and isolated SSH read-only normal-path integration tests, SSH remote execution error classification hardening, and initial manual dual-target (local + SSH) read-only verification in the native DSH Web chat UI are complete. The seventh read-only tool `fast_https_logs` is now implemented (restricted to `access` and `error` with strict argument whitelisting, `limit+1` truncation detection, secret/PII/query-string scrubbing, and a 32 KiB UTF-8 rendered budget; `logs query`, `system`/`safe` logs, and arbitrary file reads remain disabled). Batch inspection, a dedicated plugin management GUI, password authentication, and write operations remain disabled. All 12 [isolated SSH failure tests](docs/08-发行包实测.md) passed. Real SSH log verification and updated DSH Web manual acceptance for `fast_https_logs` remain pending.

Open a reviewed local checkout in an empty test profile with Node.js ≥ 24.9 and pnpm. In a DSH session that supports bundle installation, paste the following.

> Verify the workspace root contains cordis.patch.yml and package.json names dsh-connect-fast-https. Show the absolute path and profile for human approval. Use only plugin_manager with install_bundle and the reviewed path as target. Stop on missing support, existing installation, blocked scripts or additional permissions. Never open a terminal, fetch substitute packages or access credentials. Run only fast_https_server list after activation and report the target count.

Expect zero targets. Administrators configure targets outside chat. The planned read-only workflow uses supported Fast-Https commands and services exclusively. Missing capabilities go to the service maintainers.

[Security](docs/04-安全与凭据.md) · [MIT License](LICENSE)
