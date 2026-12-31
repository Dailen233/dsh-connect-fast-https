/**
 * Client entry point for `dsh-connect-fast-https`.
 *
 * Bundled by `scripts/build-client.mjs` into the package's exported `client.js`
 * following DSH's `window.__ModuleLoader__.load` contract.
 */

export { apply, inject, name, PANEL_ID } from '../adapters/dsh/register'
