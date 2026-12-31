/**
 * DSH 0.3.0-rc.4 native client registration.
 *
 * Registers:
 * - `main` keyed slot (`key: 'dsh-connect-fast-https'`) rendering the live workbench.
 * - `sidebar.panellist` list entry (`id: 'dsh-connect-fast-https'`, `label: 'Fast-Https'`)
 *   nested inside `main`'s declaration lifetime so unloading cleanly removes both.
 *
 * Only `slots` is required; `theme`, `layout`, and `connection` are accessed
 * optionally so the plugin remains safe on older or stripped host profiles.
 * Live mode never falls back to demo data.
 */

import { useEffect, useMemo, useState } from 'react'
import type { WorkbenchHostAdapter, WorkbenchThemeMode } from '../../contracts/workbench'
import { WorkbenchApp } from '../../ui/pages/WorkbenchApp'
import { createReturnToHost, readDshTheme, subscribeDshTheme } from './host-bridge'
import { FastHttpsPanelIcon } from './icon'
import { createDshLiveDataPort } from './live-data'
import type { DshClientContext, DshConnectionService } from './types'

export const PANEL_ID = 'dsh-connect-fast-https'
export const PLUGIN_NAME = 'dsh-connect-fast-https'

/** Cordis client plugin identity and required service. */
export const name = PLUGIN_NAME
export const inject = ['slots']

function createConnectedWorkbench(ctx: DshClientContext) {
  return function ConnectedFastHttpsWorkbench() {
    const port = useMemo(
      () => createDshLiveDataPort(() => ctx.get?.('connection') as DshConnectionService | undefined),
      [],
    )
    const [hostTheme, setHostTheme] = useState<WorkbenchThemeMode>(() => readDshTheme(ctx))

    useEffect(() => {
      setHostTheme(readDshTheme(ctx))
      return subscribeDshTheme(ctx, setHostTheme)
    }, [])

    const host = useMemo<WorkbenchHostAdapter>(
      () => ({
        hostTheme,
        hostLabel: 'DSH Web',
        onReturnToHost: createReturnToHost(ctx),
      }),
      [hostTheme],
    )

    return <WorkbenchApp port={port} host={host} />
  }
}

export function apply(ctx: DshClientContext): void {
  if (!ctx?.slots || typeof ctx.slots.inject !== 'function' || typeof ctx.slots.register !== 'function') {
    return
  }

  const ConnectedWorkbench = createConnectedWorkbench(ctx)

  ctx.slots.inject('main', function* () {
    yield ctx.slots.register(
      {
        name: 'main',
        key: PANEL_ID,
      },
      ConnectedWorkbench,
    )
    yield ctx.slots.inject('sidebar.panellist', () =>
      ctx.slots.register(
        {
          name: 'sidebar.panellist',
          id: PANEL_ID,
          order: 20,
          label: 'Fast-Https',
        },
        FastHttpsPanelIcon,
      ),
    )
  })
}
