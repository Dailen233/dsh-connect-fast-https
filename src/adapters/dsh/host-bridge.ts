/**
 * Bridge between DSH host services (optional `theme` and `layout`) and the
 * host-agnostic `WorkbenchHostAdapter` interface.
 */

import type { WorkbenchThemeMode } from '../../contracts/workbench'
import type { DshClientContext, DshLayoutService, DshThemeService, DshThemeSnapshot } from './types'

function readBodyTheme(): WorkbenchThemeMode {
  if (typeof document === 'undefined' || !document.body) return 'light'
  return document.body.hasAttribute('data-ds-dark-theme') ? 'dark' : 'light'
}

function readSnapshotTheme(snapshot: DshThemeSnapshot | undefined): WorkbenchThemeMode | null {
  const scheme = snapshot?.active?.colorScheme
  return scheme === 'dark' || scheme === 'light' ? scheme : null
}

export function readDshTheme(ctx: DshClientContext): WorkbenchThemeMode {
  const themeSvc = ctx.get?.('theme') as DshThemeService | undefined
  if (themeSvc && typeof themeSvc.getTheme === 'function') {
    const resolved = readSnapshotTheme(themeSvc.getTheme())
    if (resolved) return resolved
  }
  return readBodyTheme()
}

export function subscribeDshTheme(
  ctx: DshClientContext,
  listener: (mode: WorkbenchThemeMode) => void,
): () => void {
  const cleanups: (() => void)[] = []

  if (typeof ctx.on === 'function') {
    try {
      const off = ctx.on('theme/change', (snapshot) => {
        const resolved = readSnapshotTheme(snapshot)
        if (resolved) listener(resolved)
      })
      if (typeof off === 'function') cleanups.push(off)
    } catch {
      // Optional event subscription; fall back to DOM attribute observation below.
    }
  }

  if (typeof MutationObserver !== 'undefined' && typeof document !== 'undefined' && document.body) {
    const observer = new MutationObserver(() => {
      listener(readBodyTheme())
    })
    observer.observe(document.body, { attributes: true, attributeFilter: ['data-ds-dark-theme'] })
    cleanups.push(() => observer.disconnect())
  }

  return () => {
    for (const cleanup of cleanups) {
      try {
        cleanup()
      } catch {
        // Ignore teardown failures from already-disposed host listeners.
      }
    }
  }
}

export function createReturnToHost(ctx: DshClientContext): (() => void) | undefined {
  const layoutSvc = ctx.get?.('layout') as DshLayoutService | undefined
  if (layoutSvc && typeof layoutSvc.selectPanel === 'function') {
    return () => {
      layoutSvc.selectPanel(null)
    }
  }
  return undefined
}
