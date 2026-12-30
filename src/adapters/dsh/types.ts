/**
 * Minimal structural types for DSH 0.3.0-rc.4 client APIs used by the adapter.
 * Keeping these local avoids adding `@deepseek-ai/dsh-client-*` packages as
 * runtime dependencies of the plugin.
 */

export interface DshSlotRegistry {
  inject(slotName: string, setup: () => (() => void) | Iterable<() => void, void, void>): () => void
  register(options: Record<string, unknown>, component: unknown): () => void
}

export interface DshThemeSnapshot {
  active?: {
    colorScheme?: 'light' | 'dark'
  }
}

export interface DshThemeService {
  getTheme(): DshThemeSnapshot
}

export interface DshLayoutService {
  selectPanel(panelId: string | null): void
}

export interface DshClientContext {
  slots: DshSlotRegistry
  get?(serviceName: string): unknown
  on?(event: string, listener: (snapshot: DshThemeSnapshot) => void): () => void
  inject?(services: string[], callback: (scoped: DshClientContext) => void): () => void
  effect?(factory: () => (() => void) | void, label?: string): () => void
}
