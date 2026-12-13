import { shallowReactive } from 'vue'

// No storage, URL or cross-tab synchronization. Drafts survive a session
// renewal in this tab only. A different instance always needs a fresh review.
export interface CaddyDraft {
  content: string
  base: string
  hash: string
  path: string
  host: string
}
export const caddyDrafts = shallowReactive(new Map<string, CaddyDraft>())
export function clearDrafts() { caddyDrafts.clear() }
