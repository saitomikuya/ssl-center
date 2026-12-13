import { computed, ref, watch, type ComputedRef } from 'vue'
import type { HostDTO, CaddySaveResponse } from '@/types/api'
import { caddyDrafts } from '@/stores/drafts'

export function workspaceKey(host: HostDTO | null) {
  return host ? JSON.stringify([host.id, host.host, host.port, host.username, host.caddy_host_caddyfile,
    host.caddy_container, host.caddy_container_caddyfile]) : ''
}

export function publicationFailure(res: CaddySaveResponse) {
  if (res.rolled_back && res.restore_ok && res.rollback_reload_ok) return '发布未生效，旧文件已恢复并重载'
  if (res.restore_ok) return '已恢复原文件状态，运行中的配置待核实'
  return '发布未完成，文件和运行状态待核实'
}

// Only a confirmed write + reload advances the editor baseline. A later edit
// stays dirty even if the previous request was successful.
export function useCaddyDraft(host: ComputedRef<HostDTO | null>) {
  const workspace = computed(() => workspaceKey(host.value))
  const caddyContent = ref('')
  const caddySavedContent = ref('')
  const expectedSHA256 = ref('')
  const caddyLoadedOnce = ref(false)
  const caddyHostPath = ref('')
  const draft = computed(() => caddyDrafts.get(workspace.value))
  const isCaddyDirty = computed(() => caddyLoadedOnce.value && caddyContent.value !== caddySavedContent.value)

  function resetWorking() {
    caddyLoadedOnce.value = false
    caddyContent.value = caddySavedContent.value = expectedSHA256.value = caddyHostPath.value = ''
  }
  function setBaseline(content: string, hash: string, path: string, keepText = false) {
    caddyLoadedOnce.value = false
    caddyHostPath.value = path
    expectedSHA256.value = hash
    caddySavedContent.value = content
    if (!keepText) caddyContent.value = content
    caddyLoadedOnce.value = true
  }
  function discardDraft() {
    caddyDrafts.delete(workspace.value)
  }
  function restoreDraft() {
    const saved = draft.value
    if (!saved || !caddyLoadedOnce.value || saved.path !== caddyHostPath.value) return
    // Keep the original hash. If remote content changed, save will conflict.
    caddyContent.value = saved.content
    if (saved.hash !== expectedSHA256.value && saved.content !== caddySavedContent.value) {
      setBaseline(saved.base, saved.hash, saved.path, true)
    }
  }
  // Only a user edit back to the saved text discards a different draft.
  // setBaseline temporarily disables this watcher while assigning remote text.
  watch(caddyContent, () => {
    if (caddyLoadedOnce.value && !isCaddyDirty.value && draft.value?.path === caddyHostPath.value) discardDraft()
  }, { flush: 'sync' })
  watch([caddyContent, caddySavedContent, caddyLoadedOnce, expectedSHA256], () => {
    if (!caddyLoadedOnce.value || !workspace.value || !caddyHostPath.value) return
    if (isCaddyDirty.value) {
      caddyDrafts.set(workspace.value, {
        content: caddyContent.value, base: caddySavedContent.value, hash: expectedSHA256.value,
        path: caddyHostPath.value, host: workspace.value,
      })
    } else if (draft.value?.content === caddyContent.value) discardDraft()
  })
  return { caddyContent, caddySavedContent, caddyLoadedOnce, expectedSHA256, caddyHostPath, workspace,
    draft, isCaddyDirty, resetWorking, setBaseline, discardDraft, restoreDraft }
}
