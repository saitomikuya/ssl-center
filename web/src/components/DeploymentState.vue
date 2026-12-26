<script setup lang="ts">
import { computed, ref } from 'vue'
import { recoverDeployment } from '@/api/deployments'
import ConfirmDialog from '@/components/ui/ConfirmDialog.vue'
import { showToast } from '@/stores/toast'
import type { DeploymentDTO } from '@/types/api'

const props = defineProps<{ target: DeploymentDTO }>()
const emit = defineEmits<{ recovered: [] }>()
const saving = ref(false)
const confirmOpen = ref(false)
const labels: Record<string, string> = {
  verified: '指纹已验证', stale: '指纹待更新', unverified: '已重载 · 未启用校验',
  awaiting_verification: '待 TLS 验证', written: '仅写入文件', disabled: '已暂停',
  running: '推送中', pending: '待推送', recovery_required: '待恢复', failed: '推送失败',
}
const state = computed(() => props.target.recovery_pending ? 'recovery_required' : props.target.sync_state)
const confirmMessage = computed(() => {
  const d = props.target
  return `将用上次推送前的文件恢复「${d.name}」并按配置重载，请确认目标主机和路径未被改作他用：\n${d.fullchain_path}\n${d.privkey_path}`
})

async function recover() {
  if (saving.value) return
  saving.value = true
  try {
    await recoverDeployment(props.target.id)
    confirmOpen.value = false
    showToast('success', '旧文件已恢复，请核对后按需重新推送')
    emit('recovered')
  } catch (e) {
    showToast('error', e instanceof Error ? e.message : '恢复未完成')
  } finally { saving.value = false }
}
</script>
<template>
  <span class="shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium"
    :class="state === 'verified' ? 'bg-emerald-50 text-emerald-800'
      : ['failed','recovery_required'].includes(state) ? 'bg-rose-50 text-rose-800'
      : ['disabled','pending'].includes(state) ? 'bg-slate-100 text-slate-700' : 'bg-amber-50 text-amber-800'">
    {{ labels[state] || '待核对' }}
  </span>
  <span v-if="target.path_conflict" class="whitespace-nowrap text-xs font-semibold text-rose-700">路径冲突，请调整部署配置</span>
  <button v-if="target.recovery_pending" class="shrink-0 whitespace-nowrap rounded border border-rose-300 px-2 py-1 text-xs text-rose-800 hover:bg-rose-50"
    :disabled="saving" type="button" @click="confirmOpen = true">{{ saving ? '恢复中…' : '恢复旧文件' }}</button>
  <ConfirmDialog
    :open="confirmOpen"
    title="恢复旧部署文件"
    :message="confirmMessage"
    confirm-text="确认恢复"
    danger
    :loading="saving"
    @confirm="recover"
    @cancel="confirmOpen = false"
  />
</template>
