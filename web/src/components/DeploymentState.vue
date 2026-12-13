<script setup lang="ts">
import { computed, ref } from 'vue'
import { recoverDeployment } from '@/api/deployments'
import { showToast } from '@/stores/toast'
import type { DeploymentDTO } from '@/types/api'

const props = defineProps<{ target: DeploymentDTO }>()
const emit = defineEmits<{ recovered: [] }>()
const saving = ref(false)
const labels: Record<string, string> = {
  verified: '指纹已验证', stale: '指纹待更新', unverified: '已重载 · 未启用校验',
  awaiting_verification: '待 TLS 验证', written: '仅写入文件', disabled: '已暂停',
  running: '推送中', pending: '待推送', recovery_required: '待恢复', failed: '推送失败',
}
const state = computed(() => props.target.recovery_pending ? 'recovery_required' : props.target.sync_state)
async function recover() {
  const d = props.target
  if (saving.value || !confirm(`将用上次推送前的文件恢复「${d.name}」并按配置重载。请确认目标主机和路径未被改作他用。\n${d.fullchain_path}\n${d.privkey_path}`)) return
  saving.value = true
  try {
    await recoverDeployment(d.id)
    showToast('success', '旧文件已恢复，请核对后按需重新推送')
    emit('recovered')
  } catch (e) {
    showToast('error', e instanceof Error ? e.message : '恢复未完成')
  } finally { saving.value = false }
}
</script>
<template>
  <span class="rounded-full px-2 py-0.5 text-xs font-medium"
    :class="state === 'verified' ? 'bg-emerald-50 text-emerald-800'
      : ['failed','recovery_required'].includes(state) ? 'bg-rose-50 text-rose-800'
      : ['disabled','pending'].includes(state) ? 'bg-slate-100 text-slate-700' : 'bg-amber-50 text-amber-800'">
    {{ labels[state] || '待核对' }}
  </span>
  <span v-if="target.path_conflict" class="text-xs font-semibold text-rose-700">路径冲突，请调整部署配置</span>
  <button v-if="target.recovery_pending" class="rounded border border-rose-300 px-2 py-1 text-xs text-rose-800"
    :disabled="saving" type="button" @click="recover">{{ saving ? '恢复中…' : '恢复旧文件' }}</button>
</template>
