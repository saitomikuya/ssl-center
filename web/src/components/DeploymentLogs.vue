<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { listDeploymentLogs, deploymentLog } from '@/api/deployments'
import type { DeployLog, DeploymentDTO } from '@/types/api'
import { formatDateTime } from '@/utils/format'
import ModalDialog from './ui/ModalDialog.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ target: DeploymentDTO | null }>()
const emit = defineEmits<{ close: [] }>()
const rows = ref<DeployLog[]>([])
const current = ref<DeployLog | null>(null)
const busy = ref(false)
const more = ref(false)
const error = ref('')
let active: AbortController | undefined
async function read(logId?: number) {
  const id = props.target?.id
  if (!id) return
  active?.abort()
  active = new AbortController()
  const { signal } = active
  busy.value = true
  error.value = ''
  try {
    if (logId) {
      const detail = await deploymentLog(id, logId, signal)
      if (!signal.aborted) current.value = detail
    } else {
      const page = await listDeploymentLogs(id, rows.value.at(-1)?.id, signal)
      if (signal.aborted) return
      rows.value.push(...page)
      more.value = page.length === 50
    }
  } catch (e) {
    if (!signal.aborted) error.value = e instanceof Error ? e.message : '读取部署历史失败'
  } finally {
    if (!signal.aborted) busy.value = false
  }
}
watch(() => props.target, (d) => {
  active?.abort()
  current.value = null
  rows.value = []
  more.value = false
  if (d) void read()
}, { immediate: true })
onBeforeUnmount(() => active?.abort())
</script>
<template>
  <ModalDialog :open="!!target" :title="`部署推送日志 · ${target?.name || ''}`" max-width="4xl" @close="emit('close')">
    <div class="space-y-3 text-xs text-slate-700">
      <div v-if="!rows.length && !busy && !error" class="py-8 text-center">暂无推送记录</div>
      <article v-for="log in rows" :key="log.id" class="rounded-xl border border-slate-200 p-3">
        <button type="button" class="flex w-full flex-wrap items-center gap-2 text-left"
          :aria-expanded="current?.id === log.id" @click="current?.id === log.id ? current = null : read(log.id)">
          <StatusBadge :status="log.status" />
          <span>{{ formatDateTime(log.started_at) }}</span>
          <span>{{ log.trigger_type }}</span>
          <span>{{ log.tls_verified ? '指纹已验证' : '无验证通过记录' }}</span>
          <span class="ml-auto font-medium text-indigo-700">{{ current?.id === log.id ? '收起' : '查看详情' }}</span>
        </button>
        <p v-if="log.error_message" class="mt-2 break-all text-amber-800">{{ log.error_message }}</p>
        <div v-if="current?.id === log.id" class="mt-2 space-y-2 break-all">
          <p>退出码 {{ current.exit_code ?? '—' }} · 观测指纹 {{ current.tls_observed_fp || '—' }}</p>
          <p v-if="!log.error_message && current.error_message">{{ current.error_message }}</p>
          <pre v-if="current.stdout || current.stderr" class="max-h-72 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-3 text-slate-100">{{ [current.stdout, current.stderr].filter(Boolean).join('\n') }}</pre>
        </div>
      </article>
      <p v-if="error" role="alert" class="text-rose-700">{{ error }}</p>
      <p v-if="busy" role="status">正在读取…</p>
      <button v-else-if="more || (!rows.length && error)" type="button" class="text-indigo-700" @click="read()">{{ error ? '重试' : '加载更早记录' }}</button>
    </div>
  </ModalDialog>
</template>
