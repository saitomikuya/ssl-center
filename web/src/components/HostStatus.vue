<script setup lang="ts">
import { computed } from 'vue'
import { Loader2 } from 'lucide-vue-next'
import type { HostDTO } from '@/types/api'
import { formatDateTime } from '@/utils/format'

const props = defineProps<{ host: HostDTO; recent: boolean; busy: boolean; error?: string }>()

const connection = computed(() => {
  if (props.busy) return { text: '检测中', tone: 'text-indigo-700 bg-indigo-50' }
  if (props.error) return { text: '复检未完成', tone: 'text-amber-800 bg-amber-50' }
  const h = props.host
  if (!h.last_check_at || h.last_check_ok == null) return { text: '未检测', tone: 'text-slate-600 bg-slate-100' }
  if (!props.recent) return { text: h.last_check_ok ? '上次正常' : '上次失败', tone: 'text-amber-800 bg-amber-50' }
  return h.last_check_ok
    ? { text: '在线', tone: 'text-emerald-800 bg-emerald-50' }
    : { text: '检测失败', tone: 'text-rose-800 bg-rose-50' }
})

const caddy = computed(() => {
  if (!props.host.caddy_enabled) return { text: '未启用 Caddy', tone: 'text-slate-500' }
  if (props.recent && !props.busy) {
    if (props.host.caddy_status === 'running') return { text: 'Caddy 运行中', tone: 'text-emerald-800' }
    if (props.host.caddy_status === 'stopped') return { text: 'Caddy 已停止', tone: 'text-rose-800' }
    return { text: 'Caddy 状态未知', tone: 'text-amber-800' }
  }
  return { text: 'Caddy 已启用', tone: 'text-slate-600' }
})
</script>

<template>
  <span class="inline-flex flex-wrap items-center gap-2" :title="error || (host.last_check_at ? '上次检测 ' + formatDateTime(host.last_check_at) : '请先测试连接')">
    <span class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-medium" :class="connection.tone">
      <Loader2 v-if="busy" class="h-3 w-3 animate-spin" aria-hidden="true" />
      <span v-else class="h-1.5 w-1.5 rounded-full bg-current" />
      {{ connection.text }}
    </span>
    <span :class="caddy.tone">{{ caddy.text }}</span>
  </span>
</template>
