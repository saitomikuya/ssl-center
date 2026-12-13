<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import type { Delivery, StorageUsage, ExternalPath } from '@/types/api'
import { recentDeliveries, storageUsage, externalPaths } from '@/api/settings'
import { formatDateTime } from '@/utils/format'
import { showToast } from '@/stores/toast'
import ModalDialog from './ui/ModalDialog.vue'

const failed = ref(useRoute().query.failed === '1')
const list = ref<Delivery[]>([])
const storage = ref<StorageUsage>()
const paths = ref<ExternalPath[]>([])
const loading = ref(false)
const loadError = ref('')
const showingPaths = ref(false)
const loadingPaths = ref(false)
const morePaths = ref(false)
const labels: Record<string, string> = { failed: '最终失败', sending: '投递中', queued: '等待投递', delivered: '已投递' }

function bytes(value: number) {
  if (value < 0) return '未知'
  const unit = Math.min(4, Math.floor(Math.log(Math.max(1, value)) / Math.log(1024)))
  return (value / (1024 ** unit)).toFixed(unit > 0 ? 1 : 0) + ' ' + ['B','KiB','MiB','GiB','TiB'][unit]
}
const usage = computed(() => {
  const s = storage.value
  return s && [
    ['数据库及日志', bytes(s.database_bytes)], ['其中快照正文', bytes(s.snapshot_bytes)],
    ['内部证书', bytes(s.certificate_bytes)], ['恢复前留档', bytes(s.restore_point_bytes)], ['磁盘可用', bytes(s.free_bytes)],
  ]
})
let request = 0
async function refresh() {
  const current = ++request
  loading.value = true
  loadError.value = ''
  const [d, s] = await Promise.allSettled([recentDeliveries(failed.value), storageUsage()])
  if (current !== request) return
  if (d.status === 'fulfilled') list.value = d.value || []
  else loadError.value = '投递记录读取失败'
  if (s.status === 'fulfilled') storage.value = s.value
  else loadError.value += ' 存储统计读取失败'
  loading.value = false
}
async function showPaths(reset = false) {
  if (loadingPaths.value) return
  if (reset) paths.value = []
  showingPaths.value = loadingPaths.value = true
  try {
    const page = await externalPaths(paths.value.at(-1)?.id)
    paths.value.push(...page)
    morePaths.value = page.length === 50
  } catch (e) {
    showToast('error', e instanceof Error ? e.message : '无法读取外部路径')
    showingPaths.value = false
  } finally { loadingPaths.value = false }
}
onMounted(refresh)
defineExpose({ refresh })
</script>

<template>
  <section id="deliveries" class="space-y-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <h2 class="font-semibold text-slate-900">通知投递与存储</h2>
      <div class="flex flex-wrap gap-4 text-sm text-indigo-700">
        <button type="button" @click="showPaths(true)">核对外部路径</button>
        <button type="button" :disabled="loading" @click="refresh">{{ loading ? '读取中…' : '刷新记录' }}</button>
      </div>
    </div>
    <p v-if="loadError" role="alert" class="text-sm text-rose-700">{{ loadError }}</p>
    <dl v-if="usage" class="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-5">
      <div v-for="[key, value] in usage" :key="key" class="rounded-lg bg-slate-50 p-3">
        <dt class="text-xs text-slate-600">{{ key }}</dt>
        <dd class="mt-1 text-sm font-semibold tabular-nums text-slate-900">{{ value }}</dd>
      </div>
    </dl>
    <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-700">
      <span>最近 50 条自动通知 · 恢复前留档需手动管理</span>
      <label class="flex items-center gap-2"><input v-model="failed" type="checkbox" @change="refresh" />仅看最终失败</label>
    </div>
    <p v-if="!list.length && !loading && !loadError" class="text-sm text-slate-600">{{ failed ? '暂无最终失败记录' : '暂无自动投递记录' }}</p>
    <ol class="max-h-80 divide-y overflow-auto">
      <li v-for="row in list" :key="row.id" class="py-2 text-xs text-slate-700">
        <div class="flex flex-wrap gap-2">
          <strong :class="row.status === 'failed' ? 'text-rose-700' : 'text-slate-800'">{{ labels[row.status] || row.status }}</strong>
          <span>{{ formatDateTime(row.created_at) }}</span><span>端点 #{{ row.webhook_id }}</span><span>{{ row.event }}</span>
          <span>尝试 {{ row.attempts }} 次</span><span v-if="row.status === 'queued'">下次 {{ formatDateTime(row.next_attempt) }}</span>
        </div>
        <p v-if="row.last_error" class="mt-1 text-rose-700">{{ row.last_error }}</p>
      </li>
    </ol>
    <ModalDialog :open="showingPaths" title="外部部署路径" subtitle="恢复会重建内部证书目录。跨主机迁移时，请逐项确认外部目录、挂载和重载配置。" max-width="4xl" @close="showingPaths = false">
      <p v-if="!loadingPaths && !paths.length">暂无部署目标</p>
      <ul class="divide-y text-xs text-slate-700">
        <li v-for="row in paths" :key="row.id" class="space-y-1 py-3">
          <router-link :to="{path:'/certificates', query:{certId: row.certificate_id, tab:'deployments'}}" class="break-all font-medium text-indigo-700">{{ row.host }} · {{ row.domain }} · {{ row.enabled ? '已启用' : '已暂停' }} ↗</router-link>
          <p class="font-mono">{{ row.chain }}<br />{{ row.key }}<br v-if="row.issuer" />{{ row.issuer }}</p>
        </li>
      </ul>
      <p v-if="loadingPaths" role="status">正在读取…</p>
      <button v-else-if="morePaths" type="button" class="text-sm text-indigo-700" @click="showPaths()">加载更多</button>
    </ModalDialog>
  </section>
</template>
