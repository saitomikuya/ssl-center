<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { getRenewalAdvice, type RenewalAdvice } from '@/api/certificates'
import { formatDateTime } from '@/utils/format'

const props = defineProps<{ id: number; fingerprint: string }>()
const advice = ref<RenewalAdvice>()
const message = ref('')
const loading = ref(false)
const abort = new AbortController()
onBeforeUnmount(() => abort.abort())

async function query() {
  if (loading.value) return
  loading.value = true
  message.value = ''
  try {
    const result = await getRenewalAdvice(props.id, abort.signal)
    if (result.fingerprint !== props.fingerprint) {
      message.value = '证书已更换，请重新打开详情'
      return
    }
    advice.value = result
    if (result.status === 'unsupported') message.value = '此证书或 CA 不支持 ARI，继续使用本地设置'
    if (result.status === 'unavailable') message.value = '暂时无法获取 CA 建议，继续使用本地设置'
  } catch (error) {
    if (!abort.signal.aborted) message.value = error instanceof Error ? error.message : '暂时无法查询'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="space-y-1 pt-1 leading-5">
    <button v-if="!advice || advice.status === 'unavailable'" type="button" :disabled="loading"
      class="font-medium text-indigo-700 underline underline-offset-2 disabled:opacity-60" @click="query">
      {{ loading ? '正在查询…' : '查询 CA 建议续期窗口（ARI）' }}
    </button>
    <div role="status">
      <p v-if="advice?.status === 'available'">
        CA 建议窗口 {{ formatDateTime(advice.start) }} 至 {{ formatDateTime(advice.end) }}。仅供参考，本地计划不变。
      </p>
      <p v-else-if="message">{{ message }}</p>
    </div>
  </div>
</template>
