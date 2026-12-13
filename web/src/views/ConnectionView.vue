<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { CloudOff, RefreshCw } from 'lucide-vue-next'
import { authState } from '@/stores/auth'

const route = useRoute()
const router = useRouter()
const retrying = ref(false)
async function retry() {
  retrying.value = true
  authState.checked = false
  const path = String(route.query.redirect || '/')
  try { await router.replace(path.startsWith('/') && !path.startsWith('//') ? path : '/') }
  finally { retrying.value = false }
}
</script>
<template>
  <main class="grid min-h-dvh place-items-center bg-slate-50 p-5">
    <section class="w-full max-w-sm rounded-2xl border bg-white p-7 shadow-sm" role="alert">
      <CloudOff class="mb-4 size-8 text-slate-600" />
      <h1 class="text-lg font-semibold text-slate-900">暂时无法连接控制台</h1>
      <p class="mb-6 mt-2 text-sm text-slate-600">{{ authState.connectionError }}</p>
      <button type="button" class="flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm text-white" :disabled="retrying" @click="retry">
        <RefreshCw class="size-4" :class="{ 'animate-spin': retrying }" />重新连接
      </button>
    </section>
  </main>
</template>
