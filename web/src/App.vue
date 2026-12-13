<script setup lang="ts">
import { computed, onMounted, onUnmounted } from 'vue'
import { caddyDrafts } from '@/stores/drafts'

function warnBeforeClosing(event: BeforeUnloadEvent) {
  if (!caddyDrafts.size) return
  event.preventDefault()
  event.returnValue = ''
}
onMounted(() => window.addEventListener('beforeunload', warnBeforeClosing))
onUnmounted(() => window.removeEventListener('beforeunload', warnBeforeClosing))
import { useRoute } from 'vue-router'
import AppLayout from '@/components/AppLayout.vue'
import ToastContainer from '@/components/ui/ToastContainer.vue'

const route = useRoute()
const isAuthPage = computed(() => !route.name || route.path === '/login' || route.path === '/connection')
</script>

<template>
  <ToastContainer />
  <router-view v-if="isAuthPage" />
  <AppLayout v-else>
    <router-view />
  </AppLayout>
</template>
