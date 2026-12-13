<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Server,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-vue-next'
import { clearAuthState } from '@/stores/auth'
import { toastState } from '@/stores/toast'
import { clearDrafts, caddyDrafts } from '@/stores/drafts'
import { ApiError } from '@/api/client'
import { logout } from '@/api/auth'
import { showToast } from '@/stores/toast'

const route = useRoute()
const router = useRouter()
const mobileOpen = ref(false)
const loggingOut = ref(false)

const navItems = [
  { name: 'dashboard', path: '/', label: '概览', icon: LayoutDashboard },
  { name: 'certificates', path: '/certificates', label: '证书管理', icon: ShieldCheck },
  { name: 'hosts', path: '/hosts', label: '主机与 Caddy', icon: Server },
  { name: 'credentials', path: '/credentials', label: '凭据中心', icon: KeyRound },
  { name: 'settings', path: '/settings', label: '系统设置', icon: Settings },
]

const currentTitle = computed(() => {
  const found = navItems.find((item) => item.path === route.path)
  if (found) return found.label
  if (route.path === '/change-password') return '修改管理员密码'
  return 'SSL Center'
})

const logoutError = ref('')
const menuButton = ref<HTMLButtonElement>()
const navigation = ref<HTMLElement>()
const desktop = window.matchMedia('(min-width: 1024px)')
function onResize() { if (desktop.matches) mobileOpen.value = false }
desktop.addEventListener('change', onResize)
onBeforeUnmount(() => desktop.removeEventListener('change', onResize))
watch(mobileOpen, async (open) => {
  await nextTick()
  if (open) navigation.value?.querySelector<HTMLElement>('a[aria-current],a')?.focus()
  else if (!desktop.matches) menuButton.value?.focus()
})

async function handleLogout() {
  if (loggingOut.value) return
  if (caddyDrafts.size && !window.confirm('退出后将清除本页未发布的配置草稿，确定退出吗？')) return
  loggingOut.value = true
  logoutError.value = ''
  let expired = false
  try {
    const result = await logout()
    if (!result.logged_out) throw new Error()
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) expired = true
    else {
      logoutError.value = '未能确认会话已撤销，请检查网络后重试退出。'
      return
    }
  } finally {
    loggingOut.value = false
  }
  clearDrafts()
  clearAuthState()
  showToast('info', expired ? '登录会话已过期' : '已退出登录')
  await router.replace('/login')
}
</script>

<template>
  <div class="flex min-h-screen bg-slate-50 text-slate-900">
    <!-- Mobile backdrop -->
    <div
      v-if="mobileOpen"
      class="fixed inset-0 z-30 bg-slate-900/40 lg:hidden"
      @click="mobileOpen = false"
    />

    <!-- Sidebar -->
    <aside
      id="navigation" ref="navigation"
      @keydown.esc="mobileOpen = false"
      class="fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-200 lg:transition-none lg:sticky lg:top-0 lg:h-screen lg:shrink-0 lg:translate-x-0"
      :class="mobileOpen ? 'translate-x-0' : 'invisible -translate-x-full lg:visible'"
    >
      <div class="flex h-16 shrink-0 items-center justify-between border-b border-slate-200 px-5">
        <router-link to="/" class="flex items-center gap-2.5">
          <div class="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-600 text-white shadow-sm">
            <ShieldCheck class="h-5 w-5" />
          </div>
          <div>
            <div class="text-sm font-bold tracking-tight text-slate-900">SSL Center</div>
            <div class="text-[11px] font-medium text-slate-500">ACME &amp; Caddy 运维中心</div>
          </div>
        </router-link>
        <button
          type="button"
          aria-label="收起导航" class="rounded-lg p-1 text-slate-400 hover:bg-slate-100 lg:hidden"
          @click="mobileOpen = false"
        >
          <X class="h-5 w-5" />
        </button>
      </div>

      <nav aria-label="主导航" class="flex-1 space-y-1 overflow-y-auto px-3 py-4">
        <router-link
          v-for="item in navItems"
          :key="item.path"
          :to="item.path"
          class="flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition"
          :class="
            route.path === item.path
              ? 'bg-indigo-50 text-indigo-700'
              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
          "
          @click="mobileOpen = false"
        >
          <component
            :is="item.icon"
            class="h-4 w-4 shrink-0"
            :class="route.path === item.path ? 'text-indigo-600' : 'text-slate-400'"
          />
          <span>{{ item.label }}</span>
        </router-link>
      </nav>

      <div class="shrink-0 border-t border-slate-200 p-3">
        <p v-if="logoutError" role="alert" class="mb-2 rounded-lg bg-rose-50 p-3 text-xs text-rose-800">{{ logoutError }}</p>
        <button
          type="button"
          class="flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium text-slate-600 transition hover:bg-rose-50 hover:text-rose-700 disabled:opacity-50"
          :disabled="loggingOut"
          @click="handleLogout"
        >
          <LogOut class="h-4 w-4 shrink-0" />
          <span>{{ loggingOut ? '正在退出...' : '退出登录' }}</span>
        </button>
      </div>
    </aside>

    <!-- Main area -->
    <div :inert="mobileOpen" class="flex min-w-0 flex-1 flex-col">
      <!-- Maintenance banner -->
      <div
        v-if="toastState.maintenanceActive"
        class="border-b border-amber-200 bg-amber-50 px-4 py-2.5 text-center text-xs font-medium text-amber-800"
      >
        {{ toastState.maintenanceMessage }}
      </div>

      <!-- Top bar (mobile + page title) -->
      <header class="flex h-14 items-center justify-between border-b border-slate-200 bg-white px-4 sm:px-6 lg:hidden">
        <div class="flex items-center gap-3">
          <button
            type="button"
            class="rounded-lg p-1.5 text-slate-600 hover:bg-slate-100"
            ref="menuButton" aria-label="打开导航" aria-controls="navigation" :aria-expanded="mobileOpen" @click="mobileOpen = true"
          >
            <Menu class="h-5 w-5" />
          </button>
          <span class="text-sm font-semibold text-slate-900">{{ currentTitle }}</span>
        </div>
      </header>

      <main class="min-w-0 flex-1 px-3 py-4 sm:py-6 sm:px-6 lg:px-8">
        <div class="mx-auto max-w-7xl">
          <slot />
        </div>
      </main>
    </div>
  </div>
</template>
