import { ApiError } from '@/api/client'
import { showToast } from '@/stores/toast'
import { createRouter, createWebHistory } from 'vue-router'
import { getMe } from '@/api/auth'
import { listHosts } from '@/api/hosts'
import { applyAuthMe, authState, clearAuthState } from '@/stores/auth'

const LoginView = () => import('@/views/LoginView.vue')
const ChangePasswordView = () => import('@/views/ChangePasswordView.vue')
const DashboardView = () => import('@/views/DashboardView.vue')
const CertificatesView = () => import('@/views/CertificatesView.vue')
const HostsView = () => import('@/views/HostsView.vue')
const CredentialsView = () => import('@/views/CredentialsView.vue')
const SettingsView = () => import('@/views/SettingsView.vue')

export const router = createRouter({
  history: createWebHistory(),
  scrollBehavior(to, _from, saved) {
    if (saved) return saved
    if (to.hash === '#deliveries' || to.hash === '#webhooks') return { el: to.hash, top: 92 }
    return { top: 0 }
  },
  routes: [
    { path: '/connection', name: 'connection', component: () => import('@/views/ConnectionView.vue'), meta: { public: true } },
    { path: '/login', name: 'login', component: LoginView, meta: { public: true } },
    {
      path: '/change-password',
      name: 'change-password',
      component: ChangePasswordView,
      meta: { allowMustChange: true },
    },
    { path: '/', name: 'dashboard', component: DashboardView },
    { path: '/certificates', name: 'certificates', component: CertificatesView },
    { path: '/hosts', name: 'hosts', component: HostsView },
    { path: '/credentials', name: 'credentials', component: CredentialsView },
    { path: '/settings', name: 'settings', component: SettingsView },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

async function ensureAuthChecked() {
  if (authState.checked) return
  try {
    const me = await getMe()
    applyAuthMe(me)
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) clearAuthState()
    else authState.connectionError = err instanceof Error ? err.message : '连接失败，请检查网络后重试'
  }
}

router.beforeEach(async (to, from) => {
  if (to.name === 'connection') return true
  if (to.name === 'hosts' && from.name !== 'hosts' &&
      (!authState.checked || (authState.authenticated && !authState.mustChangePassword))) {
    // Overlap the two protected GETs on a direct visit. Only this navigation
    // can consume the result, after the session guard allows the page.
    const initial = listHosts(!authState.checked)
    to.meta.initialHosts = initial
    void initial.catch(() => {}) // HostsView handles failures if navigation succeeds.
  }
  await ensureAuthChecked()
  if (authState.connectionError) return { path: '/connection', query: { redirect: to.fullPath } }

  if (to.meta.public) {
    if (authState.authenticated) {
      return authState.mustChangePassword ? '/change-password' : '/'
    }
    return true
  }

  if (!authState.authenticated) {
    return { path: '/login', query: to.fullPath !== '/' ? { redirect: to.fullPath } : undefined }
  }

  if (authState.mustChangePassword && !to.meta.allowMustChange) {
    return '/change-password'
  }

  return true
})

router.onError((error) => {
  if (/dynamically imported module|module script|chunk|Importing a module/i.test(error.message)) {
    if (window.confirm('页面资源已更新或网络暂时不可用。请先保留草稿。现在刷新页面吗？')) window.location.reload()
  } else showToast('error', '页面加载失败，请稍后重试')
})
