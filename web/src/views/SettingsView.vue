<script setup lang="ts">
import { onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  AlertTriangle,
  Bell,
  Clock,
  Download,
  Edit3,
  Eye,
  EyeOff,
  HardDriveDownload,
  KeyRound,
  Plus,
  Send,
  Trash2,
  Upload,
} from 'lucide-vue-next'
import { changePassword } from '@/api/auth'
import { exportBackup, restoreBackup } from '@/api/backup'
import { ApiError } from '@/api/client'
import { getSettings, pruneLogs, updateSettings } from '@/api/settings'
import {
  createWebhook,
  deleteWebhook,
  listWebhooks,
  testWebhook,
  updateWebhook,
} from '@/api/webhooks'
import OperationsPanel from '@/components/OperationsPanel.vue'
import { clearDrafts, caddyDrafts } from '@/stores/drafts'
import ConfirmDialog from '@/components/ui/ConfirmDialog.vue'
import ModalDialog from '@/components/ui/ModalDialog.vue'
import StatusBadge from '@/components/ui/StatusBadge.vue'
import { clearAuthState } from '@/stores/auth'
import { showToast } from '@/stores/toast'
import { formatDateTime } from '@/utils/format'
import type { PruneResult, RestoreResult, WebhookDTO, WebhookEventName } from '@/types/api'

const route = useRoute()
const router = useRouter()

type SettingsTab = 'general' | 'alerts' | 'backup' | 'security'
function resolveTabFromRoute(): SettingsTab {
  if (route.hash === '#webhooks' || route.hash === '#deliveries' || route.query.failed === '1') {
    return 'alerts'
  }
  const t = route.query.tab
  if (t === 'alerts' || t === 'backup' || t === 'security' || t === 'general') return t
  return 'general'
}
const activeTab = ref<SettingsTab>(resolveTabFromRoute())
watch(
  () => [route.query.tab, route.query.failed, route.hash],
  () => {
    activeTab.value = resolveTabFromRoute()
  },
)
function switchSettingsTab(tab: SettingsTab) {
  activeTab.value = tab
  void router.replace({ query: { ...route.query, tab }, hash: '' })
}

// ============================================================================
// Scheduler & Log Retention
// ============================================================================
const operations = ref<InstanceType<typeof OperationsPanel>>()
const settingsLoaded = ref(false)
const savedKeep = ref(0)
const settingsLoading = ref(false)
const settingsSaving = ref(false)
const pruning = ref(false)
const pruneResult = ref<PruneResult | null>(null)

const settingsForm = reactive({
  inspect_time: '03:00',
  renew_before_days: 30,
  expiring_warn_days: 7,
  log_retention_days: 30,
  log_max_rows: 5000,
  snapshot_keep: 0,
  timezone: 'Asia/Shanghai',
})

async function loadSettings() {
  settingsLoading.value = true
  try {
    const s = await getSettings()
    Object.assign(settingsForm, s)
    savedKeep.value = s.snapshot_keep || 0
    settingsLoaded.value = true
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '加载系统配置失败')
  } finally {
    settingsLoading.value = false
  }
}

async function doSaveSettings(keep: number) {
  settingsSaving.value = true
  try {
    const updated = await updateSettings({
      inspect_time: settingsForm.inspect_time,
      renew_before_days: Number(settingsForm.renew_before_days),
      expiring_warn_days: Number(settingsForm.expiring_warn_days),
      log_retention_days: Number(settingsForm.log_retention_days),
      log_max_rows: Number(settingsForm.log_max_rows),
      snapshot_keep: keep,
    })
    Object.assign(settingsForm, updated)
    savedKeep.value = updated.snapshot_keep || 0
    showToast('success', '调度与日志保留策略已保存')
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '保存设置失败')
  } finally {
    settingsSaving.value = false
  }
}

async function saveSettings() {
  if (!settingsLoaded.value || settingsSaving.value) return
  const keep = Number(settingsForm.snapshot_keep)
  if (keep > 0 && (!savedKeep.value || keep < savedKeep.value)) {
    openActionConfirm(
      '启用快照保留清理',
      `今后清理时，每台主机将按最近 ${keep} 份快照保留（额外保留最近基线、可用版本和未确认快照）。确认保存吗？`,
      '确认保存',
      false,
      () => doSaveSettings(keep),
    )
    return
  }
  await doSaveSettings(keep)
}

async function handlePruneLogs() {
  pruning.value = true
  try {
    const res = await pruneLogs()
    pruneResult.value = res
    void operations.value?.refresh()
    showToast('success', `日志清理完成，共删除 ${res.total_deleted} 条记录`)
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '日志清理失败')
  } finally {
    pruning.value = false
  }
}

// ============================================================================
// Webhooks
// ============================================================================
const ALL_WEBHOOK_EVENTS: { value: WebhookEventName; label: string; desc: string }[] = [
  { value: 'cert.issue_failed', label: 'cert.issue_failed', desc: '证书签发或续期失败' },
  { value: 'cert.expiring_soon', label: 'cert.expiring_soon', desc: '证书临近过期预警' },
  { value: 'deploy.failed', label: 'deploy.failed', desc: '部署推送或 TLS 校验失败' },
  { value: 'caddy.reload_failed', label: 'caddy.reload_failed', desc: 'Caddy 配置重载失败' },
  { value: 'cert.deployed', label: 'cert.deployed', desc: '证书续期并部署成功' },
]

const DEFAULT_EVENTS: WebhookEventName[] = [
  'cert.issue_failed',
  'cert.expiring_soon',
  'deploy.failed',
  'caddy.reload_failed',
]

const webhooks = ref<WebhookDTO[]>([])
const webhooksLoading = ref(false)
const webhookModalOpen = ref(false)
const editingWebhook = ref<WebhookDTO | null>(null)
const webhookSaving = ref(false)
const testingWebhookId = ref<number | null>(null)
const headersEditMode = ref<'kv' | 'json'>('kv')

const webhookForm = reactive({
  name: '',
  url: '',
  secret: '',
  enabled: true,
  events: [...DEFAULT_EVENTS] as string[],
  headerPairs: [] as { key: string; value: string }[],
  headersJson: '{}',
})

async function loadWebhooks() {
  webhooksLoading.value = true
  try {
    webhooks.value = await listWebhooks()
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '加载 Webhook 列表失败')
  } finally {
    webhooksLoading.value = false
  }
}

function openCreateWebhook() {
  editingWebhook.value = null
  headersEditMode.value = 'kv'
  Object.assign(webhookForm, {
    name: '',
    url: '',
    secret: '',
    enabled: true,
    events: [...DEFAULT_EVENTS],
    headerPairs: [],
    headersJson: '{}',
  })
  webhookModalOpen.value = true
}

function openEditWebhook(wh: WebhookDTO) {
  editingWebhook.value = wh
  headersEditMode.value = 'kv'
  Object.assign(webhookForm, {
    name: wh.name,
    url: '',
    secret: '',
    enabled: wh.enabled,
    events: [...wh.events],
    headerPairs: [],
    headersJson: '{}',
  })
  webhookModalOpen.value = true
}

function addHeaderPair() {
  webhookForm.headerPairs.push({ key: '', value: '' })
}

function removeHeaderPair(idx: number) {
  webhookForm.headerPairs.splice(idx, 1)
}

function buildHeadersMap(): Record<string, string> | undefined {
  if (headersEditMode.value === 'json') {
    const raw = webhookForm.headersJson.trim()
    if (!raw || raw === '{}') return undefined
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(parsed)) {
      if (k.trim()) out[k.trim()] = String(v ?? '')
    }
    return Object.keys(out).length > 0 ? out : undefined
  }
  const out: Record<string, string> = {}
  for (const pair of webhookForm.headerPairs) {
    if (pair.key.trim()) {
      out[pair.key.trim()] = pair.value
    }
  }
  return Object.keys(out).length > 0 ? out : undefined
}

async function submitWebhook() {
  if (!webhookForm.name.trim() || (!editingWebhook.value && !webhookForm.url.trim())) {
    showToast('warning', '请填写 Webhook 名称和 URL')
    return
  }

  let headers: Record<string, string> | undefined
  try {
    headers = buildHeadersMap()
  } catch {
    showToast('error', '自定义 Headers JSON 格式无效')
    return
  }

  webhookSaving.value = true
  try {
    if (editingWebhook.value) {
      await updateWebhook(editingWebhook.value.id, {
        name: webhookForm.name.trim(),
        url: webhookForm.url.trim() || undefined,
        headers,
        secret: webhookForm.secret.trim() ? webhookForm.secret.trim() : undefined,
        events: webhookForm.events,
        enabled: webhookForm.enabled,
      })
      showToast('success', 'Webhook 已更新')
    } else {
      await createWebhook({
        name: webhookForm.name.trim(),
        url: webhookForm.url.trim(),
        headers,
        secret: webhookForm.secret.trim() ? webhookForm.secret.trim() : undefined,
        events: webhookForm.events,
        enabled: webhookForm.enabled,
      })
      showToast('success', 'Webhook 创建成功')
    }
    webhookModalOpen.value = false
    await loadWebhooks()
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '保存 Webhook 失败')
  } finally {
    webhookSaving.value = false
  }
}

async function handleTestWebhook(wh: WebhookDTO) {
  testingWebhookId.value = wh.id
  try {
    const res = await testWebhook(wh.id)
    if (res.ok) {
      showToast('success', `Webhook「${wh.name}」测试发送成功 (HTTP ${res.status_code})`)
    } else {
      const detail = res.error || res.message
      showToast(
        'warning',
        detail
          ? `Webhook 测试失败 (HTTP ${res.status_code}): ${detail}`
          : `Webhook 返回异常状态码 HTTP ${res.status_code}`,
      )
    }
    await loadWebhooks()
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : 'Webhook 测试发送失败')
  } finally {
    testingWebhookId.value = null
  }
}

// ============================================================================
// Admin Password
// ============================================================================
const pwdForm = reactive({
  current_password: '',
  new_password: '',
  confirm_password: '',
})
const showCurrentPwd = ref(false)
const showNewPwd = ref(false)
const showConfirmPwd = ref(false)
const pwdSaving = ref(false)

async function submitPasswordChange() {
  if (!pwdForm.current_password || !pwdForm.new_password) {
    showToast('warning', '请输入当前密码与新密码')
    return
  }
  if (pwdForm.new_password.length < 8) {
    showToast('warning', '新密码长度至少为 8 位')
    return
  }
  if (pwdForm.new_password !== pwdForm.confirm_password) {
    showToast('warning', '两次输入的新密码不一致')
    return
  }

  pwdSaving.value = true
  try {
    await changePassword({
      current_password: pwdForm.current_password,
      new_password: pwdForm.new_password,
    })
    pwdForm.current_password = ''
    pwdForm.new_password = ''
    pwdForm.confirm_password = ''
    showToast('success', '管理员密码已更新')
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      showToast('error', '当前密码不正确')
    } else {
      showToast('error', err instanceof Error ? err.message : '修改密码失败')
    }
  } finally {
    pwdSaving.value = false
  }
}

// ============================================================================
// Backup & Restore
// ============================================================================
const exportPass = ref('')
const exportCheck = ref('')
const restorePass = ref('')
const exportProgress = ref(0)
const exportingBackup = ref(false)
const restoringBackup = ref(false)
const restoreFile = ref<File | null>(null)
const restoreResult = ref<RestoreResult | null>(null)
const restoreConfirmOpen = ref(false)

async function doExportBackup() {
  exportingBackup.value = true
  exportProgress.value = 0
  try {
    await exportBackup(exportPass.value, p => { exportProgress.value = p })
    exportPass.value = exportCheck.value = ''
    showToast('success', '备份已传输，请核对本地保存的文件')
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') return
    showToast('error', err instanceof Error ? err.message : '导出备份失败')
  } finally {
    exportingBackup.value = false
  }
}

async function handleExportBackup() {
  if (exportingBackup.value || restoringBackup.value) return
  const size = new TextEncoder().encode(exportPass.value).length
  if (size && (size < 10 || size > 1024)) return showToast('warning', '备份口令应为 10 至 1024 字节')
  if (exportPass.value !== exportCheck.value) return showToast('warning', '两次输入的口令不一致')
  openActionConfirm(
    '导出完整备份',
    size
      ? '将导出加密备份（.age），内含数据库、主密钥与证书私钥。请单独妥善保管口令，遗失后无法解密。确认导出吗？'
      : '将导出未加密备份（.tar.gz），内含数据库、主密钥与证书私钥，请确保保存位置安全。确认导出吗？',
    '确认导出',
    !size,
    doExportBackup,
  )
}

function handleRestoreFileSelect(e: Event) {
  const input = e.target as HTMLInputElement
  restoreFile.value = input.files?.[0] || null
}

function requestRestore() {
  if (!restoreFile.value) {
    showToast('warning', '请先选择 .tar.gz 或 .age 备份文件')
    return
  }
  if (/\.age$/i.test(restoreFile.value.name) && !restorePass.value) return showToast('warning', '请填写备份解密口令')
  restoreConfirmOpen.value = true
}

async function confirmRestore() {
  if (!restoreFile.value) return
  restoringBackup.value = true
  try {
    const res = await restoreBackup(restoreFile.value, restorePass.value)
    clearDrafts()
    restorePass.value = ''
    restoreResult.value = res
    restoreConfirmOpen.value = false
    if (res.relogin_required) {
      clearAuthState()
      showToast('success', res.message || '备份恢复成功，请使用备份中的管理员密码重新登录')
      await router.replace('/login')
    } else {
      showToast('success', res.message || '备份恢复完成')
    }
  } catch (err) {
    restoreConfirmOpen.value = false
    showToast('error', err instanceof Error ? err.message : '备份恢复失败')
  } finally {
    restoringBackup.value = false
  }
}

// ============================================================================
// Action & Delete Confirm
// ============================================================================
const actionConfirmOpen = ref(false)
const actionConfirmTitle = ref('')
const actionConfirmMessage = ref('')
const actionConfirmText = ref('确认')
const actionConfirmDanger = ref(false)
const actionConfirmLoading = ref(false)
let pendingActionFn: (() => Promise<void>) | null = null

function openActionConfirm(
  title: string,
  message: string,
  confirmText: string,
  danger: boolean,
  fn: () => Promise<void>,
) {
  actionConfirmTitle.value = title
  actionConfirmMessage.value = message
  actionConfirmText.value = confirmText
  actionConfirmDanger.value = danger
  pendingActionFn = fn
  actionConfirmOpen.value = true
}

async function runActionConfirm() {
  if (!pendingActionFn) return
  actionConfirmLoading.value = true
  try {
    await pendingActionFn()
    actionConfirmOpen.value = false
  } finally {
    actionConfirmLoading.value = false
  }
}

const deleteConfirmOpen = ref(false)
const deleteTargetWebhook = ref<WebhookDTO | null>(null)
const deleteLoading = ref(false)

function requestDeleteWebhook(wh: WebhookDTO) {
  deleteTargetWebhook.value = wh
  deleteConfirmOpen.value = true
}

async function confirmDeleteWebhook() {
  if (!deleteTargetWebhook.value) return
  deleteLoading.value = true
  try {
    await deleteWebhook(deleteTargetWebhook.value.id)
    showToast('success', 'Webhook 已删除')
    deleteConfirmOpen.value = false
    await loadWebhooks()
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '删除失败')
  } finally {
    deleteLoading.value = false
  }
}

onMounted(() => {
  void loadSettings()
  void loadWebhooks()
})
</script>

<template>
  <div class="space-y-5">
    <h1 class="text-2xl font-bold tracking-tight text-slate-900">系统设置</h1>

    <!-- 4-Tab Navigation -->
    <div class="overflow-x-auto border-b border-slate-200">
      <div class="flex min-w-max gap-5 sm:gap-7">
        <button
          v-for="tab in [
            { id: 'general', label: '常规与调度', icon: Clock },
            { id: 'alerts', label: '告警与投递', icon: Bell },
            { id: 'backup', label: '备份与恢复', icon: HardDriveDownload },
            { id: 'security', label: '安全与密码', icon: KeyRound },
          ] as const"
          :key="tab.id"
          type="button"
          class="inline-flex shrink-0 items-center gap-2 border-b-2 pb-3 text-sm font-semibold transition"
          :class="
            activeTab === tab.id
              ? 'border-indigo-600 text-indigo-600'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          "
          @click="switchSettingsTab(tab.id)"
        >
          <component :is="tab.icon" class="h-4 w-4" />
          {{ tab.label }}
        </button>
      </div>
    </div>

    <!-- Tab 1: General & Scheduler + Storage -->
    <div v-if="activeTab === 'general'" class="space-y-5">
      <section class="rounded-xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6">
        <div class="mb-5 flex items-center gap-2.5">
          <div class="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
            <Clock class="h-5 w-5" />
          </div>
          <div>
            <h2 class="text-base font-semibold text-slate-900">调度与日志保留策略</h2>
            <p class="text-xs text-slate-500">修改巡检时刻将立即热重载调度器</p>
          </div>
        </div>

        <button v-if="!settingsLoading && !settingsLoaded" class="text-sm text-indigo-700" type="button" @click="loadSettings">读取设置失败，点击重试</button>
        <form class="space-y-4" @submit.prevent="saveSettings">
          <fieldset :disabled="settingsSaving || !settingsLoaded">
          <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <div class="mb-1 flex items-center justify-between gap-2">
                <label for="setting-inspect-time" class="block text-xs font-medium text-slate-700">每日巡检时刻 (HH:MM)</label>
                <span class="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                  {{ settingsForm.timezone || 'Asia/Shanghai' }}
                </span>
              </div>
              <input
                id="setting-inspect-time"
                v-model="settingsForm.inspect_time"
                type="time"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label for="setting-renew-days" class="mb-1 block text-xs font-medium text-slate-700">默认提前续期天数</label>
              <input
                id="setting-renew-days"
                v-model.number="settingsForm.renew_before_days"
                type="number" required
                min="1"
                max="365"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm tabular-nums focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label for="setting-warn-days" class="mb-1 block text-xs font-medium text-slate-700">临期告警阈值（天）</label>
              <input
                id="setting-warn-days"
                v-model.number="settingsForm.expiring_warn_days"
                type="number" required
                min="1"
                max="365"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm tabular-nums focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div
              v-if="settingsForm.renew_before_days > 60"
              class="sm:col-span-2 lg:col-span-3 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800"
            >
              <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
              <span>提前续期天数高于 60 天时可能导致 90 天有效期证书频繁触发续期，建议设为 15~30 天。</span>
            </div>
            <div>
              <label for="setting-log-days" class="mb-1 block text-xs font-medium text-slate-700">日志保留天数</label>
              <input
                id="setting-log-days"
                v-model.number="settingsForm.log_retention_days"
                type="number" required
                min="1"
                max="3650"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm tabular-nums focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label for="setting-log-rows" class="mb-1 block text-xs font-medium text-slate-700">单表最大日志保留行数</label>
              <input
                id="setting-log-rows"
                v-model.number="settingsForm.log_max_rows"
                type="number" required
                min="100"
                max="1000000"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm tabular-nums focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label for="setting-snapshots" class="mb-1 block text-xs font-medium text-slate-700">每台主机保留快照数</label>
              <input id="setting-snapshots" v-model.number="settingsForm.snapshot_keep" type="number" required min="0" max="10000" class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm tabular-nums focus:border-indigo-500 focus:outline-none" />
              <p class="mt-1 text-[11px] text-slate-500">0 表示不清理；保留最近基线与可用版本。</p>
            </div>
          </div>
          </fieldset>

          <div class="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4">
            <button
              type="button"
              :disabled="pruning"
              class="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              @click="handlePruneLogs"
            >
              {{ pruning ? '清理中...' : '手动清理过期日志' }}
            </button>

            <button
              type="submit"
              :disabled="settingsSaving || settingsLoading || !settingsLoaded"
              class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {{ settingsSaving ? '保存中...' : '保存策略' }}
            </button>
          </div>
        </form>

        <div
          v-if="pruneResult"
          class="mt-4 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800 tabular-nums"
        >
          清理完成：签发任务 {{ pruneResult.cert_jobs_deleted }} 条 · 部署日志
          {{ pruneResult.deploy_logs_deleted }} 条 · 审计事件 {{ pruneResult.audit_events_deleted }} 条 · 通知投递 {{ pruneResult.deliveries_deleted }} 条 · 快照 {{ pruneResult.snapshots_deleted }} 份
          （共 {{ pruneResult.total_deleted }} 条，VACUUM: {{ pruneResult.vacuum_ran ? '已执行' : '未触发' }}）
        </div>
      </section>

      <OperationsPanel ref="operations" section="storage" />
    </div>

    <!-- Tab 2: Alerts & Deliveries -->
    <div v-else-if="activeTab === 'alerts'" class="space-y-5">
      <section id="webhooks" class="rounded-xl border border-slate-200 bg-white shadow-sm">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4 sm:px-6">
          <div class="flex items-center gap-2.5">
            <div class="flex h-9 w-9 items-center justify-center rounded-lg bg-amber-50 text-amber-600">
              <Bell class="h-5 w-5" />
            </div>
            <h2 class="text-base font-semibold text-slate-900">Webhook 告警配置</h2>
          </div>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
            @click="openCreateWebhook"
          >
            <Plus class="h-4 w-4" />
            新增 Webhook
          </button>
        </div>

        <div v-if="webhooksLoading && webhooks.length === 0" class="p-8 text-center text-sm text-slate-500">
          正在加载 Webhook 配置...
        </div>
        <div v-else-if="webhooks.length === 0" class="p-10 text-center text-sm text-slate-500">
          尚未配置 Webhook 端点
        </div>
        <div v-else class="divide-y divide-slate-100">
          <div
            v-for="wh in webhooks"
            :key="wh.id"
            class="flex flex-col gap-3 px-5 py-4 sm:px-6 lg:flex-row lg:items-center lg:justify-between"
          >
            <div class="min-w-0 flex-1 space-y-1.5">
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-sm font-semibold text-slate-900">{{ wh.name }}</span>
                <StatusBadge :status="wh.enabled ? 'active' : 'stopped'" :label="wh.enabled ? '已启用' : '已停用'" />
                <span v-if="wh.has_secret" class="rounded bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700">
                  HMAC 签名
                </span>
                <span
                  v-if="wh.header_keys && wh.header_keys.length > 0"
                  class="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-600"
                >
                  Headers: {{ wh.header_keys.join(', ') }}
                </span>
              </div>
              <div class="truncate font-mono text-xs text-slate-500">{{ wh.url }}</div>
              <div class="flex flex-wrap gap-1.5 pt-0.5">
                <span
                  v-for="ev in wh.events"
                  :key="ev"
                  class="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700"
                >
                  {{ ev }}
                </span>
              </div>
              <div v-if="wh.last_triggered_at || wh.last_error" class="text-xs text-slate-500 tabular-nums">
                上次触发: {{ formatDateTime(wh.last_triggered_at) }}
                <span v-if="wh.last_status_code" class="ml-2 font-mono">HTTP {{ wh.last_status_code }}</span>
                <span v-if="wh.last_error" class="ml-2 text-rose-600">错误: {{ wh.last_error }}</span>
              </div>
            </div>

            <div class="flex shrink-0 flex-wrap items-center gap-2">
              <button
                type="button"
                :disabled="testingWebhookId === wh.id"
                class="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50/70 px-2.5 py-1.5 text-xs font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
                @click="handleTestWebhook(wh)"
              >
                <Send class="h-3.5 w-3.5" />
                {{ testingWebhookId === wh.id ? '发送中...' : '测试发送' }}
              </button>
              <button
                type="button"
                class="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                @click="openEditWebhook(wh)"
              >
                <Edit3 class="h-3.5 w-3.5" />
                编辑
              </button>
              <button
                type="button"
                class="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50"
                @click="requestDeleteWebhook(wh)"
              >
                <Trash2 class="h-3.5 w-3.5" />
                删除
              </button>
            </div>
          </div>
        </div>
      </section>

      <OperationsPanel section="deliveries" />
    </div>

    <!-- Tab 3: Backup & Restore -->
    <section v-else-if="activeTab === 'backup'" class="rounded-xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6">
      <div class="mb-4 flex items-center gap-2.5">
        <div class="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-50 text-emerald-600">
          <HardDriveDownload class="h-5 w-5" />
        </div>
        <h2 class="text-base font-semibold text-slate-900">完整备份与恢复</h2>
      </div>

      <div class="mb-5 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-800">
        <AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
        <span>备份包含 SQLite 快照、主加密密钥、CA 密钥与证书私钥（不含登录会话）。建议设口令加密并离线保管。</span>
      </div>

      <div class="grid gap-5 md:grid-cols-2">
        <div class="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
          <h3 class="text-sm font-semibold text-slate-900">导出备份包</h3>
          <div class="mt-3 space-y-2 text-xs font-medium text-slate-700">
            <label class="block" for="backup-password">加密口令（可选，10 至 1024 字节）</label>
            <input id="backup-password" v-model="exportPass" type="password" autocomplete="new-password" placeholder="留空导出未加密 .tar.gz"
              :disabled="exportingBackup" class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm" />
            <template v-if="exportPass || exportCheck">
              <label class="block" for="backup-check">再次输入口令</label>
              <input id="backup-check" v-model="exportCheck" type="password" autocomplete="new-password" :disabled="exportingBackup"
                class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm" />
            </template>
            <p v-if="exportingBackup" role="status">{{ exportProgress ? `正在传输 ${exportProgress}%` : '正在准备并传输备份，请保持页面打开…' }}</p>
          </div>
          <button
            type="button"
            :disabled="exportingBackup || restoringBackup"
            class="mt-4 inline-flex items-center gap-2 rounded-lg bg-emerald-700 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-emerald-800 disabled:opacity-50"
            @click="handleExportBackup"
          >
            <Download class="h-4 w-4" />
            {{ exportingBackup ? '导出中…' : exportPass ? '导出加密备份 .age' : '导出未加密备份 .tar.gz' }}
          </button>
        </div>

        <div class="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
          <h3 class="text-sm font-semibold text-slate-900">上传并恢复备份</h3>
          <p class="mt-1 text-xs text-slate-500">
            原数据留存至 <code>pre_restore_*</code>，恢复后需用备份中的密码重新登录。
          </p>
          <div class="mt-3 flex min-w-0 flex-col items-start gap-2.5">
            <label for="restore-file" class="text-xs font-medium text-slate-700">选择 .tar.gz、.tgz 或 .age 备份</label>
            <input
              id="restore-file"
              type="file"
              accept=".tar.gz,.tgz,.age,application/gzip"
              class="block w-full min-w-0 text-xs text-slate-600 file:mr-3 file:rounded-lg file:border-0 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-700 file:shadow-sm hover:file:bg-slate-100"
              @change="handleRestoreFileSelect"
            />
            <label for="restore-pass" class="text-xs font-medium text-slate-700">解密口令（未加密时留空）</label>
            <input id="restore-pass" v-model="restorePass" type="password" autocomplete="off"
              class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm" />
            <button
              type="button"
              :disabled="!restoreFile || restoringBackup || exportingBackup"
              class="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              @click="requestRestore"
            >
              <Upload class="h-3.5 w-3.5" />
              {{ restoringBackup ? '恢复中...' : '执行恢复' }}
            </button>
          </div>
          <div v-if="restoreResult" class="mt-3 rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-800">
            {{ restoreResult.message }}
          </div>
        </div>
      </div>
    </section>

    <!-- Tab 4: Security & Password -->
    <section v-else class="max-w-xl rounded-xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6">
      <div class="mb-5 flex items-center gap-2.5">
        <div class="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-50 text-sky-600">
          <KeyRound class="h-5 w-5" />
        </div>
        <div>
          <h2 class="text-base font-semibold text-slate-900">管理员密码修改</h2>
          <p class="text-xs text-slate-500">修改后其他会话将自动失效</p>
        </div>
      </div>

      <form class="space-y-4" @submit.prevent="submitPasswordChange">
        <div>
          <label for="pwd-current" class="mb-1 block text-xs font-medium text-slate-700">当前密码</label>
          <div class="relative">
            <input
              id="pwd-current"
              v-model="pwdForm.current_password"
              :type="showCurrentPwd ? 'text' : 'password'"
              autocomplete="current-password"
              class="w-full rounded-lg border border-slate-300 py-2 pl-3 pr-9 text-sm focus:border-indigo-500 focus:outline-none"
            />
            <button
              type="button"
              :aria-label="showCurrentPwd ? '隐藏当前密码' : '显示当前密码'"
              class="absolute inset-y-0 right-0 flex items-center pr-2.5 text-slate-400 hover:text-slate-600"
              @click="showCurrentPwd = !showCurrentPwd"
            >
              <EyeOff v-if="showCurrentPwd" class="h-4 w-4" />
              <Eye v-else class="h-4 w-4" />
            </button>
          </div>
        </div>
        <div>
          <div class="mb-1 flex items-center justify-between">
            <label for="pwd-new" class="block text-xs font-medium text-slate-700">新密码（至少 8 位）</label>
            <span
              v-if="pwdForm.new_password"
              class="text-[11px]"
              :class="pwdForm.new_password.length >= 8 ? 'text-emerald-600' : 'text-amber-600'"
            >
              {{ pwdForm.new_password.length >= 8 ? '长度符合要求' : `还差 ${8 - pwdForm.new_password.length} 位` }}
            </span>
          </div>
          <div class="relative">
            <input
              id="pwd-new"
              v-model="pwdForm.new_password"
              :type="showNewPwd ? 'text' : 'password'"
              autocomplete="new-password"
              class="w-full rounded-lg border border-slate-300 py-2 pl-3 pr-9 text-sm focus:border-indigo-500 focus:outline-none"
            />
            <button
              type="button"
              :aria-label="showNewPwd ? '隐藏新密码' : '显示新密码'"
              class="absolute inset-y-0 right-0 flex items-center pr-2.5 text-slate-400 hover:text-slate-600"
              @click="showNewPwd = !showNewPwd"
            >
              <EyeOff v-if="showNewPwd" class="h-4 w-4" />
              <Eye v-else class="h-4 w-4" />
            </button>
          </div>
        </div>
        <div>
          <label for="pwd-confirm" class="mb-1 block text-xs font-medium text-slate-700">确认新密码</label>
          <div class="relative">
            <input
              id="pwd-confirm"
              v-model="pwdForm.confirm_password"
              :type="showConfirmPwd ? 'text' : 'password'"
              autocomplete="new-password"
              class="w-full rounded-lg border border-slate-300 py-2 pl-3 pr-9 text-sm focus:border-indigo-500 focus:outline-none"
            />
            <button
              type="button"
              :aria-label="showConfirmPwd ? '隐藏确认密码' : '显示确认密码'"
              class="absolute inset-y-0 right-0 flex items-center pr-2.5 text-slate-400 hover:text-slate-600"
              @click="showConfirmPwd = !showConfirmPwd"
            >
              <EyeOff v-if="showConfirmPwd" class="h-4 w-4" />
              <Eye v-else class="h-4 w-4" />
            </button>
          </div>
        </div>

        <div class="flex justify-end border-t border-slate-100 pt-4">
          <button
            type="submit"
            :disabled="pwdSaving"
            class="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {{ pwdSaving ? '提交中...' : '更新密码' }}
          </button>
        </div>
      </form>
    </section>

    <!-- Create / Edit Webhook Modal -->
    <ModalDialog
      :open="webhookModalOpen"
      :title="editingWebhook ? '编辑 Webhook' : '新增 Webhook'"
      :subtitle="editingWebhook ? 'Headers 与密钥留空保留原值' : ''"
      max-width="xl"
      @close="webhookModalOpen = false"
    >
      <form id="webhook-modal-form" class="space-y-4" @submit.prevent="submitWebhook">
        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label class="mb-1 block text-xs font-medium text-slate-700">名称 *</label>
            <input
              v-model="webhookForm.name"
              type="text"
              placeholder="例如：飞书运维群告警"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div class="flex items-end pb-2">
            <label class="flex cursor-pointer items-center gap-2 text-sm text-slate-700">
              <input v-model="webhookForm.enabled" type="checkbox" class="rounded border-slate-300 text-indigo-600" />
              启用此 Webhook
            </label>
          </div>
        </div>

        <div>
          <label class="mb-1 block text-xs font-medium text-slate-700">接收端点 URL {{ editingWebhook ? '（留空保留原地址）' : '*' }}</label>
          <input
            v-model="webhookForm.url"
            type="url"
            :placeholder="editingWebhook?.url || 'https://hooks.example.com/notify'"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label class="mb-1 block text-xs font-medium text-slate-700">
            HMAC-SHA256 签名密钥 {{ editingWebhook ? '（留空保持原密钥）' : '（可选）' }}
          </label>
          <input
            v-model="webhookForm.secret"
            type="password"
            placeholder="配置后将在请求头附带 X-Webhook-Signature: sha256=..."
            class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <div class="mb-1.5 flex items-center justify-between">
            <label class="text-xs font-medium text-slate-700">
              自定义 HTTP Headers {{ editingWebhook ? '（留空保持原有 Headers）' : '（可选）' }}
            </label>
            <div class="flex gap-1 rounded bg-slate-100 p-0.5 text-[11px]">
              <button
                type="button"
                class="rounded px-2 py-0.5"
                :class="headersEditMode === 'kv' ? 'bg-white font-semibold shadow-sm' : 'text-slate-600'"
                @click="headersEditMode = 'kv'"
              >
                键值表单
              </button>
              <button
                type="button"
                class="rounded px-2 py-0.5"
                :class="headersEditMode === 'json' ? 'bg-white font-semibold shadow-sm' : 'text-slate-600'"
                @click="headersEditMode = 'json'"
              >
                JSON 模式
              </button>
            </div>
          </div>

          <div v-if="headersEditMode === 'kv'" class="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
            <div v-for="(pair, idx) in webhookForm.headerPairs" :key="idx" class="flex gap-2">
              <input
                v-model="pair.key"
                type="text"
                placeholder="Header Name (如 Authorization)"
                class="w-1/2 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                v-model="pair.value"
                type="text"
                placeholder="Header Value"
                class="w-1/2 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <button
                type="button"
                class="rounded px-2 text-xs text-rose-600 hover:bg-rose-50"
                @click="removeHeaderPair(idx)"
              >
                移除
              </button>
            </div>
            <button
              type="button"
              class="text-xs font-medium text-indigo-600 hover:text-indigo-700"
              @click="addHeaderPair"
            >
              + 添加 Header
            </button>
          </div>
          <textarea
            v-else
            v-model="webhookForm.headersJson"
            rows="3"
            placeholder='{"Authorization": "Bearer xxx"}'
            class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label class="mb-2 block text-xs font-medium text-slate-700">订阅事件</label>
          <div class="grid gap-2 sm:grid-cols-2">
            <label
              v-for="ev in ALL_WEBHOOK_EVENTS"
              :key="ev.value"
              class="flex cursor-pointer items-start gap-2 rounded-lg border border-slate-200 p-2.5 hover:bg-slate-50"
            >
              <input
                v-model="webhookForm.events"
                type="checkbox"
                :value="ev.value"
                class="mt-0.5 rounded border-slate-300 text-indigo-600"
              />
              <div>
                <div class="font-mono text-xs font-medium text-slate-800">{{ ev.label }}</div>
                <div class="text-[11px] text-slate-500">{{ ev.desc }}</div>
              </div>
            </label>
          </div>
        </div>
      </form>

      <template #footer>
        <button
          type="button"
          class="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          @click="webhookModalOpen = false"
        >
          取消
        </button>
        <button
          type="submit"
          form="webhook-modal-form"
          :disabled="webhookSaving"
          class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
        >
          {{ webhookSaving ? '保存中...' : '保存 Webhook' }}
        </button>
      </template>
    </ModalDialog>

    <!-- Action Confirm -->
    <ConfirmDialog
      :open="actionConfirmOpen"
      :title="actionConfirmTitle"
      :message="actionConfirmMessage"
      :confirm-text="actionConfirmText"
      :danger="actionConfirmDanger"
      :loading="actionConfirmLoading"
      @confirm="runActionConfirm"
      @cancel="actionConfirmOpen = false"
    />

    <!-- Confirm Restore -->
    <ConfirmDialog
      :open="restoreConfirmOpen"
      title="确认执行备份恢复"
      :message="`${caddyDrafts.size ? '恢复后未发布的配置草稿也会被清除。' : ''}即将从备份文件「${restoreFile?.name || ''}」全量恢复数据库、主密钥与证书。\n当前数据将被移至 pre_restore_* 目录，恢复后需重新登录。确定继续吗？`"
      confirm-text="确认恢复"
      danger
      :loading="restoringBackup"
      @confirm="confirmRestore"
      @cancel="restoreConfirmOpen = false"
    />

    <!-- Confirm Delete Webhook -->
    <ConfirmDialog
      :open="deleteConfirmOpen"
      title="删除 Webhook"
      :message="`确定要删除 Webhook「${deleteTargetWebhook?.name || ''}」吗？`"
      confirm-text="确认删除"
      danger
      :loading="deleteLoading"
      @confirm="confirmDeleteWebhook"
      @cancel="deleteConfirmOpen = false"
    />
  </div>
</template>
