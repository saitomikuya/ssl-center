<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Circle,
  Copy,
  Download,
  Edit3,
  ExternalLink,
  FileCode2,
  FileText,
  Key,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-vue-next'
import { coveredBy, dnsName, frequent, inspection, lifetime } from '@/utils/certificate'
import RenewalWindow from '@/components/RenewalWindow.vue'
import { useJobHistory } from '@/composables/useJobHistory'
import { getSettings } from '@/api/settings'
import { listCAAccounts } from '@/api/ca'
import {
  createCertificate,
  deleteCertificate,
  downloadCertificateBundle,
  exportCertificatePEM,
  getCertificate,
  issueCertificate,
  listCertificates,
  updateCertificate,
} from '@/api/certificates'
import {
  createCertificateDeployment,
  deleteDeployment,
  listCertificateDeployments,
  pushDeployment,
  updateDeployment,
} from '@/api/deployments'
import { listDNSCredentials, matchDNSZones } from '@/api/dns'
import { listHosts } from '@/api/hosts'
import ConfirmDialog from '@/components/ui/ConfirmDialog.vue'
import DrawerPanel from '@/components/ui/DrawerPanel.vue'
import ModalDialog from '@/components/ui/ModalDialog.vue'
import StatusBadge from '@/components/ui/StatusBadge.vue'
import DeploymentLogs from '@/components/DeploymentLogs.vue'
import DeploymentState from '@/components/DeploymentState.vue'
import { deploymentDefaults, tlsSnippet } from '@/utils/deployment'
import { showToast } from '@/stores/toast'
import { copyToClipboard, formatDateTime, formatShortDate, truncateFingerprint } from '@/utils/format'
import type {
  CAAccountDTO,
  CertificateDTO,
  DeploymentDTO,
  DeployTemplate,
  DNSCredentialDTO,
  HostDTO,
  KeyType,
  ReloadMode,
} from '@/types/api'

// ============================================================================
// Main List State
// ============================================================================
const route = useRoute()
const router = useRouter()
const certs = ref<CertificateDTO[]>([])
const caList = ref<CAAccountDTO[]>([])
const dnsList = ref<DNSCredentialDTO[]>([])
const hosts = ref<HostDTO[]>([])
const loading = ref(false)
const searchQuery = ref('')
const statusFilter = ref(typeof route.query.filter === 'string' ? route.query.filter : 'all')
const globalDays = ref(30)
let listVersion = 0
let mounted = true
const listError = ref('')

async function loadAll() {
  const version = ++listVersion
  loading.value = true
  listError.value = ''
  try {
    const list = await listCertificates()
    if (version !== listVersion) return
    certs.value = list
    if (selectedCert.value) {
      const current = list.find(c => c.id === selectedCert.value?.id)
      if (current) selectedCert.value = current
      else closeDrawer()
    }
  } catch (err) {
    if (version === listVersion) listError.value = err instanceof Error ? err.message : '加载证书列表失败'
  } finally {
    if (version === listVersion) loading.value = false
  }
}

function remember(cert: CertificateDTO) {
  ++listVersion
  loading.value = false
  const index = certs.value.findIndex(c => c.id === cert.id)
  if (index >= 0) certs.value[index] = cert
  else certs.value.unshift(cert)
  if (selectedCert.value?.id === cert.id) selectedCert.value = cert
}

const preparing = ref(false)
async function prepare(c: CertificateDTO | null) {
  if (preparing.value || certSaving.value) return
  preparing.value = true
  try {
    const [cas, dns, settings] = await Promise.all([listCAAccounts(), listDNSCredentials(), getSettings()])
    if (!mounted) return
    caList.value = cas
    dnsList.value = dns
    globalDays.value = settings.renew_before_days
    if (c) openEditCert(c)
    else openCreateCert()
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '凭据加载失败，请重试')
  } finally { preparing.value = false }
}

const filterCounts = computed(() => {
  const counts = {
    due: 0,
    review: 0,
    retry: 0,
    stale: 0,
    sync: 0,
  }
  for (const c of certs.value) {
    if (c.due_next) counts.due++
    if (c.needs_review) counts.review++
    if (c.next_retry_at && c.auto_renew) counts.retry++
    if (c.deployment_stale) counts.stale++
    if (c.deployment_total !== c.deployment_success) counts.sync++
  }
  return counts
})

const visibleFilters = computed(() => {
  const core = [
    { id: 'all', label: '全部', count: certs.value.length },
    { id: 'valid', label: '有效', count: certs.value.filter((c) => c.status === 'valid').length },
    { id: 'expiring', label: '临期', count: certs.value.filter((c) => c.status === 'expiring').length },
    { id: 'issue', label: '异常/过期', count: certs.value.filter((c) => c.status === 'error' || c.status === 'expired').length },
    { id: 'pending', label: '待签发', count: certs.value.filter((c) => c.status === 'pending').length },
    { id: 'issuing', label: '签发中', count: certs.value.filter((c) => c.status === 'issuing').length },
  ]
  const extra = [
    { id: 'due', label: '下次下单', count: filterCounts.value.due },
    { id: 'review', label: '待核对', count: filterCounts.value.review },
    { id: 'retry', label: '等待重试', count: filterCounts.value.retry },
    { id: 'stale', label: '指纹偏差', count: filterCounts.value.stale },
    { id: 'sync', label: '未全部验证', count: filterCounts.value.sync },
  ].filter((f) => f.count > 0 || statusFilter.value === f.id)
  return [...core, ...extra]
})

const filteredCerts = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return certs.value.filter((c) => {
    if (statusFilter.value !== 'all') {
      if (statusFilter.value === 'issue') {
        if (c.status !== 'error' && c.status !== 'expired') return false
      } else if (statusFilter.value === 'due') {
        if (!c.due_next) return false
      } else if (statusFilter.value === 'review') {
        if (!c.needs_review) return false
      } else if (statusFilter.value === 'retry') {
        if (!c.next_retry_at || !c.auto_renew) return false
      } else if (statusFilter.value === 'stale') {
        if (!c.deployment_stale) return false
      } else if (statusFilter.value === 'sync') {
        if (c.deployment_total === c.deployment_success) return false
      } else if (c.status !== statusFilter.value) {
        return false
      }
    }
    if (!q) return true
    return (
      c.name.toLowerCase().includes(q) ||
      c.domain.toLowerCase().includes(q) ||
      (c.sans || []).some((s) => s.toLowerCase().includes(q))
    )
  })
})

function syncBadge(c: CertificateDTO) {
  if (c.deployment_total === 0) {
    return { text: '无启用目标', cls: 'bg-slate-100 text-slate-500' }
  }
  if (c.deployment_failed > 0) {
    return {
      text: `${c.deployment_success}/${c.deployment_total} 已验证，${c.deployment_failed} 失败`,
      cls: 'bg-rose-50 text-rose-700',
    }
  }
  if (c.deployment_success === c.deployment_total) {
    return {
      text: `${c.deployment_success}/${c.deployment_total} 已验证`,
      cls: 'bg-emerald-50 text-emerald-700',
    }
  }
  return {
    text: `${c.deployment_success}/${c.deployment_total} 已验证`,
    cls: 'bg-amber-50 text-amber-700',
  }
}

function daysProgressPercent(c: CertificateDTO): number {
  if (c.days_remaining === undefined || c.days_remaining === null) return 0
  return Math.max(0, Math.min(100, Math.round((c.days_remaining / (lifetime(c) || Math.max(1, c.days_remaining))) * 100)))
}

function daysProgressColor(c: CertificateDTO): string {
  if (c.days_remaining === undefined || c.days_remaining === null) return 'bg-slate-300'
  if (c.days_remaining <= 0 || c.status === 'expired' || c.status === 'error') return 'bg-rose-500'
  if (c.status === 'expiring' || c.days_remaining <= 14) return 'bg-amber-500'
  return 'bg-emerald-500'
}

// ============================================================================
// Create / Edit Certificate Modal
// ============================================================================
const certModalOpen = ref(false)
const editingCert = ref<CertificateDTO | null>(null)
const certSaving = ref(false)
const certAdvancedOpen = ref(false)
const includeWildcard = ref(false)
const matchedZoneHint = ref('')
const zonePreviewLoading = ref(false)
let zonePreviewTimer: number | null = null
let zonePreviewSeq = 0

const certForm = reactive({
  name: '',
  domain: '',
  sansText: '',
  ca_account_id: 0,
  dns_credential_id: 0,
  zone_override: '',
  key_type: 'EC256' as KeyType,
  inherit_renew: true,
  renew_before_days: 30,
  auto_renew: true,
})

const threshold = computed(() => Number(certForm.inherit_renew ? globalDays.value : certForm.renew_before_days))
const wildcard = computed(() => {
  const primary = dnsName(certForm.domain)
  return primary && !primary.startsWith('*.') ? '*.' + primary : ''
})
const requestNames = computed(() => {
  const raw = [certForm.domain, ...certForm.sansText.split(/[\s,，]+/).filter(Boolean)]
  if (includeWildcard.value && wildcard.value) raw.push(wildcard.value)
  const names = [...new Set(raw.map(name => dnsName(name)))]
  const zone = dnsName(certForm.zone_override, false)
  let invalid = ''
  if (!names[0]) invalid = '请输入有效主域名'
  else if (names.includes('')) invalid = '附加域名格式无效，通配符只能放在域名最左侧'
  else if (names.length > 100) invalid = '每张证书最多包含 100 个域名'
  else if (certForm.zone_override.trim() && !zone) invalid = '请填写有效的 Zone'
  else if (zone && names.some(name => !coveredBy(name, zone))) invalid = '所有域名都必须属于所选 Zone'
  return { names, zone, invalid }
})

function openCreateCert() {
  editingCert.value = null
  certAdvancedOpen.value = false
  includeWildcard.value = false
  const defaultCA = caList.value.find((c) => c.is_default) || caList.value[0]
  const defaultDNS = dnsList.value[0]
  Object.assign(certForm, {
    name: '',
    domain: '',
    sansText: '',
    ca_account_id: defaultCA?.id || 0,
    dns_credential_id: defaultDNS?.id || 0,
    zone_override: '',
    key_type: 'EC256',
    inherit_renew: true,
    renew_before_days: globalDays.value,
    auto_renew: true,
  })
  matchedZoneHint.value = ''
  certModalOpen.value = true
}

function openEditCert(c: CertificateDTO) {
  editingCert.value = c
  certAdvancedOpen.value = false
  const wild = c.domain.startsWith('*.') ? '' : '*.' + c.domain
  includeWildcard.value = Boolean(wild && (c.sans || []).includes(wild))
  Object.assign(certForm, {
    name: c.name,
    domain: c.domain,
    sansText: (c.sans || []).filter(s => s !== wild).join('\n'),
    ca_account_id: c.ca_account_id,
    dns_credential_id: c.dns_credential_id,
    zone_override: c.zone_override || '',
    key_type: (c.key_type || 'EC256') as KeyType,
    inherit_renew: c.inherit_renew,
    renew_before_days: c.renew_before_days,
    auto_renew: c.auto_renew,
  })
  matchedZoneHint.value = ''
  certModalOpen.value = true
}

// Cache the visible zones for this credential while editing. Typing or
// changing SANs should not trigger one provider request per name.
let zoneCache: { id: number; zones: string[] } | undefined
let zoneRequest: AbortController | undefined
watch([certModalOpen, () => certForm.dns_credential_id, requestNames], ([open, id, input]) => {
  const seq = ++zonePreviewSeq
  if (zonePreviewTimer !== null) window.clearTimeout(zonePreviewTimer)
  zoneRequest?.abort()
  matchedZoneHint.value = ''
  zonePreviewLoading.value = false
  if (!open) zoneCache = undefined
  if (!open || !id || input.invalid) return
  const preview = async () => {
    zonePreviewLoading.value = true
    try {
      if (zoneCache?.id !== id) {
        zoneRequest = new AbortController()
        const res = await matchDNSZones(id, input.names[0], zoneRequest.signal)
        if (seq !== zonePreviewSeq) return
        zoneCache = { id, zones: (res.zones || []).map(z => dnsName(z.name, false)).filter(Boolean).sort((a,b) => b.length-a.length) }
      }
      const matches = input.names.map(name => zoneCache?.zones.find(z => (!input.zone || z === input.zone) && coveredBy(name, z)))
      const missing = input.names.filter((_, i) => !matches[i])
      matchedZoneHint.value = missing.length ? '未匹配 ' + missing.join('、') : [...new Set(matches)].join('、')
    } catch {
      if (seq === zonePreviewSeq) matchedZoneHint.value = '暂时无法预览，签发前将再次核对'
    } finally {
      if (seq === zonePreviewSeq) zonePreviewLoading.value = false
    }
  }
  zonePreviewTimer = window.setTimeout(preview, zoneCache?.id === id ? 0 : 500)
})

async function doSaveCert(issueNow: boolean) {
  const { names: [domain, ...sans], zone } = requestNames.value
  const days = threshold.value
  const prior = editingCert.value
  const input = {
    name: certForm.name.trim() || domain, domain, sans,
    ca_account_id: certForm.ca_account_id, dns_credential_id: certForm.dns_credential_id,
    zone_override: zone, key_type: certForm.key_type, auto_renew: certForm.auto_renew,
    inherit_renew: certForm.inherit_renew,
    renew_before_days: certForm.inherit_renew ? undefined : days,
  }
  certSaving.value = true
  try {
    const saved = prior
      ? await updateCertificate(prior.id, { ...input, config_version: prior.config_version })
      : await createCertificate(input)
    remember(saved)
    certModalOpen.value = false
    showToast('success', prior ? '证书配置已更新' : '证书已创建')
    if (!prior && issueNow) await handleIssueCert(saved)
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '保存证书失败')
  } finally { certSaving.value = false }
}

async function submitCert(issueNow = false) {
  if (certSaving.value) return
  const { names: [domain], invalid } = requestNames.value
  if (invalid) return showToast('warning', invalid)
  if (!certForm.ca_account_id || !certForm.dns_credential_id) return showToast('warning', '请先选择 CA 账户与 DNS 凭据')
  const days = threshold.value
  if (!Number.isInteger(days) || days < 1 || days > 365) {
    certAdvancedOpen.value = true
    return showToast('warning', '续期提前天数须为 1 至 365 的整数')
  }
  const prior = editingCert.value
  if (prior && domain !== prior.domain) {
    confirmTitle.value = '修改主域名'
    confirmMessage.value = `将把 ${prior.domain} 改为 ${domain}，重置签发状态并清理旧证书文件。${prior.deployment_total} 个启用部署目标可能在下次签发后被覆盖，确认修改吗？`
    confirmText.value = '确认修改'
    confirmDanger.value = true
    pendingDeleteFn = () => doSaveCert(issueNow)
    confirmOpen.value = true
    return
  }
  await doSaveCert(issueNow)
}

// ============================================================================
// Certificate Detail Drawer (Unified 3 Tabs)
// ============================================================================
const drawerOpen = ref(false)
const drawerTab = ref<'info' | 'jobs' | 'deployments'>('info')
const selectedCert = ref<CertificateDTO | null>(null)
const loadedJobsCertId = ref<number | null>(null)
const loadedDepsCertId = ref<number | null>(null)

let drawerVersion = 0
let focusJob: number | undefined
let reading: AbortController | undefined
let readingTargets: AbortController | undefined
const detailError = ref('')
const deploymentError = ref('')

function openDrawer(c: CertificateDTO, tab: 'info' | 'jobs' | 'deployments' = 'info', jobId?: number) {
  closeDrawer()
  selectedCert.value = c
  focusJob = jobId
  drawerTab.value = tab
  drawerOpen.value = true
  void refreshCertDetail(c.id)
}

watch([drawerOpen, drawerTab, () => selectedCert.value?.id], ([open, tab, id]) => {
  if (!open || !id) return
  if (tab === 'jobs' && loadedJobsCertId.value !== id) {
    loadedJobsCertId.value = id
    void loadJobs(id, focusJob)
    focusJob = undefined
  } else if (tab === 'deployments' && loadedDepsCertId.value !== id && !deploymentsLoading.value) {
    void loadCertDeployments(id)
  }
}, { flush: 'sync' })

async function refreshCertDetail(certId: number) {
  if (!drawerOpen.value || selectedCert.value?.id !== certId) return
  reading?.abort()
  reading = new AbortController()
  const { signal } = reading
  detailError.value = ''
  try {
    const fresh = await getCertificate(certId, signal)
    if (!signal.aborted && fresh.id === certId) remember(fresh)
  } catch (err) {
    if (!signal.aborted) detailError.value = err instanceof Error ? err.message : '加载详情失败'
  }
}

function closeDrawer() {
  drawerVersion++
  drawerOpen.value = false
  reading?.abort()
  readingTargets?.abort()
  resetJobs()
  loadedJobsCertId.value = loadedDepsCertId.value = null
  selectedCert.value = null
  certDeployments.value = []
  logTarget.value = null
  deploymentsLoading.value = deployModalOpen.value = privkeyConfirmOpen.value = false
  deploymentError.value = ''
}

// --- Tab 1: PEM Copy & ZIP Export ---
const copyingPEM = ref(false)
const privkeyConfirmOpen = ref(false)

async function handleCopyFullchain() {
  if (!selectedCert.value) return
  const version = drawerVersion
  copyingPEM.value = true
  try {
    const res = await exportCertificatePEM(selectedCert.value.id, { include_private_key: false })
    if (version !== drawerVersion) return
    const ok = await copyToClipboard(res.fullchain_pem)
    showToast(ok ? 'success' : 'error', ok ? '已复制 Fullchain PEM' : '复制失败')
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '获取证书 PEM 失败')
  } finally {
    copyingPEM.value = false
  }
}

async function handleCopyPrivkey() {
  if (!selectedCert.value) return
  const version = drawerVersion
  copyingPEM.value = true
  try {
    const res = await exportCertificatePEM(selectedCert.value.id, { include_private_key: true })
    if (version !== drawerVersion) return
    if (!res.privkey_pem) {
      showToast('warning', '私钥不可用，请确认证书已签发')
      return
    }
    const ok = await copyToClipboard(res.privkey_pem)
    privkeyConfirmOpen.value = false
    showToast(ok ? 'success' : 'error', ok ? '已复制私钥 PEM，请妥善保管' : '复制失败')
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '获取私钥 PEM 失败')
  } finally {
    copyingPEM.value = false
  }
}

function handleDownloadBundle() {
  const target = selectedCert.value
  if (!target) return
  confirmTitle.value = '下载证书包 (ZIP)'
  confirmMessage.value = `ZIP 包内含 ${target.domain} 的证书链与未加密私钥，请保存到受信任位置。确认下载吗？`
  confirmText.value = '确认下载'
  confirmDanger.value = false
  pendingDeleteFn = async () => {
    await downloadCertificateBundle(target.id)
    showToast('success', '证书包 ZIP 下载已开始')
  }
  confirmOpen.value = true
}

// --- Tab 2: Issuance Jobs + SSE + Polling Fallback ---
const issuingCertId = ref<number | null>(null)
const { jobs, moreJobs, loadingJobs, jobError, loadOlderJobs, loadJobs, selectJob,
  activeJob, liveStages, liveLogs, truncated, streamMode, resetJobs } = useJobHistory((id) => {
  loadedDepsCertId.value = null
  if (drawerTab.value === 'deployments') void loadCertDeployments(id)
  void refreshCertDetail(id)
})

async function handleIssueCert(c: CertificateDTO) {
  if (issuingCertId.value) return
  const version = drawerVersion
  issuingCertId.value = c.id
  try {
    const res = await issueCertificate(c.id)
    showToast('info', `签发任务 #${res.job_id} 已触发`)
    if (version === drawerVersion) openDrawer(c, 'jobs', res.job_id)
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '触发签发失败')
  } finally {
    issuingCertId.value = null
  }
}

// --- Tab 3: Deployments & Deploy Logs ---
const certDeployments = ref<DeploymentDTO[]>([])
const deploymentsLoading = ref(false)
const deployModalOpen = ref(false)
const deployAdvancedOpen = ref(false)
const editingDeploy = ref<DeploymentDTO | null>(null)
const deploySaving = ref(false)
const pushingDeployId = ref<number | null>(null)

const deployForm = reactive({
  host_id: 0,
  name: '',
  template: 'caddy_docker' as DeployTemplate,
  enabled: true,
  fullchain_path: '',
  privkey_path: '',
  issuer_path: '',
  cert_file_mode: '0644',
  key_file_mode: '0600',
  reload_mode: 'docker_exec' as ReloadMode,
  reload_command: '',
  reload_webhook_url: '',
  tls_verify_enabled: true,
  tls_verify_host: '',
  tls_verify_port: 443,
  tls_verify_sni: '',
})

async function loadCertDeployments(certId: number) {
  if (!drawerOpen.value || selectedCert.value?.id !== certId) return
  readingTargets?.abort()
  readingTargets = new AbortController()
  const { signal } = readingTargets
  deploymentsLoading.value = true
  deploymentError.value = ''
  try {
    const rows = await listCertificateDeployments(certId, signal)
    if (signal.aborted) return
    certDeployments.value = rows
    loadedDepsCertId.value = certId
  } catch (err) {
    if (!signal.aborted) deploymentError.value = err instanceof Error ? err.message : '加载部署目标失败'
  } finally {
    if (!signal.aborted) deploymentsLoading.value = false
  }
}

async function refreshDeployment(id: number) {
  await Promise.all([loadCertDeployments(id), refreshCertDetail(id)])
}

const preparingDeploy = ref(false)
async function prepareDeploy(target?: DeploymentDTO) {
  if (preparingDeploy.value || deploySaving.value || !selectedCert.value) return
  const version = drawerVersion
  preparingDeploy.value = true
  try {
    const list = await listHosts()
    if (version !== drawerVersion) return
    hosts.value = list
    if (target) openEditDeployment(target)
    else openCreateDeployment()
  } catch (err) {
    if (version === drawerVersion) showToast('error', err instanceof Error ? err.message : '加载主机失败')
  } finally { preparingDeploy.value = false }
}

const deployPreviewTlsSnippet = computed(() =>
  tlsSnippet(hosts.value.find((h) => h.id === deployForm.host_id), deployForm),
)

function applyDeploymentDefaultsForHost(hostId: number, template: DeployTemplate) {
  const host = hosts.value.find((h) => h.id === hostId)
  if (!selectedCert.value || !host) return
  Object.assign(deployForm, deploymentDefaults(host, selectedCert.value, template))
  if (!deployForm.name) deployForm.name = `${host.name} Caddy`
}

function openCreateDeployment() {
  if (!selectedCert.value) return
  editingDeploy.value = null
  deployAdvancedOpen.value = false
  const boundHostIds = new Set(certDeployments.value.map((d) => d.host_id))
  const firstHost =
    hosts.value.find((h) => !h.is_local && !boundHostIds.has(h.id)) ||
    hosts.value.find((h) => !boundHostIds.has(h.id)) ||
    hosts.value.find((h) => !h.is_local) ||
    hosts.value[0]
  const defaultTemplate: DeployTemplate =
    firstHost?.is_local && !firstHost.caddy_enabled ? 'local_dir' : 'caddy_docker'
  Object.assign(deployForm, {
    host_id: firstHost?.id || 0,
    name: '',
    template: defaultTemplate,
    enabled: true,
    fullchain_path: '',
    privkey_path: '',
    issuer_path: '',
    cert_file_mode: '0644',
    key_file_mode: '0600',
    reload_mode: 'docker_exec',
    reload_command: '',
    reload_webhook_url: '',
    tls_verify_enabled: true,
    tls_verify_host: '',
    tls_verify_port: 443,
    tls_verify_sni: '',
  })
  if (firstHost) {
    applyDeploymentDefaultsForHost(firstHost.id, defaultTemplate)
  }
  deployModalOpen.value = true
}

function openEditDeployment(d: DeploymentDTO) {
  editingDeploy.value = d
  deployAdvancedOpen.value = false
  Object.assign(deployForm, {
    host_id: d.host_id,
    name: d.name,
    template: d.template as DeployTemplate,
    enabled: d.enabled,
    fullchain_path: d.fullchain_path,
    privkey_path: d.privkey_path,
    issuer_path: d.issuer_path,
    cert_file_mode: d.cert_file_mode || '0644',
    key_file_mode: d.key_file_mode || '0600',
    reload_mode: d.reload_mode as ReloadMode,
    reload_command: d.reload_command,
    reload_webhook_url: '',
    tls_verify_enabled: d.tls_verify_enabled,
    tls_verify_host: d.tls_verify_host,
    tls_verify_port: d.tls_verify_port || 443,
    tls_verify_sni: d.tls_verify_sni,
  })
  deployModalOpen.value = true
}

function onHostChange() {
  if (!editingDeploy.value) {
    deployForm.name = ''
    deployForm.tls_verify_host = ''
    const host = hosts.value.find((h) => h.id === deployForm.host_id)
    deployForm.template =
      host?.is_local && !host.caddy_enabled ? 'local_dir' : 'caddy_docker'
    applyDeploymentDefaultsForHost(deployForm.host_id, deployForm.template)
  }
}

function onTemplateChange() {
  if (!editingDeploy.value) {
    applyDeploymentDefaultsForHost(deployForm.host_id, deployForm.template)
  }
}

async function submitDeployment() {
  if (!selectedCert.value || deploySaving.value) return
  const id = selectedCert.value.id
  const version = drawerVersion
  if (!deployForm.host_id || !deployForm.name.trim()) {
    showToast('warning', '请选择主机并填写部署名称')
    return
  }
  if (!deployForm.fullchain_path.trim() || !deployForm.privkey_path.trim()) {
    showToast('warning', '请填写 fullchain 与 privkey 写入路径')
    return
  }

  deploySaving.value = true
  try {
    const input = {
      name: deployForm.name.trim(),
      template: deployForm.template,
      enabled: deployForm.enabled,
      fullchain_path: deployForm.fullchain_path.trim(),
      privkey_path: deployForm.privkey_path.trim(),
      issuer_path: deployForm.issuer_path.trim(),
      cert_file_mode: deployForm.cert_file_mode.trim(),
      key_file_mode: deployForm.key_file_mode.trim(),
      reload_mode: deployForm.reload_mode,
      reload_command: deployForm.reload_command.trim(),
      reload_webhook_url: deployForm.reload_webhook_url.trim(),
      tls_verify_enabled: deployForm.tls_verify_enabled,
      tls_verify_host: deployForm.tls_verify_host.trim(),
      tls_verify_port: Number(deployForm.tls_verify_port) || 443,
      tls_verify_sni: deployForm.tls_verify_sni.trim(),
    }
    if (editingDeploy.value) {
      const previous = editingDeploy.value
      await updateDeployment(previous.id, {
        ...input,
        reload_webhook_url: input.reload_webhook_url || (previous.reload_mode === input.reload_mode ? undefined : ''),
      })
      showToast('success', '部署目标已更新')
    } else {
      await createCertificateDeployment(id, { ...input, host_id: deployForm.host_id })
      showToast('success', '部署目标已添加')
    }
    if (version !== drawerVersion) return
    deployModalOpen.value = false
    await refreshDeployment(id)
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '保存部署目标失败')
  } finally {
    deploySaving.value = false
  }
}

async function handlePushDeployment(d: DeploymentDTO) {
  pushingDeployId.value = d.id
  try {
    const log = await pushDeployment(d.id)
    if (log.status === 'success') {
      if (!d.tls_verify_enabled) {
        showToast('info', `「${d.name}」已写入，未启用 TLS 校验`)
      } else if (!log.tls_verified) {
        showToast('warning', `「${d.name}」证书已写入，首次 TLS 指纹尚未生效；请更新 Caddyfile 后再次推送验证`)
      } else {
        showToast('success', `「${d.name}」推送并校验成功`)
      }
    } else {
      showToast('error', `「${d.name}」推送失败: ${log.error_message || '请查看部署日志'}`)
    }
    await refreshDeployment(d.certificate_id)
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '推送失败')
  } finally {
    pushingDeployId.value = null
  }
}

// --- Deploy Logs Modal ---
const logTarget = ref<DeploymentDTO | null>(null)

// ============================================================================
// Delete Confirmations (Cert & Deployment)
// ============================================================================
const confirmOpen = ref(false)
const confirmTitle = ref('')
const confirmMessage = ref('')
const confirmText = ref('确认删除')
const confirmDanger = ref(true)
const confirmLoading = ref(false)
let pendingDeleteFn: (() => Promise<void>) | null = null

function requestDeleteCert(c: CertificateDTO) {
  confirmTitle.value = '删除证书'
  confirmMessage.value = `确定要删除证书「${c.domain}」吗？\n删除后将同步清理磁盘证书文件及关联的部署目标与任务日志。`
  confirmText.value = '确认删除'
  confirmDanger.value = true
  pendingDeleteFn = async () => {
    await deleteCertificate(c.id)
    if (selectedCert.value?.id === c.id) {
      closeDrawer()
    }
    showToast('success', '证书已删除')
    certs.value = certs.value.filter(cert => cert.id !== c.id)
  }
  confirmOpen.value = true
}

function requestDeleteDeployment(d: DeploymentDTO) {
  confirmTitle.value = '删除部署目标'
  confirmMessage.value = `确定要移除部署目标「${d.name}」吗？`
  confirmText.value = '确认删除'
  confirmDanger.value = true
  pendingDeleteFn = async () => {
    await deleteDeployment(d.id)
    showToast('success', '部署目标已删除')
    await refreshDeployment(d.certificate_id)
  }
  confirmOpen.value = true
}

async function runConfirmDelete() {
  if (!pendingDeleteFn) return
  confirmLoading.value = true
  try {
    await pendingDeleteFn()
    confirmOpen.value = false
  } catch (err) {
    showToast('error', err instanceof Error ? err.message : '删除失败')
  } finally {
    confirmLoading.value = false
  }
}

onMounted(async () => {
  await loadAll()
  const qCertId = Number(route.query.certId)
  if (qCertId) {
    const target = certs.value.find((c) => c.id === qCertId)
    if (target) {
      const qTab = route.query.tab
      const tab = qTab === 'deployments' || qTab === 'jobs' ? qTab : 'info'
      void openDrawer(target, tab)
    }
  }
})

onUnmounted(() => {
  mounted = false
  ++drawerVersion
  ++listVersion
  ++zonePreviewSeq
  if (zonePreviewTimer !== null) window.clearTimeout(zonePreviewTimer)
  zoneRequest?.abort()
  reading?.abort()
  readingTargets?.abort()
})
</script>

<template>
  <div class="space-y-6">
    <!-- Header -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <h1 class="text-2xl font-bold tracking-tight text-slate-900">证书管理</h1>
      <div class="flex items-center gap-2.5">
        <button
          type="button"
          class="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 shadow-sm hover:bg-slate-50"
          @click="loadAll"
        >
          <RefreshCw class="h-4 w-4" :class="loading ? 'animate-spin text-indigo-600' : 'text-slate-400'" />
          刷新
        </button>
        <button
          type="button"
          class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700"
          :aria-busy="preparing" @click="prepare(null)"
        >
          <Plus class="h-4 w-4" />
          新建证书
        </button>
      </div>
    </div>

    <!-- Filter & Search Bar -->
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm">
      <div class="relative w-full sm:max-w-xs">
        <Search class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
        <input
          v-model="searchQuery"
          type="text"
          aria-label="搜索证书" placeholder="名称、主域名或 SAN"
          class="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-9 pr-3 text-sm focus:border-indigo-500 focus:bg-white focus:outline-none"
        />
      </div>

      <div class="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 text-xs font-medium">
        <button
          v-for="f in visibleFilters"
          :key="f.id"
          type="button"
          class="inline-flex items-center gap-1 rounded-md px-2.5 py-1 transition"
          :class="
            statusFilter === f.id
              ? 'bg-white text-slate-900 shadow-sm'
              : 'text-slate-600 hover:text-slate-900'
          "
          :aria-pressed="statusFilter === f.id" @click="statusFilter = f.id"
        >
          <span>{{ f.label }}</span>
          <span v-if="f.count > 0 || f.id === 'all'" class="text-[11px] text-slate-400 tabular-nums">{{ f.count }}</span>
        </button>
      </div>
    </div>

    <!-- Certificate Table -->
    <div class="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
      <p v-if="listError" role="alert" class="p-5 text-sm text-rose-700">
        {{ listError }} <button type="button" class="underline" @click="loadAll">重试</button>
      </p>
      <div v-else-if="loading && certs.length === 0" class="p-12 text-center text-sm text-slate-500">
        正在加载证书列表...
      </div>
      <div v-else-if="filteredCerts.length === 0" class="p-12 text-center">
        <ShieldCheck class="mx-auto h-10 w-10 text-slate-300" />
        <h3 class="mt-3 text-sm font-semibold text-slate-900">暂无匹配的证书</h3>
        <p class="mt-1 text-xs text-slate-500">点击「新建证书」配置域名并触发 DNS-01 自动签发</p>
      </div>
      <template v-else>
      <div class="divide-y divide-slate-200 lg:hidden">
        <article v-for="c in filteredCerts" :key="c.id" class="space-y-3 p-4">
          <div class="flex items-start justify-between gap-2">
            <button type="button" class="min-w-0 break-all text-left font-semibold text-indigo-800" @click="openDrawer(c)">{{ c.domain }}</button>
            <StatusBadge class="shrink-0" :status="c.status" />
          </div>
          <div class="flex flex-wrap items-center gap-2 text-xs text-slate-700">
            <span>{{ c.days_remaining == null ? '尚未签发' : `剩余 ${c.days_remaining} 天` }}</span>
            <span class="rounded px-2 py-1" :class="syncBadge(c).cls">{{ syncBadge(c).text }}</span>
          </div>
          <div class="text-xs text-slate-600">
            <p :class="{ 'font-semibold text-amber-800': c.due_next || c.needs_review }">{{ inspection(c) }} · 提前 {{ c.renew_before_days }} 天</p>
            <p class="mt-0.5">下次巡检 {{ formatDateTime(c.next_inspection) }}</p>
          </div>
          <div class="flex flex-wrap items-center gap-2 text-xs">
            <button type="button" class="rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white" @click="openDrawer(c)">详情</button>
            <button type="button" class="rounded-lg border border-slate-200 px-3 py-1.5 font-medium text-slate-700" @click="openDrawer(c,'deployments')">部署</button>
            <button type="button" class="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 font-medium text-indigo-700 disabled:opacity-50" :disabled="!!issuingCertId || c.status === 'issuing'" @click="handleIssueCert(c)">{{ c.status === 'pending' ? '签发' : '续期' }}</button>
            <div class="ml-auto flex items-center gap-1.5">
              <button type="button" aria-label="签发记录" title="签发记录" class="rounded-lg border border-slate-200 p-1.5 text-slate-600" @click="openDrawer(c,'jobs')">
                <Terminal class="h-3.5 w-3.5" />
              </button>
              <button type="button" aria-label="编辑证书配置" title="编辑" class="rounded-lg border border-slate-200 p-1.5 text-slate-600" :aria-busy="preparing" @click="prepare(c)">
                <Edit3 class="h-3.5 w-3.5" />
              </button>
              <button type="button" aria-label="删除证书" title="删除" class="rounded-lg border border-rose-200 p-1.5 text-rose-600" @click="requestDeleteCert(c)">
                <Trash2 class="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </article>
      </div>
      <div class="hidden overflow-x-auto lg:block">
        <table class="min-w-full divide-y divide-slate-200 text-left text-sm">
          <thead class="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-5 py-3.5">域名 / SAN</th>
              <th class="px-4 py-3.5">CA &amp; DNS</th>
              <th class="px-4 py-3.5">状态 &amp; 剩余有效期</th>
              <th class="px-4 py-3.5">指纹验证</th>
              <th class="px-5 py-3.5 text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr
              v-for="c in filteredCerts"
              :key="c.id"
              class="cursor-pointer transition hover:bg-slate-50/80"
              @click="openDrawer(c, 'info')"
            >
              <td class="px-5 py-4">
                <div class="font-semibold text-slate-900">{{ c.domain }}</div>
                <div class="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
                  <span>{{ c.name }}</span>
                  <span class="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                    {{ c.key_type }}
                  </span>
                  <span v-if="c.sans && c.sans.length > 0" class="text-slate-400">
                    +{{ c.sans.length }} SAN
                  </span>
                </div>
              </td>

              <td class="px-4 py-4 text-xs text-slate-600">
                <div class="font-medium text-slate-800">{{ c.ca_account_name || `CA #${c.ca_account_id}` }}</div>
                <div class="mt-0.5 text-slate-500">{{ c.dns_credential_name || `DNS #${c.dns_credential_id}` }}</div>
              </td>

              <td class="px-4 py-4">
                <div class="flex items-center gap-2">
                  <StatusBadge :status="c.status" />
                  <span
                    v-if="c.days_remaining !== null && c.days_remaining !== undefined"
                    class="text-xs font-semibold text-slate-700 tabular-nums"
                  >
                    {{ c.days_remaining }} 天
                  </span>
                </div>
                <p class="mt-1 text-[11px] text-slate-600">{{ c.inherit_renew ? '全局' : '单独' }} · 提前 {{ c.renew_before_days }} 天</p>
                <p class="text-[11px]" :class="c.due_next || c.needs_review || frequent(c.renew_before_days, c) ? 'font-semibold text-amber-800' : 'text-slate-600'">{{ inspection(c) }}</p>
                <div class="mt-1.5 h-1.5 w-32 overflow-hidden rounded-full bg-slate-100">
                  <div
                    class="h-full rounded-full transition-all"
                    :class="daysProgressColor(c)"
                    :style="{ width: `${daysProgressPercent(c)}%` }"
                  />
                </div>
              </td>

              <td class="px-4 py-4">
                <button
                  type="button"
                  title="打开部署配置"
                  class="inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium tabular-nums transition hover:ring-1 hover:ring-indigo-300"
                  :class="syncBadge(c).cls"
                  @click.stop="openDrawer(c, 'deployments')"
                >
                  {{ syncBadge(c).text }}
                </button>
              </td>

              <td class="px-5 py-4 text-right" @click.stop>
                <div class="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    :disabled="!!issuingCertId || c.status === 'issuing'"
                    class="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1.5 text-xs font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
                    @click="handleIssueCert(c)"
                  >
                    <Play class="h-3 w-3" />
                    {{ c.status === 'pending' ? '签发' : '续期' }}
                  </button>
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    @click="openDrawer(c, 'deployments')"
                  >
                    <Send class="h-3 w-3 text-slate-500" />
                    部署配置
                  </button>
                  <button
                    type="button"
                    class="rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    @click="openDrawer(c, 'info')"
                  >
                    详情
                  </button>
                  <button
                    type="button"
                    aria-label="编辑证书配置"
                    class="rounded-lg border border-slate-200 p-1.5 text-slate-500 hover:bg-slate-50 hover:text-slate-700"
                    title="编辑配置"
                    :aria-busy="preparing" @click="prepare(c)"
                  >
                    <Edit3 class="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    aria-label="删除证书"
                    class="rounded-lg border border-rose-200 p-1.5 text-rose-500 hover:bg-rose-50"
                    title="删除证书"
                    @click="requestDeleteCert(c)"
                  >
                    <Trash2 class="h-3.5 w-3.5" />
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      </template>
    </div>

    <!-- Create / Edit Certificate Modal -->
    <ModalDialog
      :open="certModalOpen"
      :title="editingCert ? '编辑证书配置' : '新建证书'"
      :subtitle="editingCert ? '修改主域名将重置签发状态' : ''"
      max-width="xl"
      @close="!certSaving && (certModalOpen = false)"
    >
      <form novalidate id="cert-modal-form" class="space-y-4" @submit.prevent="submitCert(false)">
        <div
          v-if="caList.length === 0 || dnsList.length === 0"
          class="space-y-2 rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900"
        >
          <div class="font-semibold">前置凭据尚未配置完整</div>
          <div class="flex flex-wrap gap-2">
            <router-link
              v-if="caList.length === 0"
              to="/credentials?tab=ca"
              class="inline-flex items-center gap-1 rounded-lg bg-white px-2.5 py-1 font-medium text-indigo-700 ring-1 ring-amber-300 hover:bg-indigo-50"
              @click="certModalOpen = false"
            >
              前往配置 CA 账户 <ExternalLink class="h-3 w-3" />
            </router-link>
            <router-link
              v-if="dnsList.length === 0"
              to="/credentials?tab=dns"
              class="inline-flex items-center gap-1 rounded-lg bg-white px-2.5 py-1 font-medium text-indigo-700 ring-1 ring-amber-300 hover:bg-indigo-50"
              @click="certModalOpen = false"
            >
              前往配置 DNS 凭据 <ExternalLink class="h-3 w-3" />
            </router-link>
          </div>
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label for="cert-domain" class="mb-1 block text-xs font-medium text-slate-700">主域名 (Primary Domain) *</label>
            <input
              id="cert-domain"
              v-model="certForm.domain"
              type="text"
              placeholder="example.com"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div>
            <label for="cert-name" class="mb-1 block text-xs font-medium text-slate-700">备注名称</label>
            <input
              id="cert-name"
              v-model="certForm.name"
              type="text"
              placeholder="默认与主域名相同"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
            />
          </div>
        </div>

        <div class="space-y-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <label for="cert-sans" class="block text-xs font-medium text-slate-700">
              附加 SAN 列表（可选，逗号或换行分隔）
            </label>
            <label class="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-indigo-700">
              <input
                v-model="includeWildcard"
                type="checkbox"
                class="rounded border-slate-300 text-indigo-600"
                :disabled="!wildcard"
              />
              同时包含泛域名 ({{ wildcard || '*.example.com' }})
            </label>
          </div>
          <textarea
            id="cert-sans"
            v-model="certForm.sansText"
            rows="2"
            placeholder="*.example.com"
            class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label for="cert-ca" class="mb-1 block text-xs font-medium text-slate-700">CA 签发账户 *</label>
            <select
              id="cert-ca"
              v-model.number="certForm.ca_account_id"
              class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
            >
              <option :value="0" disabled>请选择 CA 账户</option>
              <option v-for="ca in caList" :key="ca.id" :value="ca.id">
                {{ ca.name }} ({{ ca.provider }} / {{ ca.environment }})
              </option>
            </select>
          </div>
          <div>
            <label for="cert-dns" class="mb-1 block text-xs font-medium text-slate-700">DNS 解析凭据 *</label>
            <select
              id="cert-dns"
              v-model.number="certForm.dns_credential_id"
              class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
            >
              <option :value="0" disabled>请选择 DNS 凭据</option>
              <option v-for="dns in dnsList" :key="dns.id" :value="dns.id">
                {{ dns.name }} ({{ dns.provider }})
              </option>
            </select>
            <div v-if="zonePreviewLoading || matchedZoneHint" class="mt-1 text-[11px] text-slate-500">
              <span v-if="zonePreviewLoading">正在自动识别 Zone...</span>
              <span v-else>
                自动匹配 Zone:
                <span class="font-mono font-semibold text-indigo-600">{{ matchedZoneHint }}</span>
              </span>
            </div>
          </div>
        </div>

        <div v-if="certForm.domain" class="rounded-lg bg-slate-50 p-3 text-xs leading-relaxed text-slate-700">
          <p v-if="requestNames.invalid" class="text-rose-700">{{ requestNames.invalid }}</p>
          <p v-else class="break-all">最终送签 {{ requestNames.names.length }} 个域名 · {{ requestNames.names.join('、') }}</p>
        </div>
        <label class="flex cursor-pointer items-center gap-2 text-sm text-slate-700">
          <input v-model="certForm.auto_renew" type="checkbox" class="rounded border-slate-300 text-indigo-600" />
          开启每日定时自动续期（剩余有效期 ≤ {{ threshold }} 天触发）
        </label>

        <div class="space-y-1.5 text-xs text-slate-700">
          <label class="flex cursor-pointer items-center gap-2">
            <input v-model="certForm.inherit_renew" type="checkbox" />
            继承全局续期阈值（提前 {{ globalDays }} 天）
          </label>
          <label v-if="!certForm.inherit_renew" for="cert-renew-days" class="flex flex-wrap items-center gap-2">
            单独设置提前天数
            <input id="cert-renew-days" v-model.number="certForm.renew_before_days" type="number"
              min="1" max="365" step="1" class="w-20 rounded border border-slate-300 bg-white px-2 py-1.5" />
            （1 至 365 天）
          </label>
          <p v-if="lifetime(editingCert) && certForm.auto_renew">
            本张有效期约 {{ lifetime(editingCert) }} 天，按相同有效期估算约每 {{ Math.max(1, lifetime(editingCert) - threshold) }} 天签发一次。
          </p>
          <p v-if="certForm.auto_renew && frequent(threshold, editingCert)" role="status" class="rounded-lg bg-amber-50 p-2 text-amber-900">
            提前天数较大，可能频繁下单并触发 CA 限流。请按实际有效期调整。
          </p>
        </div>

        <!-- Collapsible Advanced Settings -->
        <div class="rounded-xl border border-slate-200 bg-slate-50/60">
          <button
            type="button"
            class="flex w-full items-center justify-between px-4 py-2.5 text-xs font-semibold text-slate-700 hover:bg-slate-100/70"
            @click="certAdvancedOpen = !certAdvancedOpen"
          >
            <span>高级设置（密钥算法 {{ certForm.key_type }} / Zone 覆写）</span>
            <ChevronUp v-if="certAdvancedOpen" class="h-4 w-4 text-slate-400" />
            <ChevronDown v-else class="h-4 w-4 text-slate-400" />
          </button>
          <div v-if="certAdvancedOpen" class="space-y-3 border-t border-slate-200 p-4">
            <div class="grid gap-4 sm:grid-cols-2">
              <div>
                <label for="cert-keytype" class="mb-1 block text-xs font-medium text-slate-700">密钥算法</label>
                <select
                  id="cert-keytype"
                  v-model="certForm.key_type"
                  class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
                >
                  <option value="EC256">EC256 (推荐)</option>
                  <option value="EC384">EC384</option>
                  <option value="RSA2048">RSA2048</option>
                </select>
              </div>
              <div>
                <label
                  for="cert-zone-override"
                  class="mb-1 block text-xs font-medium text-slate-700"
                  title="仅当自动后缀匹配不到正确的托管根域名或使用 CNAME 委托验证时填写"
                >
                  Zone 手动覆写（可选）
                </label>
                <input
                  id="cert-zone-override"
                  v-model="certForm.zone_override"
                  type="text"
                  placeholder="留空自动识别"
                  class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none"
                />
              </div>
            </div>
          </div>
        </div>
      </form>

      <template #footer>
        <button
          type="button"
          class="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          @click="certModalOpen = false"
        >
          取消
        </button>
        <button
          type="submit"
          form="cert-modal-form"
          :disabled="certSaving"
          class="rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-2 text-sm font-semibold text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
        >
          {{ certSaving ? '保存中...' : '仅保存配置' }}
        </button>
        <button
          v-if="!editingCert"
          type="button"
          :disabled="certSaving"
          class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          @click="submitCert(true)"
        >
          <Play class="h-3.5 w-3.5" />
          {{ certSaving ? '处理中...' : '创建并立即签发' }}
        </button>
      </template>
    </ModalDialog>

    <!-- Certificate Detail / Jobs / Deployment Unified 3-Tab Drawer -->
    <DrawerPanel
      :open="drawerOpen"
      :title="selectedCert?.domain || '证书详情'"
      :subtitle="selectedCert ? `${selectedCert.name} · ${selectedCert.key_type} · ${selectedCert.deployment_total} 个启用目标` : ''"
      width-class="max-w-3xl"
      @close="closeDrawer"
    >
      <template #headerExtra>
        <div class="flex flex-wrap gap-3 pt-2 sm:gap-6">
          <button
            type="button"
            class="border-b-2 pb-2.5 text-xs font-semibold transition"
            :class="
              drawerTab === 'info'
                ? 'border-indigo-600 text-indigo-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            "
            @click="drawerTab = 'info'"
          >
            基本信息与导出
          </button>
          <button
            type="button"
            class="border-b-2 pb-2.5 text-xs font-semibold transition"
            :class="
              drawerTab === 'jobs'
                ? 'border-indigo-600 text-indigo-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            "
            @click="drawerTab = 'jobs'"
          >
            签发进度与日志
          </button>
          <button
            type="button"
            class="border-b-2 pb-2.5 text-xs font-semibold transition"
            :class="
              drawerTab === 'deployments'
                ? 'border-indigo-600 text-indigo-600'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            "
            @click="drawerTab = 'deployments'"
          >
            部署目标
          </button>
        </div>
      </template>

      <div v-if="selectedCert">
        <!-- Tab 1: Basic Info & Export -->
        <p v-if="detailError" role="alert" class="text-sm text-rose-700">{{ detailError }} <button type="button" class="underline" @click="refreshCertDetail(selectedCert.id)">重试</button></p>
        <div v-if="drawerTab === 'info'" class="space-y-6">
          <div class="rounded-xl border border-slate-200 bg-slate-50 p-4">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <StatusBadge :status="selectedCert.status" />
                <span class="text-sm font-semibold text-slate-900 tabular-nums">
                  {{
                    selectedCert.days_remaining !== null && selectedCert.days_remaining !== undefined
                      ? `剩余 ${selectedCert.days_remaining} 天`
                      : '尚未签发'
                  }}
                </span>
              </div>
              <span class="text-xs text-slate-500 tabular-nums">
                {{ selectedCert.inherit_renew ? '继承全局' : '单独设置' }} · 提前 {{ selectedCert.renew_before_days }} 天 ·
                {{ selectedCert.auto_renew ? '自动续期已开启' : '仅手动续期' }}
              </span>
            </div>
            <dl class="mt-3 grid gap-2 text-xs text-slate-700 sm:grid-cols-2">
              <div><dt class="text-slate-400">下次巡检</dt><dd class="mt-0.5">{{ formatDateTime(selectedCert.next_inspection) }} · <strong>{{ inspection(selectedCert) }}</strong></dd></div>
              <div v-if="selectedCert.auto_renew && selectedCert.renew_at"><dt class="text-slate-400">进入续期窗口</dt><dd class="mt-0.5 tabular-nums">{{ formatDateTime(selectedCert.renew_at) }}</dd></div>
              <div v-if="lifetime(selectedCert)"><dt class="text-slate-400">有效期 / 提前比例</dt><dd class="mt-0.5 tabular-nums">约 {{ lifetime(selectedCert) }} 天 · {{ Math.round(100 * selectedCert.renew_before_days / lifetime(selectedCert)) }}%</dd></div>
              <div v-if="selectedCert.expected_order_at"><dt class="text-slate-400">预计下单</dt><dd class="mt-0.5 tabular-nums">{{ formatDateTime(selectedCert.expected_order_at) }}</dd></div>
            </dl>
            <div class="mt-2 space-y-1 text-xs text-slate-700">
              <RenewalWindow v-if="selectedCert.fingerprint_sha256 && !selectedCert.needs_review"
                :key="selectedCert.id + selectedCert.fingerprint_sha256" :id="selectedCert.id" :fingerprint="selectedCert.fingerprint_sha256" />
              <p v-if="selectedCert.needs_review" class="font-medium text-amber-800">任务曾中断，自动下单已暂停。请核对签发日志和证书指纹后手动签发。</p>
            </div>
            <div class="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-200">
              <div
                class="h-full rounded-full transition-all"
                :class="daysProgressColor(selectedCert)"
                :style="{ width: `${daysProgressPercent(selectedCert)}%` }"
              />
            </div>
            <div
              v-if="selectedCert.auto_renew && frequent(selectedCert.renew_before_days, selectedCert)"
              class="mt-2.5 flex items-start gap-1.5 rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-800"
            >
              <AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" />
              <span>当前提前续期阈值为 {{ selectedCert.renew_before_days }} 天，可能频繁下单，请核对证书有效期。</span>
            </div>
          </div>

          <div
            v-if="selectedCert.last_error"
            class="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-xs text-rose-700"
          >
            <div class="font-semibold">最近一次签发错误</div>
            <div class="mt-1 break-words">{{ selectedCert.last_error }}</div>
            <div v-if="selectedCert.next_retry_at" class="mt-1 font-mono text-[11px]">
              下次退避重试: {{ formatDateTime(selectedCert.next_retry_at) }} (已重试 {{ selectedCert.retry_count }} 次)
            </div>
          </div>

          <dl class="grid gap-3 rounded-xl border border-slate-200 bg-white p-4 text-xs sm:grid-cols-2">
            <div>
              <dt class="text-slate-400">颁发机构 (Issuer)</dt>
              <dd class="mt-1 font-medium text-slate-800">{{ selectedCert.issuer_name || '—' }}</dd>
            </div>
            <div>
              <dt class="text-slate-400">密钥算法</dt>
              <dd class="mt-1 font-mono font-medium text-slate-800">{{ selectedCert.key_type }}</dd>
            </div>
            <div>
              <dt class="text-slate-400">生效时间 (Not Before)</dt>
              <dd class="mt-1 font-mono tabular-nums text-slate-700">{{ formatDateTime(selectedCert.not_before) }}</dd>
            </div>
            <div>
              <dt class="text-slate-400">过期时间 (Not After)</dt>
              <dd class="mt-1 font-mono tabular-nums text-slate-700">{{ formatDateTime(selectedCert.not_after) }}</dd>
            </div>
            <div class="sm:col-span-2">
              <dt class="text-slate-400">实际签出 SAN 列表</dt>
              <dd class="mt-1.5 flex flex-wrap gap-1.5">
                <span
                  v-for="san in selectedCert.issued_sans && selectedCert.issued_sans.length > 0 ? selectedCert.issued_sans : selectedCert.sans"
                  :key="san"
                  class="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700"
                >
                  {{ san }}
                </span>
                <span
                  v-if="(!selectedCert.issued_sans || selectedCert.issued_sans.length === 0) && (!selectedCert.sans || selectedCert.sans.length === 0)"
                  class="text-slate-400"
                >
                  {{ selectedCert.domain }}
                </span>
              </dd>
            </div>
            <div class="sm:col-span-2">
              <dt class="text-slate-400">叶证书 SHA-256 指纹</dt>
              <dd class="mt-1 flex items-center gap-2 font-mono text-[11px] text-slate-700 break-all">
                <span>{{ selectedCert.fingerprint_sha256 || '—' }}</span>
                <button
                  v-if="selectedCert.fingerprint_sha256"
                  type="button"
                  aria-label="复制叶证书指纹"
                  class="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                  @click="copyToClipboard(selectedCert.fingerprint_sha256).then((ok) => showToast(ok ? 'success' : 'error', ok ? '已复制指纹' : '复制失败'))"
                >
                  <Copy class="h-3.5 w-3.5" />
                </button>
              </dd>
            </div>
          </dl>

          <!-- Export Actions -->
          <div class="rounded-xl border border-slate-200 bg-white p-4">
            <h4 class="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-500">证书导出与快捷复制</h4>
            <div class="flex flex-wrap gap-2.5">
              <button
                type="button"
                :disabled="copyingPEM || !selectedCert.fingerprint_sha256"
                class="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                @click="handleCopyFullchain"
              >
                <Copy class="h-3.5 w-3.5 text-slate-500" />
                复制 Fullchain PEM
              </button>
              <button
                type="button"
                :disabled="copyingPEM || !selectedCert.fingerprint_sha256"
                class="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2 text-xs font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-50"
                @click="privkeyConfirmOpen = true"
              >
                <Key class="h-3.5 w-3.5" />
                复制私钥 PEM
              </button>
              <button
                type="button"
                :disabled="!selectedCert.fingerprint_sha256"
                class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                @click="handleDownloadBundle"
              >
                <Download class="h-3.5 w-3.5" />
                下载证书包 (ZIP)
              </button>
            </div>
          </div>
        </div>

        <!-- Tab 2: Issuance Progress & Live Logs -->
        <div v-else-if="drawerTab === 'jobs'" class="space-y-5">
          <p v-if="jobError" role="alert" class="text-xs text-rose-700">{{ jobError }}
            <button type="button" class="underline" @click="loadJobs(selectedCert.id)">重新读取</button>
          </p>
          <p v-if="loadingJobs" role="status" class="text-xs text-slate-600">正在读取任务…</p>
          <button v-if="moreJobs" type="button" class="text-xs text-indigo-700" :disabled="loadingJobs" @click="loadOlderJobs">加载更早任务</button>
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex min-w-0 flex-wrap items-center gap-2">
              <select
                v-if="jobs.length > 0"
                aria-label="选择签发任务"
                :value="activeJob?.id"
                class="min-w-0 max-w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700"
                @change="(e) => {
                  const id = Number((e.target as HTMLSelectElement).value)
                  const found = jobs.find((j) => j.id === id)
                  if (found) selectJob(found)
                }"
              >
                <option v-for="j in jobs" :key="j.id" :value="j.id">
                  任务 #{{ j.id }} · {{ j.trigger_type === 'retry' ? '重试' : j.trigger_type === 'schedule' ? '巡检' : '手动' }} · {{ formatShortDate(j.started_at) }} ({{ j.status === 'success' ? '成功' : j.status === 'failed' ? '失败' : j.status === 'pending' ? '等待' : '进行中' }})
                </option>
              </select>
              <span
                class="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                :class="{
                  'bg-indigo-50 text-indigo-700': streamMode === 'loading',
                  'bg-emerald-50 text-emerald-700': streamMode === 'sse',
                  'bg-amber-50 text-amber-700': streamMode === 'polling',
                  'bg-slate-100 text-slate-600': streamMode === 'done' || streamMode === 'idle',
                }"
              >
                {{
                  streamMode === 'loading'
                    ? '加载中…'
                    : streamMode === 'sse'
                      ? 'SSE 实时推送'
                      : streamMode === 'polling'
                        ? '轮询降级同步中'
                        : streamMode === 'done'
                          ? '任务已结束'
                          : '暂无任务'
                }}
              </span>
            </div>

            <button
              type="button"
              :disabled="!!issuingCertId || selectedCert.status === 'issuing'"
              class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              @click="handleIssueCert(selectedCert)"
            >
              <Play class="h-3.5 w-3.5" />
              立即签发 / 强制续期
            </button>
          </div>

          <!-- 6-Stage Stepper -->
          <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            <div
              v-for="(st, idx) in liveStages"
              :key="st.stage"
              class="flex items-start gap-2.5 rounded-xl border p-3 text-xs"
              :class="{
                'border-emerald-200 bg-emerald-50/50': st.status === 'success',
                'border-indigo-200 bg-indigo-50/60': st.status === 'running',
                'border-rose-200 bg-rose-50/60': st.status === 'failed',
                'border-slate-200 bg-white': st.status === 'pending',
              }"
            >
              <CheckCircle2 v-if="st.status === 'success'" class="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
              <Loader2 v-else-if="st.status === 'running'" class="mt-0.5 h-4 w-4 shrink-0 animate-spin text-indigo-600" />
              <AlertCircle v-else-if="st.status === 'failed'" class="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
              <Circle v-else class="mt-0.5 h-4 w-4 shrink-0 text-slate-300" />

              <div class="min-w-0 flex-1">
                <div class="font-semibold text-slate-800">{{ idx + 1 }}. {{ st.label }}</div>
                <div v-if="st.message" class="mt-0.5 truncate text-[11px] text-slate-500" :title="st.message">
                  {{ st.message }}
                </div>
              </div>
            </div>
          </div>

          <div
            v-if="activeJob?.error_message"
            class="rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700"
          >
            {{ activeJob.error_message }}
          </div>

          <!-- Live Log Terminal -->
          <div class="overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
            <div class="flex items-center justify-between border-b border-slate-800 px-4 py-2 text-xs text-slate-400">
              <div class="flex items-center gap-2">
                <Terminal class="h-3.5 w-3.5 text-indigo-400" />
                <span>签发过程实时日志</span>
              </div>
              <a v-if="activeJob" :href="`/api/v1/cert-jobs/${activeJob.id}?download=1`" download class="text-xs text-indigo-200 underline">下载完整日志 #{{ activeJob.id }}</a>
            </div>
            <p v-if="truncated" class="px-4 pt-2 text-xs text-amber-200">仅显示最近日志，最多 500 行</p>
            <pre class="custom-scrollbar max-h-80 overflow-y-auto p-4 font-mono text-xs leading-6 text-slate-200 whitespace-pre-wrap">{{ liveLogs.length > 0 ? liveLogs.join('\n') : '等待日志输出...' }}</pre>
          </div>
        </div>

        <!-- Tab 3: Deployments & Logs -->
        <div v-else class="space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <p class="text-xs text-slate-500">
              签发成功后自动推送至已启用的目标
            </p>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
               :aria-busy="preparingDeploy" :disabled="deploymentsLoading || !!deploymentError" @click="prepareDeploy()"
            >
              <Plus class="h-3.5 w-3.5" />
              添加部署目标
            </button>
          </div>

          <p v-if="deploymentError" role="alert" class="text-sm text-rose-700">{{ deploymentError }} <button type="button" class="underline" @click="loadCertDeployments(selectedCert.id)">重试</button></p>
          <div v-else-if="deploymentsLoading && certDeployments.length === 0" class="py-8 text-center text-sm text-slate-500">
            正在加载部署目标...
          </div>
          <div
            v-else-if="certDeployments.length === 0"
            class="rounded-xl border border-dashed border-slate-300 p-10 text-center text-xs text-slate-500"
          >
            暂未绑定任何部署目标，点击右上角「添加部署目标」关联 Caddy Docker 或本机目录
          </div>
          <div v-else class="space-y-3">
            <div
              v-for="d in certDeployments"
              :key="d.id"
              class="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
            >
              <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div class="min-w-0 flex-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="text-sm font-semibold text-slate-900">{{ d.name }}</span>
                    <DeploymentState :target="d" @recovered="refreshDeployment(d.certificate_id)" />
                    <span class="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-600">
                      {{ d.template }}
                    </span>
                    <span v-if="!d.enabled" class="rounded bg-slate-100 px-2 py-0.5 text-[11px] text-slate-500">
                      已暂停
                    </span>
                  </div>
                  <div class="mt-1 break-words text-xs text-slate-500">
                    目标主机: <span class="font-medium text-slate-700">{{ d.host_name || `Host #${d.host_id}` }}</span>
                    <span class="mx-1.5">·</span>
                    重载方式: <span class="font-mono">{{ d.reload_mode }}</span>
                    <span v-if="d.tls_verify_enabled" class="mx-1.5">· TLS 校验开启</span>
                  </div>
                </div>

                <div class="flex flex-wrap items-center gap-1.5">
                  <button
                    v-if="d.sync_state === 'awaiting_verification'"
                    type="button"
                    class="inline-flex items-center gap-1 rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs font-medium text-amber-800 hover:bg-amber-100"
                    @click="router.push({ path: '/hosts', query: { hostId: String(d.host_id), tab: 'caddy' } })"
                  >
                    <FileCode2 class="h-3 w-3" />
                    去配置 Caddyfile
                  </button>
                  <button
                    type="button"
                    :disabled="!!pushingDeployId || d.recovery_pending || d.path_conflict || d.sync_state === 'running'"
                    class="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1.5 text-xs font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
                    @click="handlePushDeployment(d)"
                  >
                    <Send class="h-3 w-3" />
                    {{ pushingDeployId === d.id ? '推送中...' : '立即推送' }}
                  </button>
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    @click="logTarget = d"
                  >
                    <FileText class="h-3 w-3" />
                    日志
                  </button>
                  <button
                    type="button"
                    aria-label="编辑部署目标"
                    class="rounded-lg border border-slate-200 p-1.5 text-slate-500 hover:bg-slate-50"
                    :aria-busy="preparingDeploy" :disabled="d.recovery_pending" @click="prepareDeploy(d)"
                  >
                    <Edit3 class="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    aria-label="删除部署目标"
                    class="rounded-lg border border-rose-200 p-1.5 text-rose-500 hover:bg-rose-50"
                    @click="requestDeleteDeployment(d)"
                  >
                    <Trash2 class="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              <div class="mt-3 space-y-1 rounded-lg bg-slate-50 p-2.5 font-mono text-[11px] text-slate-600">
                <p class="break-all">证书链 · {{ d.fullchain_path }}</p>
                <p class="break-all">私钥 · {{ d.privkey_path }}</p>
                <div v-if="d.last_deployed_at" class="text-slate-400 tabular-nums">
                  最近推送: {{ formatDateTime(d.last_deployed_at) }}
                  <span v-if="d.last_cert_fingerprint">· FP: {{ truncateFingerprint(d.last_cert_fingerprint, 8) }}</span>
                </div>
                <div
                  v-if="d.last_error"
                  :class="d.last_status === 'success' ? 'text-amber-700' : 'text-rose-600'"
                >
                  {{ d.last_status === 'success' ? '提示' : '错误' }}: {{ d.last_error }}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </DrawerPanel>

    <!-- Add / Edit Deployment Modal -->
    <ModalDialog
      :open="deployModalOpen"
      :title="editingDeploy ? '编辑部署目标' : '添加部署目标'"
      max-width="2xl"
      @close="!deploySaving && (deployModalOpen = false)"
    >
      <form id="deploy-modal-form" class="space-y-4" @submit.prevent="submitDeployment">
        <div class="grid gap-4 sm:grid-cols-3">
          <div>
            <label for="dep-host" class="mb-1 block text-xs font-medium text-slate-700">目标主机 *</label>
            <select
              id="dep-host"
              v-model.number="deployForm.host_id"
              :disabled="!!editingDeploy"
              class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm disabled:bg-slate-100"
              @change="onHostChange"
            >
              <option v-for="h in hosts" :key="h.id" :value="h.id">
                {{ h.name }} ({{ h.is_local ? '本机' : h.host }})
              </option>
            </select>
          </div>
          <div>
            <label for="dep-template" class="mb-1 block text-xs font-medium text-slate-700">部署模板</label>
            <select
              id="dep-template"
              v-model="deployForm.template"
              class="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
              @change="onTemplateChange"
            >
              <option value="caddy_docker">Caddy (Docker)</option>
              <option value="local_dir">仅输出证书文件</option>
              <option value="custom_ssh">自定义 SSH 命令</option>
            </select>
          </div>
          <div>
            <label for="dep-name" class="mb-1 block text-xs font-medium text-slate-700">目标名称 *</label>
            <input
              id="dep-name"
              v-model="deployForm.name"
              type="text"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
        </div>

        <!-- Container TLS Snippet Preview -->
        <div v-if="deployPreviewTlsSnippet" class="rounded-xl border border-indigo-100 bg-indigo-50/60 p-3.5 text-xs">
          <div class="flex items-center justify-between gap-2">
            <span class="font-semibold text-indigo-950">对应 Caddyfile tls 配置片段（容器内路径）</span>
            <button
              type="button"
              class="inline-flex items-center gap-1 rounded bg-white px-2 py-0.5 text-[11px] font-semibold text-indigo-700 ring-1 ring-indigo-200 hover:bg-indigo-50"
              @click="copyToClipboard(deployPreviewTlsSnippet).then((ok) => showToast(ok ? 'success' : 'error', ok ? '已复制 tls 配置片段' : '复制失败'))"
            >
              <Copy class="h-3 w-3" />
              复制片段
            </button>
          </div>
          <div class="mt-1.5 rounded bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-700 break-all ring-1 ring-indigo-100">
            {{ deployPreviewTlsSnippet }}
          </div>
        </div>

        <label class="flex cursor-pointer items-center gap-2 text-xs text-slate-700">
          <input v-model="deployForm.enabled" type="checkbox" class="rounded text-indigo-600" />
          启用该部署目标（自动续期成功后并发推送）
        </label>

        <!-- Collapsible Advanced Deployment Options -->
        <div class="rounded-xl border border-slate-200 bg-white">
          <button
            type="button"
            class="flex w-full items-center justify-between px-4 py-2.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
            @click="deployAdvancedOpen = !deployAdvancedOpen"
          >
            <span>高级配置（写入路径 / 文件权限 / 重载命令 / TLS 校验）</span>
            <ChevronUp v-if="deployAdvancedOpen" class="h-4 w-4 text-slate-400" />
            <ChevronDown v-else class="h-4 w-4 text-slate-400" />
          </button>

          <div v-if="deployAdvancedOpen" class="space-y-4 border-t border-slate-100 p-4">
            <div class="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
              <div class="text-xs font-semibold text-slate-700">证书写入路径与权限</div>
              <div class="grid gap-3 sm:grid-cols-2">
                <div>
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">Fullchain 路径 *</label>
                  <input v-model="deployForm.fullchain_path" type="text" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                </div>
                <div>
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">Privkey 路径 *</label>
                  <input v-model="deployForm.privkey_path" type="text" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                </div>
                <div>
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">Issuer 路径（可选）</label>
                  <input v-model="deployForm.issuer_path" type="text" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                </div>
                <div class="grid grid-cols-2 gap-2">
                  <div>
                    <label class="mb-1 block text-[11px] font-medium text-slate-600">证书权限</label>
                    <input v-model="deployForm.cert_file_mode" type="text" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                  </div>
                  <div>
                    <label class="mb-1 block text-[11px] font-medium text-slate-600">私钥权限</label>
                    <input v-model="deployForm.key_file_mode" type="text" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                  </div>
                </div>
              </div>
            </div>

            <div class="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
              <div class="text-xs font-semibold text-slate-700">服务重载配置</div>
              <div class="grid gap-3 sm:grid-cols-3">
                <div>
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">重载模式</label>
                  <select v-model="deployForm.reload_mode" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs">
                    <option value="docker_exec">容器内热重载 (docker exec)</option>
                    <option value="caddy_admin_api">Caddy Admin API</option>
                    <option value="webhook">Webhook 回调</option>
                    <option value="custom_cmd">自定义 Shell 命令</option>
                    <option value="none">仅写文件不重载</option>
                  </select>
                </div>
                <div v-if="deployForm.reload_mode === 'webhook'" class="sm:col-span-2">
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">Reload Webhook URL</label>
                  <input
                    v-model="deployForm.reload_webhook_url"
                    type="url"
                    :placeholder="editingDeploy?.reload_mode === 'webhook' ? '留空保留 ' + editingDeploy.reload_webhook_url : 'https://example.com/hooks/reload'"
                    class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div v-else-if="deployForm.reload_mode === 'caddy_admin_api'" class="sm:col-span-2">
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">Caddy Admin API 地址</label>
                  <input
                    v-model="deployForm.reload_webhook_url"
                    type="url"
                    :placeholder="editingDeploy?.reload_mode === 'caddy_admin_api' && editingDeploy.reload_webhook_url ? '留空保留 ' + editingDeploy.reload_webhook_url : '留空默认 http://127.0.0.1:2019/load'"
                    class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div v-else-if="deployForm.reload_mode !== 'none'" class="sm:col-span-2">
                  <label class="mb-1 block text-[11px] font-medium text-slate-600">重载命令</label>
                  <input
                    v-model="deployForm.reload_command"
                    type="text"
                    class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>
            </div>

            <div class="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
              <div class="flex items-center justify-between">
                <span class="text-xs font-semibold text-slate-700">推送后 TLS 生效校验</span>
                <label class="flex cursor-pointer items-center gap-1.5 text-xs text-slate-700">
                  <input v-model="deployForm.tls_verify_enabled" type="checkbox" class="rounded text-indigo-600" />
                  开启指纹比对校验
                </label>
              </div>
              <div v-if="deployForm.tls_verify_enabled" class="space-y-2">
                <div class="grid gap-3 sm:grid-cols-3">
                  <div>
                    <label class="mb-1 block text-[11px] font-medium text-slate-600">校验主机 / IP</label>
                    <input
                      v-model="deployForm.tls_verify_host"
                      type="text"
                      :placeholder="hosts.find((h) => h.id === deployForm.host_id)?.is_local ? '留空默认连 TLS SNI 域名（或填本机 IP）' : '留空自动使用主机 IP'"
                      class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label class="mb-1 block text-[11px] font-medium text-slate-600">端口</label>
                    <input v-model.number="deployForm.tls_verify_port" type="number" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                  </div>
                  <div>
                    <label class="mb-1 block text-[11px] font-medium text-slate-600">TLS SNI</label>
                    <input v-model="deployForm.tls_verify_sni" type="text" class="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs" />
                  </div>
                </div>
                <p class="text-[11px] text-slate-500">
                  提示：如果目标站点前方接入了 Cloudflare 等 CDN 代理，建议填写源站真实 IP 作为校验主机，避免校验证书时连到 CDN 边缘节点证书。
                </p>
              </div>
            </div>
          </div>
        </div>
      </form>

      <template #footer>
        <button
          type="button"
          class="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          @click="deployModalOpen = false"
        >
          取消
        </button>
        <button
          type="submit"
          form="deploy-modal-form"
          :disabled="deploySaving"
          class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
        >
          {{ deploySaving ? '保存中...' : '保存部署目标' }}
        </button>
      </template>
    </ModalDialog>

    <DeploymentLogs :target="logTarget" @close="logTarget = null" />

    <!-- Private Key Copy Confirmation -->
    <ConfirmDialog
      :open="privkeyConfirmOpen"
      title="复制证书私钥 (privkey.pem)"
      message="私钥属于高敏感凭据，复制后请勿在不受信任的终端或聊天窗口粘贴留存。\n确定要复制私钥明文到剪贴板吗？"
      confirm-text="确认复制私钥"
      :loading="copyingPEM"
      @confirm="handleCopyPrivkey"
      @cancel="privkeyConfirmOpen = false"
    />

    <!-- Generic / Delete Confirmation -->
    <ConfirmDialog
      :open="confirmOpen"
      :title="confirmTitle"
      :message="confirmMessage"
      :confirm-text="confirmText"
      :danger="confirmDanger"
      :loading="confirmLoading"
      @confirm="runConfirmDelete"
      @cancel="confirmOpen = false"
    />
  </div>
</template>
