import { onBeforeUnmount, ref } from 'vue'
import { ApiError } from '@/api/client'
import { getCertJob, getCertJobStreamUrl, listCertificateJobs } from '@/api/certificates'
import { showToast } from '@/stores/toast'
import type { CertJobDTO, CertJobSSEEvent, CertJobStage } from '@/types/api'

const DEFAULT_STAGES: CertJobStage[] = [
  { stage: 'create_order', label: '创建订单', status: 'pending' },
  { stage: 'write_dns_txt', label: '写入 DNS TXT', status: 'pending' },
  { stage: 'wait_propagation', label: '等待传播', status: 'pending' },
  { stage: 'ca_validate', label: 'CA 校验签发', status: 'pending' },
  { stage: 'save_cert', label: '证书落盘', status: 'pending' },
  { stage: 'trigger_deploy', label: '触发关联部署', status: 'pending' },
]

const maxLines = 500
const encoder = new TextEncoder()
const finished = (status: string) => status === 'success' || status === 'failed'

export function useJobHistory(onComplete: (cert: number) => void) {
  const jobs = ref<CertJobDTO[]>([])
  const moreJobs = ref(false)
  const loadingJobs = ref(false)
  const jobError = ref('')
  const activeJob = ref<CertJobDTO | null>(null)
  const liveStages = ref<CertJobStage[]>(DEFAULT_STAGES)
  const liveLogs = ref<string[]>([])
  const truncated = ref(false)
  const streamMode = ref<'idle' | 'loading' | 'sse' | 'polling' | 'done'>('idle')
  let listing: AbortController | undefined
  let detail: AbortController | undefined
  let source: EventSource | undefined
  let timer = 0
  let certId = 0

  function stop() {
    source?.close()
    source = undefined
    window.clearTimeout(timer)
    detail?.abort()
    streamMode.value = 'idle'
    activeJob.value = null
    liveStages.value = DEFAULT_STAGES
    liveLogs.value = []
    truncated.value = false
    jobError.value = ''
  }

  function resetJobs() {
    listing?.abort()
    stop()
    jobs.value = []
    loadingJobs.value = moreJobs.value = false
    certId = 0
  }
  onBeforeUnmount(resetJobs)

  async function loadJobs(id: number, focus?: number, before = 0) {
    if (!before) resetJobs()
    if (loadingJobs.value) return
    certId = id
    listing = new AbortController()
    const { signal } = listing
    loadingJobs.value = true
    try {
      const page = await listCertificateJobs(id, before, signal)
      if (signal.aborted) return
      jobs.value.push(...page)
      moreJobs.value = page.length === 50
      if (!before && page.length) selectJob(page.find(j => j.id === focus) || page[0])
    } catch (e) {
      if (!signal.aborted) {
        jobError.value = e instanceof Error ? e.message : '加载签发任务失败'
        showToast('error', jobError.value)
      }
    } finally {
      if (!signal.aborted) loadingJobs.value = false
    }
  }

  function selectJob(job: CertJobDTO) {
    if (job.certificate_id !== certId) return
    stop()
    detail = new AbortController()
    const { signal } = detail
    activeJob.value = { ...job }
    streamMode.value = 'loading'
    if (job.stages?.length) {
      liveStages.value = job.stages
    } else if (job.status === 'success') {
      liveStages.value = DEFAULT_STAGES.map(s => ({ ...s, status: 'success' }))
    }
    const id = job.id
    const hadWork = !finished(job.status)
    let offset = 0
    let delay = 1500
    let initial = true

    function append(text: string, start: number) {
      if (start !== offset || start === 0) {
        liveLogs.value = []
        truncated.value = start > 0
      }
      offset = start + encoder.encode(text).length
      if (!text) return
      const lines = text.split('\n').filter(Boolean)
      if (liveLogs.value.length + lines.length > maxLines) truncated.value = true
      liveLogs.value = [...liveLogs.value, ...lines].slice(-maxLines)
    }

    // Each connection has one owner. A gap, disconnect or final event
    // reconciles with the database before presenting the terminal state.
    function connect() {
      const es = new EventSource(getCertJobStreamUrl(id, offset), { withCredentials: true })
      source = es
      streamMode.value = 'sse'
      function reconcile() {
        if (source !== es || signal.aborted) return
        es.close()
        source = undefined
        streamMode.value = 'polling'
        void sync()
      }
      function event(e: Event) {
        if (signal.aborted || source !== es || !activeJob.value) return
        try {
          const ev = JSON.parse((e as MessageEvent).data) as CertJobSSEEvent
          if (ev.job_id !== id) return
          if (ev.type === 'done' || finished(ev.status)) return reconcile()
          if (ev.type === 'log') {
            if (ev.offset && ev.offset <= offset) return
            const text = (ev.log_line || '') + '\n'
            if (ev.offset !== offset + encoder.encode(text).length) return reconcile()
            append(text, offset)
          }
          activeJob.value.status = ev.status
          activeJob.value.current_stage = ev.current_stage
          if (ev.stages?.length) liveStages.value = ev.stages
        } catch { reconcile() }
      }
      for (const type of ['stage', 'log', 'done', 'message']) es.addEventListener(type, event)
      es.onerror = reconcile
    }

    async function sync() {
      try {
        const fresh = await getCertJob(id, offset, signal)
        if (signal.aborted || fresh.certificate_id !== certId || fresh.id !== id) return
        jobError.value = ''
        append(fresh.logs || '', fresh.log_offset || 0)
        activeJob.value = fresh
        if (fresh.stages?.length) {
          liveStages.value = fresh.stages
        } else if (fresh.status === 'success') {
          liveStages.value = DEFAULT_STAGES.map(s => ({ ...s, status: 'success' }))
        }
        const summary = jobs.value.find(j => j.id === id)
        if (summary) summary.status = fresh.status
        if (finished(fresh.status)) {
          streamMode.value = 'done'
          if (hadWork) onComplete(certId)
          return
        }
        if (initial && typeof EventSource !== 'undefined') {
          initial = false
          connect()
          return
        }
        delay = 2000
      } catch (e) {
        if (signal.aborted) return
        jobError.value = e instanceof Error ? e.message : '读取任务失败'
        if (e instanceof ApiError && [401,403,404].includes(e.status)) {
          streamMode.value = 'idle'
          return
        }
        delay = Math.min(30000, delay * 2)
      }
      streamMode.value = 'polling'
      timer = window.setTimeout(sync, delay)
    }
    void sync()
  }
  const loadOlderJobs = () => loadJobs(certId, undefined, jobs.value.at(-1)?.id)
  return { jobs, moreJobs, loadingJobs, jobError, loadOlderJobs, loadJobs, selectJob,
    activeJob, liveStages, liveLogs, truncated, streamMode, resetJobs }
}
