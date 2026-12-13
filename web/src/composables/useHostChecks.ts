import { onMounted, onUnmounted, reactive, ref, type Ref } from 'vue'
import { refreshHostStatus } from '@/api/hosts'
import { ApiError } from '@/api/client'
import type { HostDTO } from '@/types/api'

const DAY = 24 * 60 * 60 * 1000

// Check state belongs to the host, not the currently selected detail panel.
export function useHostChecks(hosts: Ref<HostDTO[]>) {
  const now = ref(Date.now())
  const checking = reactive(new Set<number>())
  const testing = reactive(new Set<number>())
  const errors = reactive(new Map<number, string>())
  const controller = new AbortController()
  const { signal } = controller
  let timer: number
  let running = 0
  let queue: HostDTO[] = []

  function recent(host: HostDTO) {
    const age = now.value - Date.parse(host.last_check_at || '')
    return age >= -60000 && age < DAY && host.last_check_ok != null
  }

  function applyCheck(original: HostDTO, result: HostDTO) {
    const current = hosts.value.find(h => h.id === original.id)
    if (signal.aborted || !current || result.id !== current.id || current.updated_at !== original.updated_at) return false
    // Never replace the workbench's connection settings or active draft with
    // data returned by a late check. Read configuration on explicit refresh.
    if (result.updated_at !== original.updated_at && result.last_check_at !== result.updated_at) {
      errors.set(current.id, '主机配置已变化，请刷新列表')
      return false
    }
    now.value = Date.now()
    Object.assign(current, {
      last_check_at: result.last_check_at, last_check_ok: result.last_check_ok,
      last_check_msg: result.last_check_msg, caddy_status: result.caddy_status,
      updated_at: result.updated_at, can_refresh_status: result.can_refresh_status,
      host_key_fingerprint: result.host_key_fingerprint,
    })
    errors.delete(current.id)
    return true
  }

  async function run(host: HostDTO) {
    const snapshot = { ...host }
    checking.add(host.id)
    errors.delete(host.id)
    ++running
    try {
      const result = await refreshHostStatus(host.id, signal)
      if (applyCheck(snapshot, result) && !recent(result)) {
        // The server enforces its own 24-hour window. A fast client clock
        // must not cause an endless series of duplicate refresh attempts.
        errors.set(host.id, '检测时间与本机不一致，请核对时间或手动测试连接')
      }
    } catch (err) {
      if (signal.aborted) return
      if (err instanceof ApiError && [401, 403, 503].includes(err.status)) queue = []
      if (hosts.value.some(h => h.id === host.id && h.updated_at === snapshot.updated_at)) {
        errors.set(host.id, '复检未完成，可点击「测试连接」重试')
      }
    } finally {
      checking.delete(host.id)
      --running
      drain()
    }
  }

  function drain() {
    while (running < 3 && queue.length && !signal.aborted && !document.hidden) {
      const host = queue.shift()!
      if (!checking.has(host.id) && !testing.has(host.id) && !recent(host)) void run(host)
    }
  }

  function recheck(selectedId?: number | null, retry = false) {
    now.value = Date.now()
    if (signal.aborted || document.hidden) return
    if (retry) errors.clear()
    queue = hosts.value.filter(h => h.can_refresh_status && !recent(h) && !errors.has(h.id))
    const selected = queue.findIndex(h => h.id === selectedId)
    if (selected > 0) queue.unshift(...queue.splice(selected, 1))
    drain()
  }

  // No polling the server. Only compare timestamps while this page is open.
  const tick = () => recheck()
  onMounted(() => {
    timer = window.setInterval(tick, 60000)
    document.addEventListener('visibilitychange', tick)
  })
  onUnmounted(() => {
    controller.abort()
    window.clearInterval(timer)
    document.removeEventListener('visibilitychange', tick)
  })
  return { checking, testing, errors, recent, applyCheck, recheck }
}
