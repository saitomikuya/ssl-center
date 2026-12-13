import { authState, clearAuthState } from '@/stores/auth'
import { setMaintenanceNotice, showToast } from '@/stores/toast'
import type { ApiEnvelope } from '@/types/api'

export class ApiError<T = unknown> extends Error {
  status: number
  code: string
  details?: T

  constructor(status: number, code: string, message: string, details?: T) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

const API_BASE = '/api/v1'
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

type NavigateFn = (path: string) => void
let navigatorFn: NavigateFn | null = null

export function registerApiNavigator(fn: NavigateFn) {
  navigatorFn = fn
}

function redirectTo(path: string) {
  if (navigatorFn) {
    navigatorFn(path)
  } else if (window.location.pathname !== path) {
    window.location.assign(path)
  }
}

export interface RequestOptions {
  signal?: AbortSignal
  timeoutMs?: number
  method?: string
  body?: unknown
  skipAuthRedirect?: boolean
  suppressGlobalToast?: boolean
}

function handleGlobalError(status: number, code: string, message: string, opts: RequestOptions) {
  if (status === 401 && !opts.skipAuthRedirect) {
    clearAuthState()
    if (window.location.pathname !== '/login') {
      showToast('warning', '登录会话已失效，请重新登录')
      redirectTo('/login?redirect=' + encodeURIComponent(location.pathname + location.search))
    }
    return
  }

  if (status === 403 && code === 'PASSWORD_CHANGE_REQUIRED' && !opts.skipAuthRedirect) {
    authState.mustChangePassword = true
    if (window.location.pathname !== '/change-password') {
      showToast('warning', '检测到初始密码尚未修改，请先修改管理员密码')
      redirectTo('/change-password')
    }
    return
  }

  if (status === 503 && code === 'MAINTENANCE_IN_PROGRESS') {
    setMaintenanceNotice(true, message || '系统正在执行备份恢复维护中，请稍后再试')
    if (!opts.suppressGlobalToast) {
      showToast('warning', message || '系统正在维护中，请稍后再试', '系统维护中')
    }
  }
}

function responseError(res: Response, read: boolean, err?: unknown) {
  if (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
    return new ApiError(0, 'TIMEOUT', read ? '读取响应超时，请稍后重试' : '读取响应超时，请先核对操作结果')
  }
  const detail = read ? '请刷新重试' : '请先核对操作结果，避免重复提交'
  return new ApiError(res.status, 'INVALID_RESPONSE', `未收到有效的服务响应，${detail}`)
}

async function request(path: string, init: RequestInit, options: RequestOptions = {}) {
  const read = !init.method || init.method === 'GET'
  const timeout = AbortSignal.timeout(options.timeoutMs ?? (read ? 30000 : 210000))
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
  try {
    return await fetch(API_BASE + path, { ...init, signal, credentials: 'include' })
  } catch (err) {
    if (options.signal?.aborted) throw err
    if (timeout.aborted) throw new ApiError(0, 'TIMEOUT', read ? '请求超时，请稍后重试' : '等待响应超时，请先核对任务结果，避免重复提交')
    throw new ApiError(0, 'OFFLINE', navigator.onLine ? '连接未完成，请检查服务或网络' : '网络已断开，请恢复连接后重试')
  }
}

export async function apiRequest<T, E = unknown>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase()
  const headers: Record<string, string> = {
    Accept: 'application/json',
  }

  if (MUTATING_METHODS.has(method) && authState.csrfToken) {
    headers['X-CSRF-Token'] = authState.csrfToken
  }

  let body: BodyInit | undefined
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(options.body)
  }

  const res = await request(path, {
    method,
    headers,
    body,
  }, options)

  if (res.ok && authState.authenticated) {
    // Clear maintenance notice once a request succeeds
    setMaintenanceNotice(false)
  }

  let payload: ApiEnvelope<T, E> | null = null
  const contentType = res.headers.get('content-type') || ''
  if (contentType.includes('application/json')) {
    try {
      payload = (await res.json()) as ApiEnvelope<T, E>
    } catch (err) {
      if (options.signal?.aborted) throw err
      if (res.ok) throw responseError(res, method === 'GET', err)
    }
  }
  if (res.ok && !payload) throw responseError(res, method === 'GET')

  if (!res.ok || !payload || !payload.ok) {
    const code = payload?.error?.code || `HTTP_${res.status}`
    const message = payload?.error?.message || res.statusText || '请求失败'
    const details = payload?.error?.details
    handleGlobalError(res.status, code, message, options)
    throw new ApiError<E>(res.status, code, message, details)
  }

  return payload.data as T
}

export async function apiUpload<T>(path: string, formData: FormData): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  }
  if (authState.csrfToken) {
    headers['X-CSRF-Token'] = authState.csrfToken
  }

  const res = await request(path, {
    method: 'POST',
    headers,
    body: formData,
  }, { timeoutMs: 15 * 60_000 })

  let payload: ApiEnvelope<T> | null = null
  try {
    payload = (await res.json()) as ApiEnvelope<T>
  } catch (err) {
    if (res.ok) throw responseError(res, false, err)
  }
  if (res.ok && !payload) throw responseError(res, false)

  if (!res.ok || !payload || !payload.ok) {
    const code = payload?.error?.code || `HTTP_${res.status}`
    const message = payload?.error?.message || res.statusText || '上传失败'
    handleGlobalError(res.status, code, message, {})
    throw new ApiError(res.status, code, message, payload?.error?.details)
  }

  return payload.data as T
}

export async function apiDownload(
  path: string,
  method: 'GET' | 'POST' = 'GET',
  defaultFilename = 'download.bin',
  options: { body?: object; stream?: boolean; progress?: (percent: number) => void } = {},
): Promise<void> {
  const headers: Record<string, string> = {}
  if (MUTATING_METHODS.has(method) && authState.csrfToken) {
    headers['X-CSRF-Token'] = authState.csrfToken
  }

  const picker = (window as Window & {
    showSaveFilePicker?: (opt: { suggestedName: string }) => Promise<{ createWritable: () => Promise<WritableStream<Uint8Array>> }>
  }).showSaveFilePicker
  const saveHandle = options.stream && picker
    ? await picker.call(window, { suggestedName: defaultFilename })
    : null
  if (options.body) headers['Content-Type'] = 'application/json'
  const res = await request(path, {
    body: options.body && JSON.stringify(options.body),
    method,
    headers,
  }, { timeoutMs: 15 * 60_000 })

  if (!res.ok) {
    let code = `HTTP_${res.status}`
    let message = res.statusText || '下载失败'
    let details: unknown
    try {
      const errJson = (await res.json()) as ApiEnvelope
      if (errJson?.error) {
        code = errJson.error.code || code
        message = errJson.error.message || message
        details = errJson.error.details
      }
    } catch {
      // ignore non-json error
    }
    handleGlobalError(res.status, code, message, {})
    throw new ApiError(res.status, code, message, details)
  }

  const disposition = res.headers.get('content-disposition') || ''
  let filename = defaultFilename
  const utf8Match = /filename\*=UTF-8''([^;]+)/i.exec(disposition)
  const plainMatch = /filename="?([^";]+)"?/i.exec(disposition)
  if (utf8Match && utf8Match[1]) {
    filename = decodeURIComponent(utf8Match[1])
  } else if (plainMatch && plainMatch[1]) {
    filename = plainMatch[1]
  }

  if (saveHandle && res.body) {
    const file = await saveHandle.createWritable()
    const total = Number(res.headers.get('content-length'))
    let loaded = 0
    await res.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        loaded += chunk.byteLength
        if (total) options.progress?.(Math.floor(100 * loaded / total))
        controller.enqueue(chunk)
      },
    })).pipeTo(file)
    return
  }

  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  window.setTimeout(() => URL.revokeObjectURL(url), 30000)
}
