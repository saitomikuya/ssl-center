import type { CertificateDTO } from '@/types/api'

export function dnsName(raw: string, wildcard = true): string {
  const lower = raw.trim().toLowerCase().replace(/[。．｡]/g, '.').replace(/\.$/, '')
  const prefix = wildcard && lower.startsWith('*.') ? '*.' : ''
  const name = lower.slice(prefix.length)
  if (!name.includes('.') || /[^\p{Letter}\p{Mark}\p{Number}.-]/u.test(name)) return ''
  try {
    const ascii = new URL('https://' + name).hostname
    if (/^[\d.]+$/.test(ascii) || prefix.length + ascii.length > 253) return ''
    if (!ascii.split('.').every(part => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(part))) return ''
    return prefix + ascii
  } catch { return '' }
}

export function coveredBy(name: string, zone: string) {
  const base = name.replace(/^\*\./, '')
  return base === zone || base.endsWith('.' + zone)
}

export function lifetime(cert?: CertificateDTO | null) {
  if (!cert?.not_before || !cert.not_after) return 0
  return Math.max(0, Math.round((Date.parse(cert.not_after) - Date.parse(cert.not_before)) / 86400000))
}

export function frequent(days: number, cert?: CertificateDTO | null) {
  const valid = lifetime(cert)
  return valid ? days >= 0.75 * valid : days > 60
}

export function inspection(c: CertificateDTO) {
  if (c.needs_review) return '待核对中断结果'
  if (c.status === 'issuing') return '签发中'
  if (!c.auto_renew) return '仅手动续期'
  if (c.next_retry_at) return '等待重试'
  return c.due_next ? '下次巡检将下单' : '下次巡检无需下单'
}
