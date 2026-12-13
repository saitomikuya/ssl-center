import { apiDownload, apiUpload } from './client'
import type { RestoreResult } from '@/types/api'

export function exportBackup(password = '', progress?: (percent: number) => void) {
  return apiDownload('/backup/export', 'POST', 'ssl-center-backup.tar.gz' + (password ? '.age' : ''), { stream: true, body: { password }, progress })
}

export function restoreBackup(file: File, password = '') {
  const form = new FormData()
  form.append('password', password)
  form.append('file', file)
  return apiUpload<RestoreResult>('/backup/restore', form)
}
