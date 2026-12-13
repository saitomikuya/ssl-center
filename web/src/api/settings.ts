import { apiRequest } from './client'
import type { Delivery, ExternalPath, StorageUsage, PruneResult, SettingsDTO, UpdateSettingsRequest } from '@/types/api'

export function getSettings() {
  return apiRequest<SettingsDTO>('/settings')
}

export function updateSettings(req: UpdateSettingsRequest) {
  return apiRequest<SettingsDTO>('/settings', {
    method: 'PUT',
    body: req,
  })
}

export function pruneLogs() {
  return apiRequest<PruneResult>('/settings/prune-logs', {
    method: 'POST',
  })
}

export function storageUsage() {
  return apiRequest<StorageUsage>('/settings/storage')
}

export function externalPaths(before = 0) {
  return apiRequest<ExternalPath[]>(`/settings/paths?before=${before}`)
}

export function recentDeliveries(failed: boolean) {
  return apiRequest<Delivery[]>(`/webhooks/deliveries?failed=${failed ? 1 : 0}`)
}
