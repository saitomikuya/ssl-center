import { apiDownload, apiRequest } from './client'
import type {
  CertificateDTO,
  CertJobDTO,
  CertPEMRequest,
  CertPEMResponse,
  CreateCertRequest,
  IssueCertResponse,
  UpdateCertRequest,
} from '@/types/api'

export function listCertificates() {
  return apiRequest<CertificateDTO[]>('/certificates')
}

export function getCertificate(id: number, signal?: AbortSignal) {
  return apiRequest<CertificateDTO>(`/certificates/${id}`, { signal })
}

export function createCertificate(req: CreateCertRequest) {
  return apiRequest<CertificateDTO>('/certificates', {
    method: 'POST',
    body: req,
  })
}

export function updateCertificate(id: number, req: UpdateCertRequest) {
  return apiRequest<CertificateDTO>(`/certificates/${id}`, {
    method: 'PUT',
    body: req,
  })
}

export function deleteCertificate(id: number) {
  return apiRequest<{ deleted: boolean }>(`/certificates/${id}`, {
    method: 'DELETE',
  })
}

export function issueCertificate(id: number) {
  return apiRequest<IssueCertResponse>(`/certificates/${id}/issue`, {
    method: 'POST',
  })
}

export function listCertificateJobs(id: number, before = 0, signal?: AbortSignal) {
  return apiRequest<CertJobDTO[]>(`/certificates/${id}/jobs?summary=1&before=${before}`, { signal })
}

export function getCertJob(jobId: number, offset = 0, signal?: AbortSignal) {
  return apiRequest<CertJobDTO>(`/cert-jobs/${jobId}?tail=1&offset=${offset}`, { signal })
}

export function getCertJobStreamUrl(jobId: number, offset: number): string {
  return `/api/v1/cert-jobs/${jobId}/stream?offset=${offset}`
}

export function exportCertificatePEM(id: number, req: CertPEMRequest) {
  return apiRequest<CertPEMResponse>(`/certificates/${id}/pem`, {
    method: 'POST',
    body: req,
  })
}

export function downloadCertificateBundle(id: number) {
  return apiDownload(`/certificates/${id}/bundle.zip`, 'GET', `cert_${id}.zip`)
}

export interface RenewalAdvice {
  status: 'available' | 'unsupported' | 'unavailable'
  fingerprint: string
  start?: string
  end?: string
  retry_seconds?: number
}

export function getRenewalAdvice(id: number, signal: AbortSignal) {
  return apiRequest<RenewalAdvice>(`/certificates/${id}/renewal-info`, { signal })
}
