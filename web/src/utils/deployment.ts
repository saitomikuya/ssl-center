import type { CertificateDTO, DeploymentDTO, DeployTemplate, HostDTO } from '@/types/api'
import { certSubdirName } from './format'

const quote = (text: string) => "'" + text.replaceAll("'", "'\\''") + "'"
export function deploymentDefaults(host: HostDTO, cert: CertificateDTO, template: DeployTemplate) {
  const base = (host.caddy_host_cert_dir || '/opt/caddy/certs').trim().replace(/\/+$/, '')
  const dir = `${base}/${certSubdirName(cert.domain, cert.id)}`
  const container = quote(host.caddy_container || 'caddy')
  const file = quote(host.caddy_container_caddyfile || '/etc/caddy/Caddyfile')
  const docker = template === 'caddy_docker'
  return {
    fullchain_path: `${dir}/fullchain.pem`,
    privkey_path: `${dir}/privkey.pem`,
    issuer_path: `${dir}/issuer.pem`,
    reload_mode: docker ? 'docker_exec' : template === 'local_dir' ? 'none' : 'custom_cmd',
    reload_command: docker ? `docker exec ${container} caddy reload --config ${file} --force` : '',
    tls_verify_host: host.is_local ? '' : host.host,
    tls_verify_sni: cert.domain.replace(/^\*\./, ''),
  } as const
}

export function tlsSnippet(host: HostDTO | null | undefined, paths: Pick<DeploymentDTO, 'fullchain_path' | 'privkey_path'>) {
  const root = (host?.caddy_host_cert_dir || '/opt/caddy/certs').trim().replace(/\/+$/, '')
  const dest = (host?.caddy_container_cert_dir || '/certs').trim().replace(/\/+$/, '')
  function mapped(value: string) {
    const p = value.trim()
    const result = p.startsWith(root + '/') ? dest + p.slice(root.length) : p
    return /[\s"#]/.test(result) ? JSON.stringify(result) : result
  }
  const cert = mapped(paths.fullchain_path)
  const key = mapped(paths.privkey_path)
  return cert && key ? `tls ${cert} ${key}` : ''
}
