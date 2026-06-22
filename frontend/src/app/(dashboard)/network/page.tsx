'use client'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useRouter } from 'next/navigation'
import { scansAPI, vulnsAPI } from '@/lib/api'
import { toast } from 'sonner'
import Link from 'next/link'

const SEV_BORDER: Record<string,string> = {
  critical:'border-l-red', high:'border-l-yellow', medium:'border-l-yellow', low:'border-l-blue-500', info:'border-l-border2'
}
const SEV_CLASS: Record<string,string> = {
  critical:'badge-critical', high:'badge-high', medium:'badge-medium', low:'badge-low', info:'badge-info'
}

function LaunchPanel() {
  const router = useRouter()
  const [target, setTarget] = useState('')
  const [portRange, setPortRange] = useState('1-1024')
  const [loading, setLoading] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const v = target.trim()
    if (!v) { toast.error('Enter a target host, IP, or domain'); return }
    setLoading(true)
    try {
      const url = v.startsWith('http') ? v : `http://${v}`
      const { data } = await scansAPI.create({
        target_url: url, scan_type: 'network', modules: ['port_scan', 'cve_match'],
        config: { port_range: portRange },
      })
      toast.success('Network scan queued')
      router.push(`/scans/${data.id}`)
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || 'Failed to start network scan')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="card space-y-3">
      <div className="font-bold flex items-center gap-2"><span>📡</span> Launch Network Scan</div>
      <p className="text-xs text-muted">Host discovery, port scanning, service detection and CVE matching via nmap.</p>
      <form onSubmit={submit} className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div className="col-span-2">
          <label className="label">Target Host / IP / Domain</label>
          <input value={target} onChange={e => setTarget(e.target.value)} placeholder="e.g. 192.168.1.1 or example.com" className="input" />
        </div>
        <div>
          <label className="label">Port Range</label>
          <select value={portRange} onChange={e => setPortRange(e.target.value)} className="input">
            <option value="1-1024">1–1024 (common)</option>
            <option value="1-65535">1–65535 (full)</option>
            <option value="21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443">Top ports only</option>
          </select>
        </div>
        <div className="col-span-3">
          <button type="submit" disabled={loading} className="btn-primary disabled:opacity-50">
            {loading ? 'Starting…' : '🚀 Start Network Scan'}
          </button>
        </div>
      </form>
      <p className="text-xs text-muted">Only scan systems you own or have explicit written permission to test.</p>
    </div>
  )
}

export default function NetworkScanningPage() {
  const [severity, setSeverity] = useState('')

  const { data, isLoading } = useQuery({
    queryKey: ['network-findings', severity],
    queryFn: () => vulnsAPI.list({ has_port: true, severity: severity || undefined, limit: 100 }).then(r => r.data),
  })
  const findings = data || []

  // Group by host (affected_url carries the target host for network findings)
  const byHost: Record<string, any[]> = {}
  for (const f of findings) {
    const host = f.affected_url || 'unknown'
    if (!byHost[host]) byHost[host] = []
    byHost[host].push(f)
  }

  const services = findings.filter((f: any) => f.port).length
  const cveCount = findings.filter((f: any) => f.cve_ids?.length > 0).length

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-black flex items-center gap-2"><span>📡</span> Network Scanning</h1>
        <p className="text-sm text-muted mt-0.5">Host discovery, port scanning, service detection &amp; vulnerability mapping</p>
      </div>

      <LaunchPanel />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="card">
          <div className="text-[11px] font-bold uppercase tracking-widest text-muted mb-2">Hosts Scanned</div>
          <div className="text-3xl font-black font-mono text-accent">{Object.keys(byHost).length}</div>
        </div>
        <div className="card">
          <div className="text-[11px] font-bold uppercase tracking-widest text-muted mb-2">Open Services Found</div>
          <div className="text-3xl font-black font-mono text-purple">{services}</div>
        </div>
        <div className="card">
          <div className="text-[11px] font-bold uppercase tracking-widest text-muted mb-2">CVE Matches</div>
          <div className="text-3xl font-black font-mono text-red">{cveCount}</div>
        </div>
      </div>

      <div className="flex items-center gap-2">
        {['', 'critical', 'high', 'medium', 'low', 'info'].map(s => (
          <button key={s} onClick={() => setSeverity(s)}
            className={`px-2.5 py-1 rounded-md text-[11px] font-bold uppercase tracking-wide transition-colors border
              ${severity === s ? 'bg-accent/10 text-accent border-accent/30' : 'bg-transparent text-muted border-border hover:border-border2 hover:text-text'}`}>
            {s || 'all'}
          </button>
        ))}
      </div>

      {isLoading ? (
        <div className="card"><div className="skeleton h-48 w-full" /></div>
      ) : Object.keys(byHost).length === 0 ? (
        <div className="card text-center py-16 text-muted">
          <div className="text-4xl mb-3">📡</div>
          <div className="font-bold mb-1 text-text">No network scan results yet</div>
          <p className="text-sm">Launch a network scan above to discover hosts, ports, and services.</p>
        </div>
      ) : (
        <div className="space-y-4">
          {Object.entries(byHost).map(([host, hostFindings]) => (
            <div key={host} className="card !p-0 overflow-hidden">
              <div className="px-4 py-3 bg-panel2 border-b border-border flex items-center justify-between">
                <span className="font-mono font-bold text-sm">{host}</span>
                <span className="text-xs text-muted">{hostFindings.length} finding{hostFindings.length !== 1 ? 's' : ''}</span>
              </div>
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-border">
                    {['Severity','Port','Service','Finding','CVSS','CVEs'].map(h => (
                      <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted py-2 px-3">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {hostFindings.map((f: any) => (
                    <tr key={f.id} className={`border-b border-l-2 border-border/40 ${SEV_BORDER[f.severity]} hover:bg-white/[0.02]`}>
                      <td className="px-3 py-2.5"><span className={`badge text-[10px] ${SEV_CLASS[f.severity]}`}>{f.severity}</span></td>
                      <td className="px-3 py-2.5 font-mono text-xs">{f.port ? `${f.port}/${f.protocol || 'tcp'}` : '—'}</td>
                      <td className="px-3 py-2.5 text-xs">{f.service || '—'}</td>
                      <td className="px-3 py-2.5 text-sm">{f.title}</td>
                      <td className="px-3 py-2.5 font-mono text-xs text-muted">{f.cvss_score || '—'}</td>
                      <td className="px-3 py-2.5">
                        <div className="flex gap-1 flex-wrap">
                          {f.cve_ids?.map((c: string) => (
                            <span key={c} className="badge badge-critical text-[10px] font-mono">{c}</span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
