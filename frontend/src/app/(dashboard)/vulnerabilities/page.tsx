'use client'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { vulnsAPI } from '@/lib/api'
import { useState, useMemo } from 'react'

const SEV_CLASS: Record<string,string> = {
  critical:'badge-critical', high:'badge-high', medium:'badge-medium', low:'badge-low', info:'badge-info'
}
const SEV_BORDER: Record<string,string> = {
  critical:'border-l-red', high:'border-l-yellow', medium:'border-l-yellow', low:'border-l-blue-500', info:'border-l-border2'
}
const SEV_ORDER = ['critical','high','medium','low','info']

export default function VulnerabilitiesPage() {
  const [sev,  setSev]  = useState('')
  const [type, setType] = useState('')
  const [page, setPage] = useState(1)
  const qc = useQueryClient()

  const { data, isLoading } = useQuery({
    queryKey: ['vulns-all', sev, type, page],
    queryFn: () => vulnsAPI.list({ severity: sev || undefined, vuln_type: type || undefined, page, limit: 30 }).then(r => r.data),
    placeholderData: (prev) => prev,
  })
  const vulns = Array.isArray(data) ? data : []

  const counts = useMemo(() => {
    const c: Record<string, number> = { critical:0, high:0, medium:0, low:0, info:0 }
    for (const v of vulns) if (c[v.severity] !== undefined) c[v.severity]++
    return c
  }, [vulns])

  const mutate = useMutation({
    mutationFn: ({ id, ...body }: any) => vulnsAPI.update(id, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['vulns-all'] }),
  })

  const TYPES = ['sqli','xss','csrf','headers','ssl','cors','ssti','ssrf','dir_enum','cookies','open_redirect']

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <h1 className="text-xl font-black">Vulnerabilities</h1>
        <div className="flex gap-2">
          <select value={sev} onChange={e => { setSev(e.target.value); setPage(1) }}
            className="input" style={{ width: 140 }}>
            <option value="">All Severities</option>
            {SEV_ORDER.map(s =>
              <option key={s} value={s}>{s.charAt(0).toUpperCase()+s.slice(1)}</option>)}
          </select>
          <select value={type} onChange={e => { setType(e.target.value); setPage(1) }}
            className="input" style={{ width: 155 }}>
            <option value="">All Types</option>
            {TYPES.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
          {(sev || type) && (
            <button onClick={() => { setSev(''); setType(''); setPage(1) }} className="btn-outline btn-sm">✕ Clear</button>
          )}
        </div>
      </div>

      {/* Severity summary strip */}
      {!isLoading && vulns.length > 0 && (
        <div className="flex gap-2">
          {SEV_ORDER.map((s) => (
            <button
              key={s}
              onClick={() => { setSev(sev === s ? '' : s); setPage(1) }}
              className={`card !p-2.5 flex-1 text-left transition-all border-l-2 ${SEV_BORDER[s]}
                ${sev === s ? 'ring-1 ring-accent/40' : 'hover:bg-white/[0.02]'}`}
            >
              <div className="text-[10px] font-bold uppercase tracking-wide text-muted">{s}</div>
              <div className="text-xl font-black font-mono">{counts[s]}</div>
            </button>
          ))}
        </div>
      )}

      <div className="card !p-0 overflow-hidden">
        {isLoading ? (
          <div className="p-5 space-y-3">{[...Array(8)].map((_,i) => <div key={i} className="skeleton h-10 w-full" />)}</div>
        ) : vulns.length === 0 ? (
          <div className="text-center py-16 text-muted">
            <div className="text-4xl mb-3">🎯</div>
            <div className="font-bold mb-1 text-text">{sev || type ? 'No matching findings' : 'No vulnerabilities yet'}</div>
            <p className="text-sm">{sev || type ? 'Try adjusting your filters.' : 'Run a scan to discover vulnerabilities.'}</p>
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border bg-panel2">
                {['Severity','CVSS','Title','Type','OWASP','Target','Date','Triage'].map(h => (
                  <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted py-2.5 px-3">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {vulns.map((v: any) => (
                <tr key={v.id} className={`border-b border-l-2 border-border/40 ${SEV_BORDER[v.severity]} hover:bg-white/[0.02] transition-colors ${v.false_positive ? 'opacity-40' : ''}`}>
                  <td className="px-3 py-2.5"><span className={`badge text-[10px] ${SEV_CLASS[v.severity]}`}>{v.severity}</span></td>
                  <td className="px-3 py-2.5 font-mono text-xs text-muted">{v.cvss_score || '—'}</td>
                  <td className="px-3 py-2.5 font-semibold max-w-[240px] truncate" title={v.title}>{v.title}</td>
                  <td className="px-3 py-2.5"><span className="badge badge-info text-[10px] font-mono">{v.vuln_type}</span></td>
                  <td className="px-3 py-2.5 text-xs text-muted">{v.owasp || '—'}</td>
                  <td className="px-3 py-2.5 font-mono text-xs text-muted max-w-[160px] truncate">{v.affected_url || v.target_url}</td>
                  <td className="px-3 py-2.5 text-xs text-muted font-mono">{v.created_at?.slice(0,10)}</td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-1">
                      <button
                        title={v.acknowledged ? 'Acknowledged' : 'Mark acknowledged'}
                        onClick={() => mutate.mutate({ id: v.id, acknowledged: !v.acknowledged })}
                        className={`w-6 h-6 rounded flex items-center justify-center text-xs border transition-colors
                          ${v.acknowledged ? 'bg-accent/15 border-accent/30 text-accent' : 'border-border text-muted hover:border-accent hover:text-accent'}`}
                      >✓</button>
                      <button
                        title={v.false_positive ? 'Marked false positive' : 'Mark false positive'}
                        onClick={() => mutate.mutate({ id: v.id, false_positive: !v.false_positive })}
                        className={`w-6 h-6 rounded flex items-center justify-center text-xs border transition-colors
                          ${v.false_positive ? 'bg-red/15 border-red/30 text-red' : 'border-border text-muted hover:border-red hover:text-red'}`}
                      >✕</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {!isLoading && vulns.length > 0 && (
        <div className="flex items-center justify-between px-1">
          <span className="text-xs text-muted font-mono">Page {page}</span>
          <div className="flex items-center gap-2">
            <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}
              className="btn-outline btn-sm disabled:opacity-30 disabled:cursor-not-allowed">← Previous</button>
            <button onClick={() => setPage(p => p + 1)} disabled={vulns.length < 30}
              className="btn-outline btn-sm disabled:opacity-30 disabled:cursor-not-allowed">Next →</button>
          </div>
        </div>
      )}
    </div>
  )
}
