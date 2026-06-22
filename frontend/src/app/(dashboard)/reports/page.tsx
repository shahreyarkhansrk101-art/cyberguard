'use client'
import { useQuery } from '@tanstack/react-query'
import { scansAPI, reportsAPI } from '@/lib/api'
import { useState } from 'react'
import { toast } from 'sonner'
import Link from 'next/link'

const GRADE_COLOR: Record<string,string> = {
  A:'text-green', B:'text-accent', C:'text-yellow', D:'text-orange-400', F:'text-red'
}
const GRADE_BORDER: Record<string,string> = {
  A:'border-l-green', B:'border-l-accent', C:'border-l-yellow', D:'border-l-orange-400', F:'border-l-red'
}

export default function ReportsPage() {
  const [downloading, setDownloading] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['scans-completed'],
    queryFn: () => scansAPI.list({ status: 'completed', limit: 50 }).then(r => r.data),
  })
  const scans = Array.isArray(data) ? data : []

  const download = async (scanId: string, targetUrl: string, format: 'pdf' | 'csv' = 'pdf') => {
    setDownloading(`${scanId}-${format}`)
    try {
      const safeName = targetUrl.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_')
      const filename = `cyberguard-${safeName}-${scanId.slice(0,8)}.${format}`
      if (format === 'pdf') await reportsAPI.downloadPDF(scanId, filename)
      else await reportsAPI.downloadCSV(scanId, filename)
    } catch {
      toast.error(`Could not export ${format.toUpperCase()}. ${format === 'pdf' ? 'The report may still be generating — try again shortly.' : ''}`)
    } finally {
      setDownloading(null)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-black">Reports</h1>
          <p className="text-sm text-muted mt-0.5">Download PDF reports for completed scans</p>
        </div>
      </div>

      <div className="card !p-0 overflow-hidden">
        {isLoading ? (
          <div className="p-5 space-y-3">{[...Array(5)].map((_,i) => <div key={i} className="skeleton h-14 w-full" />)}</div>
        ) : scans.length === 0 ? (
          <div className="text-center py-16 text-muted">
            <div className="text-4xl mb-3">📋</div>
            <div className="font-bold mb-1 text-text">No completed scans</div>
            <p className="text-sm mb-4">Reports are generated automatically when scans complete.</p>
            <Link href="/scans/new" className="btn-primary">Run a Scan</Link>
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border bg-panel2">
                {['Target','Grade','Findings','Risk Score','Date','Duration','Actions'].map(h => (
                  <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted py-2.5 px-3">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {scans.map((s: any) => (
                <tr key={s.id} className={`border-b border-l-2 border-border/40 ${GRADE_BORDER[s.grade] || 'border-l-border2'} hover:bg-white/[0.02]`}>
                  <td className="px-3 py-3 font-mono text-xs text-text max-w-[200px] truncate" title={s.target_url}>
                    {s.target_url}
                  </td>
                  <td className="px-3 py-3">
                    <span className={`font-black font-mono text-lg ${GRADE_COLOR[s.grade] || 'text-muted'}`}>{s.grade || '—'}</span>
                  </td>
                  <td className="px-3 py-3 font-bold">
                    {s.vuln_count > 0 ? <span className="text-red">{s.vuln_count}</span> : <span className="text-green">0</span>}
                  </td>
                  <td className="px-3 py-3">
                    <div className="flex items-center gap-2">
                      <div className="w-12 h-1.5 bg-border rounded-full overflow-hidden">
                        <div className="h-full rounded-full" style={{
                          width: `${s.risk_score}%`,
                          background: s.risk_score > 60 ? '#ef4444' : s.risk_score > 30 ? '#f59e0b' : '#10b981'
                        }} />
                      </div>
                      <span className="text-xs font-mono text-muted">{s.risk_score}</span>
                    </div>
                  </td>
                  <td className="px-3 py-3 text-xs text-muted font-mono">{s.started_at?.slice(0,10)}</td>
                  <td className="px-3 py-3 text-xs text-muted font-mono">
                    {s.scan_duration_ms ? `${(s.scan_duration_ms/1000).toFixed(1)}s` : '—'}
                  </td>
                  <td className="px-3 py-3">
                    <div className="flex gap-2">
                      <Link href={`/scans/${s.id}`} className="btn-outline btn-sm">View</Link>
                      <button
                        onClick={() => download(s.id, s.target_url, 'csv')}
                        disabled={downloading === `${s.id}-csv`}
                        className="btn-outline btn-sm disabled:opacity-50 disabled:cursor-wait"
                      >
                        {downloading === `${s.id}-csv` ? '…' : '⬇ CSV'}
                      </button>
                      <button
                        onClick={() => download(s.id, s.target_url, 'pdf')}
                        disabled={downloading === `${s.id}-pdf`}
                        className="btn-primary btn-sm disabled:opacity-50 disabled:cursor-wait"
                      >
                        {downloading === `${s.id}-pdf` ? '…' : '⬇ PDF'}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Report features info */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          ['📊','Executive Summary','Plain-English overview for C-level stakeholders'],
          ['🔍','Technical Detail','Full evidence, payloads, request/response data'],
          ['🤖','AI Analysis','GPT-powered explanations and remediation steps'],
          ['📋','Compliance','PCI-DSS, ISO 27001, NIST CSF, SOC 2 mapping'],
        ].map(([icon, title, desc]) => (
          <div key={title} className="card text-center">
            <div className="text-2xl mb-2">{icon}</div>
            <div className="font-bold text-sm mb-1">{title}</div>
            <div className="text-xs text-muted">{desc}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
