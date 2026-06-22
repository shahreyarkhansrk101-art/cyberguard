'use client'
import { use, useEffect, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { scansAPI, vulnsAPI, reportsAPI } from '@/lib/api'
import { toast } from 'sonner'
import Link from 'next/link'

const SEV_ORDER = ['critical','high','medium','low','info']
const SEV_COLOR: Record<string,string> = {
  critical:'#ef4444', high:'#f59e0b', medium:'#f97316', low:'#3b82f6', info:'#718096'
}
const SEV_CLASS: Record<string,string> = {
  critical:'badge-critical', high:'badge-high', medium:'badge-medium', low:'badge-low', info:'badge-info'
}
const GRADE_COLOR: Record<string,string> = {
  A:'#10b981', B:'#00d4ff', C:'#f59e0b', D:'#f97316', F:'#ef4444'
}

function VulnCard({ v, onUpdate }: { v: any, onUpdate: () => void }) {
  const [open, setOpen] = useState(false)
  const qc = useQueryClient()

  const markFP = useMutation({
    mutationFn: () => vulnsAPI.update(v.id, { false_positive: !v.false_positive }),
    onSuccess: () => { toast.success('Updated'); onUpdate() }
  })
  const markAck = useMutation({
    mutationFn: () => vulnsAPI.update(v.id, { acknowledged: !v.acknowledged }),
    onSuccess: () => { toast.success('Updated'); onUpdate() }
  })
  const createJira = useMutation({
    mutationFn: () => vulnsAPI.createJira(v.id),
    onSuccess: (r) => toast.success(`Jira ticket: ${r.data.message}`),
    onError: () => toast.error('Jira integration not configured'),
  })

  return (
    <div className={`border rounded-lg overflow-hidden transition-all ${v.false_positive ? 'opacity-40' : 'border-border hover:border-border2'}`}>
      <div className="flex items-center gap-3 px-4 py-3 cursor-pointer bg-panel" onClick={() => setOpen(!open)}>
        <span className={`badge text-[10px] ${SEV_CLASS[v.severity]}`}>{v.severity}</span>
        <span className="font-semibold text-sm flex-1 min-w-0 truncate">{v.title}</span>
        <div className="flex items-center gap-2 flex-shrink-0">
          <span className="badge badge-info text-[10px] font-mono">{v.vuln_type}</span>
          {v.owasp && <span className="text-[10px] text-muted">{v.owasp}</span>}
          {v.cvss_score > 0 && <span className={`text-xs font-bold font-mono ${v.cvss_score>=9?'text-red':v.cvss_score>=7?'text-yellow':'text-muted'}`}>CVSS {v.cvss_score}</span>}
          {v.acknowledged && <span className="text-green text-xs">✓</span>}
          {v.jira_ticket_id && <span className="text-xs text-accent">{v.jira_ticket_id}</span>}
        </div>
        <span className="text-muted text-xs">{open ? '▲' : '▼'}</span>
      </div>
      {open && (
        <div className="px-4 py-4 border-t border-border bg-bg/60 space-y-4">
          {v.ai_explanation && (
            <div className="p-3 rounded-lg bg-purple/5 border border-purple/20">
              <div className="text-[10px] font-bold uppercase tracking-wide text-purple mb-1.5">🧠 AI Analysis</div>
              <p className="text-sm text-muted leading-relaxed">{v.ai_explanation}</p>
            </div>
          )}
          {v.description && (
            <div>
              <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-1.5">Description</div>
              <p className="text-sm text-muted leading-relaxed">{v.description}</p>
            </div>
          )}
          {v.evidence && (
            <div>
              <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-1.5">Evidence</div>
              <pre className="text-xs font-mono text-blue-300 bg-bg border border-border rounded-lg p-3 overflow-x-auto whitespace-pre-wrap">{v.evidence}</pre>
            </div>
          )}
          {(v.parameter || v.payload) && (
            <div className="grid grid-cols-2 gap-3">
              {v.parameter && (
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-1.5">Parameter</div>
                  <code className="text-xs font-mono text-pink bg-bg border border-border rounded-lg px-2 py-1.5 block truncate">{v.parameter}</code>
                </div>
              )}
              {v.payload && (
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-1.5">Payload (proof-of-concept)</div>
                  <code className="text-xs font-mono text-pink bg-bg border border-border rounded-lg px-2 py-1.5 block overflow-x-auto whitespace-pre">{v.payload}</code>
                </div>
              )}
            </div>
          )}
          {(v.cwe || v.cve_ids?.length > 0) && (
            <div className="flex items-center gap-2 flex-wrap">
              {v.cwe && <span className="badge badge-info text-[10px] font-mono">{v.cwe}</span>}
              {v.cve_ids?.map((c: string) => (
                <span key={c} className="badge badge-critical text-[10px] font-mono">{c}</span>
              ))}
            </div>
          )}
          {v.mitre_techniques?.length > 0 && (
            <div>
              <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-1.5">MITRE ATT&CK</div>
              <div className="flex gap-1.5 flex-wrap">
                {v.mitre_techniques.map((t: string) => (
                  <span key={t} className="badge badge-info text-[10px] font-mono">{t}</span>
                ))}
              </div>
            </div>
          )}
          {(v.ai_remediation || v.remediation) && (
            <div>
              <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-1.5">Remediation</div>
              <div className="text-sm text-green bg-green/5 border border-green/20 rounded-lg p-3 leading-relaxed">
                {v.ai_remediation || v.remediation}
              </div>
            </div>
          )}
          {v.affected_url && (
            <div className="flex items-center gap-2 text-xs text-muted">
              <span className="font-bold">URL:</span>
              <span className="font-mono text-accent truncate">{v.affected_url}</span>
            </div>
          )}
          {v.references?.length > 0 && (
            <div className="flex gap-2 flex-wrap">
              {v.references.map((r: string) => (
                <a key={r} href={r} target="_blank" rel="noopener"
                  className="text-xs text-accent hover:underline">{r.replace('https://','')}</a>
              ))}
            </div>
          )}
          <div className="flex gap-2 pt-2 border-t border-border">
            <button onClick={() => markAck.mutate()}
              className={`btn btn-sm ${v.acknowledged ? 'btn-outline' : 'btn-outline'}`}>
              {v.acknowledged ? '✓ Acknowledged' : 'Acknowledge'}
            </button>
            <button onClick={() => markFP.mutate()}
              className={`btn btn-sm ${v.false_positive ? 'btn-danger' : 'btn-outline'}`}>
              {v.false_positive ? 'Mark as Real' : 'False Positive'}
            </button>
            <button onClick={() => createJira.mutate()} disabled={createJira.isPending}
              className="btn btn-sm btn-outline">
              Create Jira
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

export default function ScanDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params)
  const qc = useQueryClient()
  const [wsStatus, setWsStatus] = useState<any>(null)
  const [downloading, setDownloading] = useState(false)

  const { data: scan, refetch } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => scansAPI.get(id).then(r => r.data),
    refetchInterval: (q) => (q.state.data?.status === 'running' || q.state.data?.status === 'queued') ? 3000 : false,
  })

  const { data: vulns, refetch: refetchVulns } = useQuery({
    queryKey: ['vulns', id],
    queryFn: () => vulnsAPI.list({ scan_id: id, limit: 200 })
  .then(r => Array.isArray(r.data) ? r.data : r.data.items || []),
    enabled: scan?.status === 'completed',
  })

  // WebSocket for real-time progress
  useEffect(() => {
    if (!id || scan?.status === 'completed') return
    const wsUrl = `${process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8000'}/ws/scans/${id}`
    const ws = new WebSocket(wsUrl)
    ws.onmessage = (e) => {
 try {
   const d = JSON.parse(e.data)
   setWsStatus(d)

   if (d.status === 'completed' || d.status === 'failed') {
     refetch()
     refetchVulns()
     ws.close()
   }
   } catch(err) {
     console.error("WebSocket parse error", err)
   }
   }
      setWsStatus(d)
      if (d.status === 'completed' || d.status === 'failed') {
        refetch(); refetchVulns(); ws.close()
      }
    }
    return () => ws.close()
  }, [id, scan?.status])

  const cancelScan = useMutation({
    mutationFn: () => scansAPI.cancel(id),
    onSuccess: () => { toast.success('Scan cancelled'); refetch() },
  })

  const live = wsStatus || scan
  const sev  = (scan?.severity_summary || {}) as Record<string,number>
  const gradeColor = GRADE_COLOR[scan?.grade || ''] || '#718096'
  const isRunning  = live?.status === 'running' || live?.status === 'queued'

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-center gap-3 flex-wrap">
        <Link href="/scans" className="btn-outline btn-sm">← Scans</Link>
        <span className="font-mono text-xs text-muted truncate flex-1">{scan?.target_url}</span>
        <div className="flex gap-2">
          {scan?.status === 'completed' && (
            <button
              onClick={async () => {
                setDownloading(true)
                try { await reportsAPI.downloadPDF(id, `cyberguard-report-${id.slice(0,8)}.pdf`) }
                catch { toast.error('Could not download report. It may still be generating — try again shortly.') }
                finally { setDownloading(false) }
              }}
              disabled={downloading}
              className="btn-outline btn-sm disabled:opacity-50 disabled:cursor-wait"
            >
              {downloading ? '…' : '⬇ PDF Report'}
            </button>
          )}
          {isRunning && (
            <button onClick={() => cancelScan.mutate()} className="btn-danger btn-sm">Cancel</button>
          )}
        </div>
      </div>

      {/* Summary card */}
      <div className="card">
        <div className="flex items-center gap-6 flex-wrap">
          {scan?.grade && scan.grade !== '?' && (
            <div className="text-center">
              <div className="w-14 h-14 rounded-xl flex items-center justify-center font-black text-2xl font-mono"
                style={{ background: `${gradeColor}15`, border: `2px solid ${gradeColor}40`, color: gradeColor }}>
                {scan.grade}
              </div>
              <div className="text-[10px] text-muted mt-1">Grade</div>
            </div>
          )}
          <div className="flex-1 min-w-0">
            <div className="font-mono text-sm text-accent mb-2 truncate">{scan?.target_url}</div>
            <div className="flex gap-2 flex-wrap">
              <span className={`badge text-[10px] ${
                live?.status==='completed'?'badge-low':live?.status==='running'?'badge-medium':
                live?.status==='failed'?'badge-critical':'badge-info'}`}>
                {isRunning && <span className="inline-block w-1.5 h-1.5 rounded-full bg-yellow animate-pulse mr-1" />}
                {live?.status}
              </span>
              {scan?.scan_type && <span className="badge badge-info text-[10px]">{scan.scan_type}</span>}
              {scan?.modules?.map((m: string) => <span key={m} className="badge badge-info text-[10px]">{m}</span>)}
            </div>
          </div>
          <div className="grid grid-cols-3 gap-3 md:gap-6 text-center flex-shrink-0">
            <div>
              <div className="text-2xl font-black text-red">{live?.vuln_count ?? scan?.vuln_count ?? 0}</div>
              <div className="text-[10px] text-muted">Findings</div>
            </div>
            <div>
              <div className="text-2xl font-black" style={{ color: gradeColor }}>{live?.risk_score ?? scan?.risk_score ?? 0}</div>
              <div className="text-[10px] text-muted">Risk Score</div>
            </div>
            <div>
              <div className="text-sm font-bold">{scan?.started_at?.slice(0,10)}</div>
              <div className="text-[10px] text-muted">Date</div>
            </div>
          </div>
        </div>

        {/* Progress bar for running scans */}
        {isRunning && (
          <div className="mt-4">
            <div className="flex justify-between text-xs text-muted mb-1">
              <span>Scanning…</span>
              <span>{live?.progress || 0}%</span>
            </div>
            <div className="h-1.5 bg-border rounded-full overflow-hidden">
              <div className="h-full bg-accent rounded-full transition-all duration-500"
                style={{ width: `${live?.progress || 0}%` }} />
            </div>
          </div>
        )}
      </div>

      {/* Severity summary */}
      {scan?.status === 'completed' && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          {SEV_ORDER.map(s => (
            <div key={s} className="card text-center relative overflow-hidden">
              <div className="absolute top-0 left-0 right-0 h-0.5" style={{ background: SEV_COLOR[s] }} />
              <div className="text-2xl font-black font-mono" style={{ color: SEV_COLOR[s] }}>{sev[s] || 0}</div>
              <div className="text-[10px] uppercase tracking-widest mt-1" style={{ color: SEV_COLOR[s] }}>{s}</div>
            </div>
          ))}
        </div>
      )}

      {/* Findings */}
      {scan?.status === 'completed' && (
        <div className="card">
          <div className="font-bold mb-4 flex items-center gap-2">
            Vulnerability Findings
            <span className="text-xs text-muted font-normal">({Array.isArray(vulns) ? vulns.length : 0})</span>
          </div>
          {Array.isArray(vulns) && vulns.length > 0 ? (
            <div className="space-y-2">
              {vulns.map((v: any) => (
                <VulnCard key={v.id} v={v} onUpdate={refetchVulns} />
              ))}
            </div>
          ) : (
            <div className="text-center py-12">
              <div className="text-4xl mb-2">✅</div>
              <div className="font-bold text-green">No vulnerabilities found</div>
              <p className="text-sm text-muted mt-1">Selected modules found no issues on this target.</p>
            </div>
          )}
        </div>
      )}

      {scan?.status === 'failed' && (
        <div className="card border-red/30 bg-red/5">
          <div className="font-bold text-red mb-1">Scan Failed</div>
          <p className="text-sm text-muted">{scan.error_message || 'Unknown error. Check that the target URL is reachable.'}</p>
        </div>
      )}
    </div>
  )
}
