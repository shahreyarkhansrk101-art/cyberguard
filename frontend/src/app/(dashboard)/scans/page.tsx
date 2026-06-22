'use client'
import { useQuery } from '@tanstack/react-query'
import { scansAPI } from '@/lib/api'
import Link from 'next/link'
import { useState, useMemo } from 'react'

const GRADE_COLOR: Record<string,string> = {
  A:'text-green', B:'text-accent', C:'text-yellow', D:'text-orange-400', F:'text-red'
}

const STATUS_OPTIONS = ['all', 'queued', 'running', 'completed', 'failed', 'cancelled']

// Real scanners color-code the row itself by risk, not just a badge buried
// in a cell — this is the left-edge accent strip convention from
// Nessus/Qualys/OpenVAS scan tables.
function rowAccent(score: number) {
  if (score >= 70) return 'border-l-red'
  if (score >= 40) return 'border-l-yellow'
  if (score > 0)   return 'border-l-green'
  return 'border-l-transparent'
}

export default function ScansPage() {
  const [page, setPage]     = useState(1)
  const [status, setStatus] = useState('all')
  const [search, setSearch] = useState('')
  const limit = 20

  // Live queue widget — polls independently of the filter/page state below,
  // so active scans stay visible regardless of what the user is viewing.
  const { data: queueData } = useQuery({
    queryKey: ['scans-queue'],
    queryFn: () => scansAPI.list({ status: 'running', limit: 10 }).then(r => r.data),
    refetchInterval: 5000,
  })
  const { data: queuedData } = useQuery({
    queryKey: ['scans-queued'],
    queryFn: () => scansAPI.list({ status: 'queued', limit: 10 }).then(r => r.data),
    refetchInterval: 5000,
  })
  const running = queueData || []
  const queued  = queuedData || []

  const { data, isLoading, isFetching } = useQuery({
    queryKey: ['scans', page, status],
    queryFn: () => scansAPI.list({
      page, limit, ...(status !== 'all' ? { status } : {})
    }).then(r => r.data),
    placeholderData: (prev) => prev,
  })

  const allScans = Array.isArray(data) ? data : []
  const scans = useMemo(() => {
    if (!search.trim()) return allScans
    const q = search.toLowerCase()
    return allScans.filter((s: any) =>
      s.target_url?.toLowerCase().includes(q) || s.label?.toLowerCase().includes(q)
    )
  }, [allScans, search])

  const hasNextPage = allScans.length === limit

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-black">Scan History</h1>
          <p className="text-xs text-muted mt-0.5 font-mono">
            {isLoading ? 'Loading…' : `${scans.length} result${scans.length !== 1 ? 's' : ''}${search ? ' (filtered)' : ''}`}
          </p>
        </div>
        <Link href="/scans/new" className="btn-primary">＋ New Scan</Link>
      </div>

      {/* Live queue */}
      {(running.length > 0 || queued.length > 0) && (
        <div className="card !p-3 border-accent/20 bg-accent/[0.02]">
          <div className="flex items-center gap-2 mb-2">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-accent opacity-75" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-accent" />
            </span>
            <span className="text-xs font-bold uppercase tracking-wide text-accent">
              Scan Queue — {running.length} running, {queued.length} queued
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            {running.map((s: any) => (
              <Link key={s.id} href={`/scans/${s.id}`}
                className="flex items-center gap-2 p-2 rounded-lg bg-bg border border-border hover:border-accent/40 transition-colors">
                <span className="text-yellow animate-pulse">●</span>
                <span className="font-mono text-xs truncate flex-1">{s.target_url}</span>
                <span className="text-[10px] text-muted font-mono">{s.progress || 0}%</span>
              </Link>
            ))}
            {queued.map((s: any) => (
              <Link key={s.id} href={`/scans/${s.id}`}
                className="flex items-center gap-2 p-2 rounded-lg bg-bg border border-border hover:border-accent/40 transition-colors">
                <span className="text-muted">○</span>
                <span className="font-mono text-xs truncate flex-1 text-muted">{s.target_url}</span>
                <span className="text-[10px] text-muted">waiting…</span>
              </Link>
            ))}
          </div>
        </div>
      )}

      {/* Toolbar */}
      <div className="card !p-3 flex items-center gap-2">
        <div className="relative flex-1 max-w-sm">
          <span className="absolute left-3 top-1/2 -translate-y-1/2 text-muted text-sm pointer-events-none">⌕</span>
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by target or label…"
            className="input !pl-8 !py-1.5 text-sm"
          />
        </div>
        <div className="flex items-center gap-1 flex-wrap">
          {STATUS_OPTIONS.map((s) => (
            <button
              key={s}
              onClick={() => { setStatus(s); setPage(1) }}
              className={`px-2.5 py-1 rounded-md text-[11px] font-bold uppercase tracking-wide transition-colors border
                ${status === s
                  ? 'bg-accent/10 text-accent border-accent/30'
                  : 'bg-transparent text-muted border-border hover:border-border2 hover:text-text'}`}
            >
              {s}
            </button>
          ))}
        </div>
        {isFetching && !isLoading && (
          <span className="text-[10px] text-muted font-mono ml-auto animate-pulse">refreshing…</span>
        )}
      </div>

      <div className="card !p-0 overflow-hidden">
        {isLoading ? (
          <div className="p-5 space-y-3">
            {[...Array(6)].map((_,i) => <div key={i} className="skeleton h-10 w-full" />)}
          </div>
        ) : scans.length === 0 ? (
          <div className="text-center py-16 text-muted">
            <div className="text-5xl mb-3">🔍</div>
            <div className="font-bold text-base mb-1 text-text">
              {search || status !== 'all' ? 'No matching scans' : 'No scans yet'}
            </div>
            <p className="text-sm mb-5">
              {search || status !== 'all'
                ? 'Try a different filter or search term.'
                : 'Start your first scan to discover vulnerabilities.'}
            </p>
            {!(search || status !== 'all') && (
              <Link href="/scans/new" className="btn-primary">Run First Scan</Link>
            )}
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border bg-panel2">
                {['Target','Label','Type','Status','Grade','Vulns','Risk','Duration','Started',''].map(h => (
                  <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted py-2.5 px-3">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {scans.map((s: any) => (
                <tr key={s.id} className={`border-b border-l-2 border-border/40 ${rowAccent(s.risk_score)} hover:bg-white/[0.02] transition-colors`}>
                  <td className="px-3 py-2.5 font-mono text-xs text-text max-w-[200px] truncate" title={s.target_url}>{s.target_url}</td>
                  <td className="px-3 py-2.5 text-xs">{s.label || <span className="text-muted">—</span>}</td>
                  <td className="px-3 py-2.5"><span className="badge badge-info text-[10px]">{s.scan_type}</span></td>
                  <td className="px-3 py-2.5">
                    <span className={`badge text-[10px] ${
                      s.status==='completed'?'badge-low':s.status==='running'?'badge-medium':
                      s.status==='failed'?'badge-critical':'badge-info'}`}>
                      {s.status==='running' && <span className="inline-block w-1.5 h-1.5 rounded-full bg-yellow animate-pulse mr-1" />}
                      {s.status}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <span className={`font-black font-mono text-base ${GRADE_COLOR[s.grade] || 'text-muted'}`}>
                      {s.grade && s.grade !== '?' ? s.grade : '—'}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-bold">{s.vuln_count > 0 ? <span className="text-red">{s.vuln_count}</span> : <span className="text-green">0</span>}</td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-1.5">
                      <div className="w-10 h-1 bg-border rounded-full overflow-hidden">
                        <div className="h-full rounded-full transition-all" style={{
                          width: `${s.risk_score}%`,
                          background: s.risk_score > 60 ? '#ef4444' : s.risk_score > 30 ? '#f59e0b' : '#10b981'
                        }} />
                      </div>
                      <span className="text-xs font-mono text-muted">{s.risk_score}</span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-xs text-muted font-mono">
                    {s.scan_duration_ms ? `${(s.scan_duration_ms/1000).toFixed(1)}s` : '—'}
                  </td>
                  <td className="px-3 py-2.5 text-xs text-muted font-mono">{s.started_at?.slice(0,10)}</td>
                  <td className="px-3 py-2.5">
                    <Link href={`/scans/${s.id}`} className="btn-outline btn-sm">View →</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination */}
      {!isLoading && (allScans.length > 0) && (
        <div className="flex items-center justify-between px-1">
          <span className="text-xs text-muted font-mono">Page {page}</span>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setPage(p => Math.max(1, p - 1))}
              disabled={page === 1}
              className="btn-outline btn-sm disabled:opacity-30 disabled:cursor-not-allowed"
            >← Previous</button>
            <button
              onClick={() => setPage(p => p + 1)}
              disabled={!hasNextPage}
              className="btn-outline btn-sm disabled:opacity-30 disabled:cursor-not-allowed"
            >Next →</button>
          </div>
        </div>
      )}
    </div>
  )
}
