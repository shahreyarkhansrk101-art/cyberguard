'use client'
import { useQuery } from '@tanstack/react-query'
import { statsAPI, scansAPI } from '@/lib/api'
import { useAuthStore } from '@/store/auth'
import { useThemeStore } from '@/store/theme'
import Link from 'next/link'
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts'
import {
  Activity, Target, ServerCog, Bug, TrendingUp, Clock, ScanLine, Sparkles,
} from 'lucide-react'

const SEV_COLORS: Record<string,string> = {
  critical:'#ef4444', high:'#f59e0b', medium:'#f97316', low:'#3b82f6', info:'#718096'
}

// Recharts needs literal color values (SVG attrs / inline styles), so chart
// chrome — axis labels, tooltip background/border — can't use Tailwind
// classes and must be switched explicitly with the active theme. Severity
// colors above stay constant in both themes on purpose.
const CHART_COLORS = {
  dark:  { muted: '#718096', panel: '#0e1117', border: '#1e2a3a' },
  light: { muted: '#64748b', panel: '#ffffff', border: '#dde3ea' },
}

function StatCard({ label, value, color, sub, icon: Icon }: any) {
  return (
    <div className="card relative overflow-hidden">
      <div className="absolute top-0 left-0 right-0 h-0.5" style={{ background: `linear-gradient(90deg, ${color}, transparent)` }} />
      <div className="flex items-center gap-1.5 mb-2">
        {Icon && <Icon size={12} strokeWidth={2.25} style={{ color }} />}
        <span className="text-[10.5px] font-bold uppercase tracking-widest mono-label" style={{ color }}>{label}</span>
      </div>
      <div className="text-2xl font-black font-mono" style={{ color }}>{value ?? '—'}</div>
      {sub && <div className="text-[11px] text-muted mt-1">{sub}</div>}
    </div>
  )
}

export default function DashboardPage() {
  const { user } = useAuthStore()
  const { theme } = useThemeStore()
  const chartColors = CHART_COLORS[theme]

  const { data: overview } = useQuery({
    queryKey: ['stats-overview'],
    queryFn: () => statsAPI.overview().then(r => r.data),
  })

  const { data: scansData } = useQuery({
    queryKey: ['scans-recent'],
    queryFn: () => scansAPI.list({ limit: 6 }).then(r => r.data),
  })

  const sev = overview?.severity_breakdown || {}
  const pieData = Object.entries(sev).filter(([,v]) => (v as number) > 0).map(([k,v]) => ({ name: k, value: v }))
  const timeline = overview?.timeline || []
  const gradeColor = overview?.risk_grade === 'A' ? '#10b981' : overview?.risk_grade === 'B' ? '#00d4ff' :
                     overview?.risk_grade === 'C' ? '#f59e0b' : overview?.risk_grade === 'D' ? '#f97316' : '#ef4444'

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-bold tracking-tight">Risk overview</h1>
            <span className="w-1.5 h-1.5 rounded-full bg-green" />
          </div>
          <p className="text-[12.5px] text-muted mt-0.5 mono-label">SESSION: {user?.username?.toUpperCase()} · ORG-WIDE POSTURE</p>
        </div>
        <Link href="/scans/new" className="btn-primary">
          <ScanLine size={14} strokeWidth={2.25} /> New scan
        </Link>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3.5">
        <div className="card relative overflow-hidden">
          <div className="absolute top-0 left-0 right-0 h-0.5" style={{ background: `linear-gradient(90deg, ${gradeColor}, transparent)` }} />
          <div className="flex items-center gap-1.5 mb-2">
            <Activity size={12} strokeWidth={2.25} style={{ color: gradeColor }} />
            <span className="text-[10.5px] font-bold uppercase tracking-widest mono-label" style={{ color: gradeColor }}>Risk grade</span>
          </div>
          <div className="flex items-end gap-2">
            <span className="text-2xl font-black font-mono" style={{ color: gradeColor }}>{overview?.risk_grade || '—'}</span>
            <span className="text-xs text-muted font-mono mb-0.5">{overview?.avg_risk ?? 0}/100</span>
          </div>
          <div className="text-[11px] text-muted mt-1">org-wide average</div>
        </div>
        <StatCard icon={ScanLine}  label="Total scans"       value={overview?.total_scans || 0}    color="#00d4ff" sub="all time" />
        <StatCard icon={Bug}      label="Critical findings"  value={overview?.critical_count || 0} color="#ef4444" sub="unresolved" />
        <StatCard icon={ServerCog} label="Assets tracked"    value={overview?.total_assets || 0}   color="#7c3aed" sub="domains · IPs · APIs" />
        <StatCard icon={Target}   label="Vulnerabilities"    value={overview?.total_vulns || 0}    color="#f59e0b" sub="across all scans" />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
        {/* Timeline */}
        <div className="card col-span-2">
          <div className="font-bold mb-4 flex items-center gap-2 text-[13px]">
            <TrendingUp size={14} strokeWidth={2.25} className="text-accent" /> Scan activity — 14 days
          </div>
          {timeline.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={timeline}>
                <defs>
                  <linearGradient id="gScans" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="#00d4ff" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#00d4ff" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="day" tick={{ fill: chartColors.muted, fontSize: 10 }} />
                <YAxis tick={{ fill: chartColors.muted, fontSize: 10 }} />
                <Tooltip contentStyle={{ background: chartColors.panel, border: `1px solid ${chartColors.border}`, borderRadius: 8, fontSize: 12 }} />
                <Area type="monotone" dataKey="scans" stroke="#00d4ff" fill="url(#gScans)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-[180px] flex items-center justify-center text-muted text-sm">No scan data yet</div>
          )}
        </div>

        {/* Severity pie */}
        <div className="card">
          <div className="font-bold mb-4 flex items-center gap-2 text-[13px]">
            <Target size={14} strokeWidth={2.25} className="text-accent" /> Severity mix
          </div>
          {pieData.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={140}>
                <PieChart>
                  <Pie data={pieData} cx="50%" cy="50%" innerRadius={40} outerRadius={60} dataKey="value" paddingAngle={2}>
                    {pieData.map((entry: any) => (
                      <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#718096'} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: chartColors.panel, border: `1px solid ${chartColors.border}`, borderRadius: 8, fontSize: 11 }} />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-1.5 mt-2">
                {Object.entries(sev).map(([s, cnt]) => (
                  <div key={s} className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <div className="w-2 h-2 rounded-full" style={{ background: SEV_COLORS[s] }} />
                      <span className="capitalize text-muted">{s}</span>
                    </div>
                    <span className="font-bold font-mono">{cnt as number}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="h-[160px] flex items-center justify-center text-muted text-sm">Run a scan to see data</div>
          )}
        </div>
      </div>

      {/* Recent scans */}
      <div className="card !p-0 overflow-hidden">
        <div className="flex items-center justify-between px-5 pt-4 pb-3">
          <div className="font-bold flex items-center gap-2 text-[13px]">
            <Clock size={14} strokeWidth={2.25} className="text-accent" /> Recent scans
          </div>
          <Link href="/scans" className="text-xs text-accent hover:underline">View all →</Link>
        </div>
        {scansData?.length > 0 ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border bg-panel2">
                {['Target','Label','Status','Grade','Vulns','Score','Date',''].map(h => (
                  <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted py-2 px-3 mono-label">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {scansData.map((s: any) => (
                <tr key={s.id} className={`border-b border-l-2 border-border/40 ${
                  s.risk_score >= 70 ? 'border-l-red' : s.risk_score >= 40 ? 'border-l-yellow' : s.risk_score > 0 ? 'border-l-green' : 'border-l-transparent'
                } hover:bg-white/[0.02]`}>
                  <td className="px-3 py-2.5 font-mono text-xs text-text max-w-[180px] truncate">{s.target_url}</td>
                  <td className="px-3 py-2.5 text-xs text-muted">{s.label || '—'}</td>
                  <td className="px-3 py-2.5">
                    <span className={`badge text-[10px] ${
                      s.status==='completed' ? 'badge-low' : s.status==='running' ? 'badge-medium' : 'badge-info'
                    }`}>{s.status}</span>
                  </td>
                  <td className="px-3 py-2.5">
                    {s.grade && s.grade !== '?' ? (
                      <span className={`font-black text-sm font-mono ${
                        s.grade==='A'?'text-green':s.grade==='B'?'text-accent':s.grade==='C'?'text-yellow':'text-red'
                      }`}>{s.grade}</span>
                    ) : '—'}
                  </td>
                  <td className="px-3 py-2.5 font-bold text-red">{s.vuln_count}</td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-1.5">
                      <div className="w-10 h-1.5 bg-border rounded-full overflow-hidden">
                        <div className="h-full rounded-full" style={{ width:`${s.risk_score}%`, background: s.risk_score>60?'#ef4444':s.risk_score>30?'#f59e0b':'#10b981' }} />
                      </div>
                      <span className="text-xs font-mono text-muted">{s.risk_score}</span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-xs text-muted font-mono">{s.started_at?.slice(0,10)}</td>
                  <td className="px-3 py-2.5">
                    <Link href={`/scans/${s.id}`} className="text-xs text-accent hover:underline">View</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="text-center py-12 text-muted">
            <ScanLine size={32} strokeWidth={1.5} className="mx-auto mb-3 text-muted2" />
            <div className="font-semibold mb-1 text-text">No scans yet</div>
            <p className="text-sm mb-4">Run your first scan to discover vulnerabilities.</p>
            <Link href="/scans/new" className="btn-primary inline-flex">Start first scan</Link>
          </div>
        )}
      </div>

      {/* Plan banner */}
      {user?.plan === 'free' && (
        <div className="flex items-center gap-4 p-4 rounded-xl border border-purple/30 bg-purple/5">
          <div className="w-9 h-9 rounded-lg bg-purple/15 border border-purple/30 flex items-center justify-center flex-shrink-0">
            <Sparkles size={16} className="text-purple" strokeWidth={2.25} />
          </div>
          <div className="flex-1">
            <div className="font-bold text-[13px]">Unlock enterprise scanning</div>
            <div className="text-[12.5px] text-muted">Free plan: 10 scans/mo, 2 modules. Professional: 500 scans, full OWASP, network scanning, PDF reports.</div>
          </div>
          <Link href="/billing" className="btn-purple flex-shrink-0">Upgrade →</Link>
        </div>
      )}
    </div>
  )
}
