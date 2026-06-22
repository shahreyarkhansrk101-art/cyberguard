'use client'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { assetsAPI, scansAPI, vulnsAPI } from '@/lib/api'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { toast } from 'sonner'
import { useRouter } from 'next/navigation'
import Link from 'next/link'

const TYPE_ICONS: Record<string,string> = {
  domain:'🌐', ip:'📡', ip_range:'📡', url:'🔗', api:'⚡', cloud:'☁️'
}
const CRIT_COLOR: Record<string,string> = {
  low:'text-green', medium:'text-accent', high:'text-yellow', critical:'text-red'
}
const CRIT_BORDER: Record<string,string> = {
  low:'border-l-green', medium:'border-l-accent', high:'border-l-yellow', critical:'border-l-red'
}

export default function AssetsPage() {
  const qc = useQueryClient()
  const router = useRouter()
  const [showForm, setShowForm] = useState(false)
  const [tab, setTab] = useState<'inventory' | 'surface'>('inventory')
  const { register, handleSubmit, reset } = useForm()

  const { data, isLoading } = useQuery({
    queryKey: ['assets'],
    queryFn: () => assetsAPI.list({ limit: 100 }).then(r => r.data),
  })
  const assets = Array.isArray(data) ? data : []

  const { data: techData } = useQuery({
    queryKey: ['tech-findings'],
    queryFn: () => vulnsAPI.list({ vuln_type: 'tech_fingerprint', limit: 200 }).then(r => r.data),
    enabled: tab === 'surface',
  })
  const techFindings = techData || []

  const createAsset = useMutation({
    mutationFn: (d: any) => assetsAPI.create(d),
    onSuccess: () => { toast.success('Asset added'); qc.invalidateQueries({ queryKey: ['assets'] }); reset(); setShowForm(false) },
    onError: (e: any) => toast.error(e?.response?.data?.detail || 'Failed to add asset'),
  })

  const deleteAsset = useMutation({
    mutationFn: (id: string) => assetsAPI.delete(id),
    onSuccess: () => { toast.success('Asset removed'); qc.invalidateQueries({ queryKey: ['assets'] }) },
  })

  const scanNow = async (asset: any) => {
    try {
      const { data } = await scansAPI.create({
        target_url: asset.value, asset_id: asset.id,
        modules: ['headers','ssl','sqli','xss','csrf','dir_enum'],
      })
      toast.success('Scan started')
      router.push(`/scans/${data.id}`)
    } catch { toast.error('Failed to start scan') }
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-black">Assets</h1>
        <button onClick={() => setShowForm(!showForm)} className="btn-primary">＋ Add Asset</button>
      </div>

      <div className="flex gap-1 border-b border-border">
        {[['inventory','📦 Inventory'],['surface','🗺 Attack Surface']].map(([id, label]) => (
          <button key={id} onClick={() => setTab(id as any)}
            className={`px-4 py-2 text-sm font-semibold border-b-2 transition-colors -mb-px
              ${tab === id ? 'border-accent text-accent' : 'border-transparent text-muted hover:text-text'}`}>
            {label}
          </button>
        ))}
      </div>

      {/* Add form */}
      {showForm && (
        <div className="card border-accent/30">
          <div className="font-bold mb-4">Add New Asset</div>
          <form onSubmit={handleSubmit(d => createAsset.mutate(d))} className="grid grid-cols-2 gap-4">
            <div>
              <label className="label">Asset Name *</label>
              <input {...register('name')} className="input" placeholder="Production API" required />
            </div>
            <div>
              <label className="label">Type *</label>
              <select {...register('asset_type')} className="input">
                <option value="url">URL</option>
                <option value="domain">Domain</option>
                <option value="ip">IP Address</option>
                <option value="ip_range">IP Range</option>
                <option value="api">API</option>
                <option value="cloud">Cloud</option>
              </select>
            </div>
            <div>
              <label className="label">Value * (URL / domain / IP)</label>
              <input {...register('value')} className="input" placeholder="https://api.example.com" required />
            </div>
            <div>
              <label className="label">Criticality</label>
              <select {...register('criticality')} className="input">
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div className="col-span-2 flex gap-3">
              <button type="submit" disabled={createAsset.isPending} className="btn-primary">
                {createAsset.isPending ? 'Adding…' : 'Add Asset'}
              </button>
              <button type="button" onClick={() => setShowForm(false)} className="btn-outline">Cancel</button>
            </div>
          </form>
        </div>
      )}

      {/* Asset grid */}
      {tab === 'inventory' && (
        isLoading ? (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">{[...Array(6)].map((_,i) => <div key={i} className="skeleton h-32" />)}</div>
        ) : assets.length === 0 ? (
          <div className="card text-center py-16 text-muted">
            <div className="text-4xl mb-3">🖥</div>
            <div className="font-bold mb-1 text-text">No assets yet</div>
            <p className="text-sm mb-4">Add domains, IPs, URLs or API endpoints to track and scan.</p>
            <button onClick={() => setShowForm(true)} className="btn-primary">Add First Asset</button>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {assets.map((a: any) => (
              <div key={a.id} className={`card !p-4 border-l-2 ${CRIT_BORDER[a.criticality] || 'border-l-border2'} hover:bg-white/[0.015] transition-all`}>
                <div className="flex items-start gap-3 mb-3">
                  <span className="text-xl">{TYPE_ICONS[a.asset_type] || '🖥'}</span>
                  <div className="flex-1 min-w-0">
                    <div className="font-semibold text-sm truncate">{a.name}</div>
                    <div className="font-mono text-xs text-muted truncate mt-0.5">{a.value}</div>
                  </div>
                </div>
                <div className="flex items-center gap-2 mb-3">
                  <span className="badge badge-info text-[10px]">{a.asset_type}</span>
                  <span className={`text-[10px] font-bold ${CRIT_COLOR[a.criticality] || 'text-muted'}`}>
                    {a.criticality?.toUpperCase()}
                  </span>
                  {a.risk_score > 0 && (
                    <span className="text-xs text-muted ml-auto font-mono">Risk: {Math.round(a.risk_score)}</span>
                  )}
                </div>
                <div className="text-xs text-muted mb-3 font-mono">
                  {a.last_scanned ? `Last scan: ${a.last_scanned.slice(0,10)}` : 'Never scanned'}
                </div>
                <div className="flex gap-2">
                  <button onClick={() => scanNow(a)} className="btn-primary btn-sm flex-1 justify-center">Scan Now</button>
                  <button onClick={() => { if(confirm('Remove this asset?')) deleteAsset.mutate(a.id) }}
                    className="btn-danger btn-sm">✕</button>
                </div>
              </div>
            ))}
          </div>
        )
      )}

      {/* Attack Surface view */}
      {tab === 'surface' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {['domain','ip','url','api'].map(type => {
              const count = assets.filter((a: any) => a.asset_type === type).length
              return (
                <div key={type} className="card">
                  <div className="text-[11px] font-bold uppercase tracking-widest text-muted mb-2">{TYPE_ICONS[type]} {type}s</div>
                  <div className="text-3xl font-black font-mono text-accent">{count}</div>
                </div>
              )
            })}
          </div>

          <div className="card">
            <div className="font-bold mb-3 flex items-center gap-2"><span>⚠️</span> Criticality Distribution</div>
            <div className="space-y-2">
              {['critical','high','medium','low'].map(crit => {
                const count = assets.filter((a: any) => a.criticality === crit).length
                const pct = assets.length > 0 ? (count / assets.length) * 100 : 0
                return (
                  <div key={crit} className="flex items-center gap-3">
                    <span className={`text-xs font-bold uppercase w-16 ${CRIT_COLOR[crit]}`}>{crit}</span>
                    <div className="flex-1 h-2 bg-border rounded-full overflow-hidden">
                      <div className="h-full rounded-full" style={{
                        width: `${pct}%`,
                        background: crit === 'critical' ? '#ef4444' : crit === 'high' ? '#f59e0b' : crit === 'medium' ? '#00d4ff' : '#10b981'
                      }} />
                    </div>
                    <span className="text-xs font-mono text-muted w-8 text-right">{count}</span>
                  </div>
                )
              })}
            </div>
          </div>

          <div className="card">
            <div className="font-bold mb-3 flex items-center gap-2"><span>🧬</span> Technologies Detected</div>
            {techFindings.length === 0 ? (
              <div className="text-center py-8 text-muted text-sm">
                No technology data yet — run a scan with the "Tech Fingerprinting" module enabled.
              </div>
            ) : (
              <div className="space-y-2 max-h-80 overflow-y-auto">
                {techFindings.map((f: any) => {
                  let techs: any[] = []
                  try { techs = JSON.parse(f.payload || '{}').technologies || [] } catch {}
                  return (
                    <div key={f.id} className="p-2.5 rounded-lg border border-border">
                      <div className="font-mono text-xs text-accent mb-1.5 truncate">{f.affected_url}</div>
                      <div className="flex gap-1.5 flex-wrap">
                        {techs.map((t: any) => (
                          <span key={t.name} className="badge badge-info text-[10px]">{t.name} <span className="text-muted">· {t.category}</span></span>
                        ))}
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
