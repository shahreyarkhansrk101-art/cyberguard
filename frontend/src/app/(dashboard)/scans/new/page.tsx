'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { useForm } from 'react-hook-form'
import { toast } from 'sonner'
import { scansAPI } from '@/lib/api'
import { useAuthStore } from '@/store/auth'
import Link from 'next/link'

const ALL_MODULES = [
  { id:'headers',       label:'Security Headers',       sev:'MEDIUM',   desc:'8-point header audit — HSTS, CSP, X-Frame, COEP…',         plan:'free',         category:'Web App' },
  { id:'ssl',           label:'SSL / TLS',               sev:'HIGH',     desc:'Version, cipher strength, cert expiry, deprecated protocols', plan:'free',         category:'Web App' },
  { id:'sqli',          label:'SQL Injection',           sev:'CRITICAL', desc:'Error-based and UNION injection probing',                    plan:'professional', category:'OWASP Top 10' },
  { id:'xss',           label:'Cross-Site Scripting',    sev:'HIGH',     desc:'Reflected XSS with 4 payload types',                         plan:'professional', category:'OWASP Top 10' },
  { id:'csrf',          label:'CSRF Audit',              sev:'HIGH',     desc:'POST forms missing anti-CSRF tokens',                        plan:'professional', category:'OWASP Top 10' },
  { id:'cookies',       label:'Cookie Security',         sev:'MEDIUM',   desc:'HttpOnly, Secure, SameSite flag audit',                      plan:'professional', category:'Web App' },
  { id:'ssrf',          label:'SSRF',                    sev:'CRITICAL', desc:'Server-Side Request Forgery to internal/cloud endpoints',    plan:'professional', category:'OWASP Top 10' },
  { id:'open_redirect', label:'Open Redirect',           sev:'HIGH',     desc:'9 common redirect parameters tested',                        plan:'professional', category:'Web App' },
  { id:'dir_enum',      label:'Directory Enumeration',   sev:'CRITICAL', desc:'23 sensitive paths — .git, .env, Actuator, Adminer…',       plan:'professional', category:'Web App' },
  { id:'cors',          label:'CORS Misconfiguration',   sev:'HIGH',     desc:'Wildcard + reflected origin policy detection',               plan:'professional', category:'Web App' },
  { id:'ssti',          label:'Template Injection',      sev:'CRITICAL', desc:'Server-side template expression evaluation',                 plan:'professional', category:'OWASP Top 10' },
  { id:'auth_audit',    label:'Auth Audit',              sev:'MEDIUM',   desc:'CAPTCHA, brute-force controls, autocomplete',               plan:'professional', category:'OWASP Top 10', implemented:false },
  { id:'tech_fp',       label:'Tech Fingerprinting',     sev:'LOW',      desc:'CMS, framework, JS library detection',                      plan:'professional', category:'Web App' },
  { id:'port_scan',     label:'Network Port Scan',       sev:'HIGH',     desc:'Port scanning + dangerous port detection',                   plan:'professional', category:'Network' },
  { id:'cve_match',     label:'CVE Matching',            sev:'CRITICAL', desc:'Service version → NVD CVE database lookup',                 plan:'professional', category:'Network' },
  { id:'api_fuzz',      label:'API Endpoint Fuzzing',    sev:'MEDIUM',   desc:'REST API path discovery and auth testing',                   plan:'expert',       category:'API', implemented:false },
  { id:'graphql',       label:'GraphQL Testing',         sev:'MEDIUM',   desc:'Introspection, injection, auth bypass',                      plan:'expert',       category:'API', implemented:false },
  { id:'jwt_audit',     label:'JWT Security',            sev:'HIGH',     desc:'Algorithm confusion, none-alg, weak secret',                plan:'expert',       category:'API', implemented:false },
  { id:'xxe',           label:'XXE Injection',           sev:'CRITICAL', desc:'XML external entity processing detection',                   plan:'expert',       category:'OWASP Top 10', implemented:false },
] as Array<{ id: string; label: string; sev: string; desc: string; plan: string; category: string; implemented?: boolean }>

const CATEGORY_ORDER = ['OWASP Top 10', 'Web App', 'API', 'Network']

const SCAN_PROFILES = [
  { id:'quick',    label:'⚡ Quick Scan',        desc:'Headers + SSL — fast baseline check',          modules:['headers','ssl'] },
  { id:'owasp10',  label:'OWASP Top 10',      desc:'Injection, SSRF & template coverage',           modules:['sqli','xss','csrf','ssrf','ssti'] },
  { id:'webapp',   label:'🌐 Full Web App',      desc:'Every working web application testing module',  modules:['headers','ssl','sqli','xss','csrf','cookies','ssrf','open_redirect','dir_enum','cors','ssti','tech_fp'] },
  { id:'network',  label:'📡 Network Audit',     desc:'Port scanning + CVE matching',                   modules:['port_scan','cve_match'] },
  { id:'full',     label:'Everything',        desc:'All available modules for your plan',           modules: ALL_MODULES.filter(m => m.implemented !== false).map(m => m.id) },
]

const SEV_CLASSES: Record<string,string> = {
  CRITICAL:'badge-critical', HIGH:'badge-high', MEDIUM:'badge-medium', LOW:'badge-low'
}

const PLAN_ORDER = ['free','professional','expert']

export default function NewScanPage() {
  const router = useRouter()
  const { user } = useAuthStore()
  const userPlan = user?.plan || 'free'
  const planIdx  = PLAN_ORDER.indexOf(userPlan)

  const [selected, setSelected] = useState<Set<string>>(new Set(['headers','ssl']))
  const [loading,  setLoading]  = useState(false)
  const { register, handleSubmit, watch } = useForm<{ target_url: string; label: string; scan_type: string }>({
    defaultValues: { target_url:'', scan_type:'dast', label:'' }
  })
  const scanType = watch('scan_type')

  const toggle = (id: string, locked: boolean) => {
    if (locked) { toast.error('Upgrade your plan to unlock this module'); return }
    setSelected(s => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  }

  const applyProfile = (moduleIds: string[]) => {
    const allowed = moduleIds.filter(id => {
      const mod = ALL_MODULES.find(m => m.id === id)
      return mod && mod.implemented !== false && PLAN_ORDER.indexOf(mod.plan) <= planIdx
    })
    const skipped = moduleIds.length - allowed.length
    setSelected(new Set(allowed))
    if (skipped > 0) toast.info(`${skipped} module${skipped > 1 ? 's' : ''} skipped — not yet available or not included in your plan`)
  }

  const onSubmit = async (d: any) => {
    if (selected.size === 0) { toast.error('Select at least one module'); return }
    setLoading(true)
    try {
      const { data } = await scansAPI.create({ ...d, modules: [...selected] })
      toast.success('Scan queued! Results will appear shortly.')
      router.push(`/scans/${data.id}`)
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || 'Failed to start scan')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-black">New Scan</h1>
        <Link href="/scans" className="btn-outline btn-sm">← All Scans</Link>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="col-span-2 space-y-4">
          <form id="scan-form" onSubmit={handleSubmit(onSubmit)} className="card space-y-4">
            <div>
              <label className="label">Target URL *</label>
              <input {...register('target_url')} className="input" placeholder="https://example.com" required />
              <p className="text-xs text-muted mt-1">Only scan systems you own or have explicit written permission to test.</p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Scan Type</label>
                <select {...register('scan_type')} className="input">
                  <option value="dast">DAST — Web Application</option>
                  <option value="network">Network — Port / CVE</option>
                  <option value="api">API — REST / GraphQL</option>
                </select>
              </div>
              <div>
                <label className="label">Label (optional)</label>
                <input {...register('label')} className="input" placeholder="e.g. Production v2.1" />
              </div>
            </div>
          </form>

          <div className="card">
            <div className="font-bold mb-3 flex items-center gap-2"><span>📋</span> Scan Profiles</div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
              {SCAN_PROFILES.map(p => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => applyProfile(p.modules)}
                  title={p.desc}
                  className="text-left p-2.5 rounded-lg border border-border hover:border-accent/50 hover:bg-accent/5 transition-colors"
                >
                  <div className="text-sm font-semibold">{p.label}</div>
                  <div className="text-[10px] text-muted mt-0.5 leading-tight">{p.desc}</div>
                </button>
              ))}
            </div>
          </div>

          <div className="card">
            <div className="font-bold mb-3 flex items-center gap-2">
              <span>🔧</span> Scan Modules
              <span className="text-xs text-muted font-normal ml-1">({selected.size} selected)</span>
            </div>
            <div className="space-y-5">
              {CATEGORY_ORDER.map(category => {
                const mods = ALL_MODULES.filter(m => m.category === category)
                if (mods.length === 0) return null
                return (
                  <div key={category}>
                    <p className="text-[10px] font-bold uppercase tracking-widest text-muted mb-2">{category}</p>
                    <div className="space-y-2">
                      {mods.map(m => {
                        const locked  = PLAN_ORDER.indexOf(m.plan) > planIdx
                        const checked = selected.has(m.id)
                        const disabled = locked || m.implemented === false
                        return (
                          <label key={m.id}
                            onClick={() => {
                              if (m.implemented === false) { toast.info('This module is still in development.'); return }
                              toggle(m.id, locked)
                            }}
                            className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-all
                              ${disabled ? 'opacity-40 cursor-not-allowed border-border' :
                                checked ? 'border-accent bg-accent/4' : 'border-border hover:border-border2'}`}>
                            <input type="checkbox" readOnly checked={checked && !disabled} disabled={disabled}
                              className="mt-0.5 accent-accent flex-shrink-0" />
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="text-sm font-semibold">{m.label}</span>
                                <span className={`badge text-[10px] ${SEV_CLASSES[m.sev]}`}>{m.sev}</span>
                                {locked && m.implemented !== false && <span className="text-[10px] text-muted border border-border rounded px-1">🔒 {m.plan}</span>}
                                {m.implemented === false && <span className="text-[10px] text-yellow border border-yellow/30 rounded px-1">🚧 Coming Soon</span>}
                              </div>
                              <div className="text-xs text-muted mt-0.5">{m.desc}</div>
                            </div>
                          </label>
                        )
                      })}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        {/* Sidebar */}
        <div className="space-y-4">
          <button type="submit" form="scan-form" disabled={loading}
            className="btn-primary w-full justify-center py-3 text-sm">
            {loading ? '⏳ Starting scan…' : '🚀 Launch Scan'}
          </button>

          <div className="card">
            <div className="font-bold mb-3 text-sm">📚 OWASP Coverage</div>
            {[['A01','Broken Access Control'],['A02','Cryptographic Failures'],['A03','Injection'],
              ['A05','Misconfiguration'],['A07','Auth Failures'],['A10','SSRF']].map(([code,name]) => (
              <div key={code} className="flex items-center gap-2 py-1.5 border-b border-border/40 last:border-0">
                <span className="badge badge-info text-[10px]">{code}</span>
                <span className="text-xs text-muted">{name}</span>
                <span className="ml-auto text-green text-xs">✓</span>
              </div>
            ))}
          </div>

          <div className="card text-xs text-muted space-y-1.5">
            <div className="font-bold text-sm text-text mb-2">⚖️ Legal Notice</div>
            <p>Only scan systems you own or have explicit written permission to test.</p>
            <p className="text-red">Unauthorised scanning may violate CFAA and equivalent laws in your jurisdiction.</p>
          </div>
        </div>
      </div>
    </div>
  )
}
