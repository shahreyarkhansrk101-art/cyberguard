'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { toast } from 'sonner'
import { authAPI } from '@/lib/api'
import { OAuthButtons } from '@/components/OAuthButtons'
import Link from 'next/link'
import { ShieldCheck, Check, Minus } from 'lucide-react'

const schema = z.object({
  username: z.string().min(3).max(30).regex(/^[a-zA-Z0-9_]+$/, 'Letters, numbers, underscores only'),
  email:    z.string().email(),
  full_name:z.string().optional(),
  password: z.string().min(10)
    .regex(/[A-Z]/, 'Needs uppercase')
    .regex(/[0-9]/, 'Needs digit')
    .regex(/[^A-Za-z0-9]/, 'Needs special character'),
  confirm_password: z.string(),
  plan: z.enum(['free','professional','expert']).default('free'),
}).refine(d => d.password === d.confirm_password, {
  message: 'Passwords do not match', path: ['confirm_password']
})

const PLANS = [
  { key: 'free',         label: 'Free',         price: '$0',     scans: '10/mo',  targets: '3' },
  { key: 'professional', label: 'Professional', price: '$1,000', scans: '500/mo', targets: '50' },
  { key: 'expert',       label: 'Expert',        price: '$3,000', scans: 'Unlimited', targets: 'Unlimited' },
]

// Module coverage matrix — mirrors how vuln-scanner vendors present plan
// tiers (plugin families / module availability), not feature-icon cards.
const MODULES = [
  { label: 'Security headers & SSL/TLS audit', free: true,  pro: true, exp: true },
  { label: 'Basic SQLi / XSS detection',        free: true,  pro: true, exp: true },
  { label: 'Full OWASP Top 10 coverage',        free: false, pro: true, exp: true },
  { label: 'Network port & service scanning',   free: false, pro: true, exp: true },
  { label: 'CVE correlation (NVD)',             free: false, pro: true, exp: true },
  { label: 'API testing (REST / GraphQL)',      free: false, pro: true, exp: true },
  { label: 'AI-assisted remediation',           free: false, pro: false, exp: true },
  { label: 'Continuous / scheduled scanning',   free: false, pro: false, exp: true },
  { label: 'Compliance reports (PCI/ISO/SOC2)', free: false, pro: false, exp: true },
]

function Cell({ on }: { on: boolean }) {
  return on
    ? <Check size={14} className="text-green mx-auto" strokeWidth={2.5} />
    : <Minus size={14} className="text-muted2/50 mx-auto" strokeWidth={2} />
}

export default function RegisterPage() {
  const router = useRouter()
  const [loading, setLoading] = useState(false)
  const { register, handleSubmit, watch, setValue, formState: { errors } } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema), defaultValues: { plan: 'free' }
  })
  const selectedPlan = watch('plan')

  const onSubmit = async (d: any) => {
    setLoading(true)
    try {
      await authAPI.register(d)
      toast.success('Account created. Check your email to verify, then sign in.')
      router.push('/login')
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || 'Registration failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-bg p-4 grid-texture">
      <div className="w-full max-w-3xl">
        <div className="flex items-center gap-2.5 mb-6 justify-center">
          <div className="w-9 h-9 rounded-lg bg-bg border border-accent/30 flex items-center justify-center">
            <ShieldCheck size={18} className="text-accent" strokeWidth={2.25} />
          </div>
          <div className="text-left">
            <div className="text-base font-bold tracking-tight leading-none brand-text">XSHEHR</div>
            <div className="text-[10px] text-muted mono-label mt-0.5">PROVISION NEW ACCOUNT</div>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-[1fr_1.15fr] gap-5">
          {/* Form */}
          <div className="card">
            <h1 className="text-lg font-bold mb-1">Create your account</h1>
            <p className="text-muted text-sm mb-5">No credit card required for the Free tier.</p>
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">Username *</label>
                  <input {...register('username')} className="input" placeholder="jane_smith" />
                  {errors.username && <p className="text-red text-xs mt-1">{errors.username.message as string}</p>}
                </div>
                <div>
                  <label className="label">Full name</label>
                  <input {...register('full_name')} className="input" placeholder="Jane Smith" />
                </div>
              </div>
              <div>
                <label className="label">Email *</label>
                <input {...register('email')} type="email" className="input" placeholder="jane@company.com" />
                {errors.email && <p className="text-red text-xs mt-1">{errors.email.message as string}</p>}
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">Password *</label>
                  <input {...register('password')} type="password" className="input" placeholder="Min 10 chars" />
                  {errors.password && <p className="text-red text-xs mt-1">{errors.password.message as string}</p>}
                </div>
                <div>
                  <label className="label">Confirm *</label>
                  <input {...register('confirm_password')} type="password" className="input" placeholder="Repeat" />
                  {errors.confirm_password && <p className="text-red text-xs mt-1">{errors.confirm_password.message as string}</p>}
                </div>
              </div>

              <div>
                <label className="label">Plan</label>
                <div className="grid grid-cols-3 gap-2">
                  {PLANS.map(p => (
                    <button key={p.key} type="button"
                      onClick={() => setValue('plan', p.key as any)}
                      className={`p-2.5 rounded-lg border text-left transition-all ${
                        selectedPlan === p.key
                          ? 'border-accent bg-accent/5'
                          : 'border-border bg-bg hover:border-border2'
                      }`}>
                      <div className="text-[11px] font-bold text-muted mono-label">{p.label.toUpperCase()}</div>
                      <div className={`text-sm font-black font-mono ${selectedPlan === p.key ? 'text-accent' : 'text-text'}`}>{p.price}</div>
                    </button>
                  ))}
                </div>
              </div>

              <button type="submit" disabled={loading} className="btn-primary w-full justify-center py-2.5">
                {loading ? 'Provisioning account…' : 'Create account'}
              </button>
            </form>
            <div className="mt-5">
              <OAuthButtons label="Or sign up with" />
            </div>
            <p className="text-center text-sm text-muted mt-4">
              Already registered? <Link href="/login" className="text-accent hover:underline">Sign in</Link>
            </p>
          </div>

          {/* Module coverage matrix */}
          <div className="card !p-0 overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-border">
              <div className="text-[11px] font-bold mono-label text-muted">MODULE COVERAGE BY PLAN</div>
            </div>
            <table className="w-full text-xs flex-1">
              <thead>
                <tr className="border-b border-border bg-panel2">
                  <th className="text-left font-medium text-muted px-4 py-2 w-1/2">Module</th>
                  {PLANS.map(p => (
                    <th key={p.key} className={`text-center font-bold py-2 px-1 mono-label ${selectedPlan === p.key ? 'text-accent' : 'text-muted'}`}>
                      {p.label.slice(0,4).toUpperCase()}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {MODULES.map((m, i) => (
                  <tr key={m.label} className={i % 2 === 0 ? '' : 'bg-panel2/40'}>
                    <td className="px-4 py-2 text-text/85">{m.label}</td>
                    <td className="text-center"><Cell on={m.free} /></td>
                    <td className="text-center"><Cell on={m.pro} /></td>
                    <td className="text-center"><Cell on={m.exp} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="px-4 py-3 border-t border-border bg-panel2/60 text-[11px] text-muted">
              Scans/mo: {PLANS.find(p => p.key === selectedPlan)?.scans} · Targets: {PLANS.find(p => p.key === selectedPlan)?.targets}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
