'use client'
import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { toast } from 'sonner'
import { useAuthStore } from '@/store/auth'
import { OAuthButtons } from '@/components/OAuthButtons'
import Link from 'next/link'
import {
  ShieldCheck, KeyRound, ScanLine, Bug, Radar, FileCheck2, Lock,
} from 'lucide-react'

const schema = z.object({
  username: z.string().min(1, 'Required'),
  password: z.string().min(1, 'Required'),
})

const CAPABILITIES = [
  { icon: ScanLine, label: 'OWASP Top 10 web application scanning' },
  { icon: Radar,    label: 'Network port & service reconnaissance' },
  { icon: Bug,      label: 'CVE correlation against live findings' },
  { icon: FileCheck2, label: 'PCI-DSS · ISO 27001 · SOC 2 reporting' },
]

export default function LoginPage() {
  const router   = useRouter()
  const { login } = useAuthStore()
  const [loading, setLoading] = useState(false)
  const [totpSession, setTotpSession] = useState<string | null>(null)
  const [totpCode, setTotpCode] = useState('')

  const { register, handleSubmit, formState: { errors } } = useForm({
    resolver: zodResolver(schema)
  })

  const onSubmit = async (d: any) => {
    setLoading(true)
    try {
      const result = await login(d.username, d.password)
      if (result.requires2fa) {
        setTotpSession(result.totp_session || '')
        toast.info('Enter your 2FA code to continue.')
      } else {
        toast.success('Signed in successfully')
        router.push('/dashboard')
      }
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || 'Invalid credentials')
    } finally {
      setLoading(false)
    }
  }

  const handleTotp = async () => {
    if (!totpSession) return
    setLoading(true)
    try {
      const { verify2fa } = useAuthStore.getState()
      await verify2fa(totpCode, totpSession)
      toast.success('Signed in successfully')
      router.push('/dashboard')
    } catch {
      toast.error('Invalid 2FA code')
    } finally {
      setLoading(false)
    }
  }

  if (totpSession) return (
    <div className="min-h-screen flex items-center justify-center bg-bg p-4 grid-texture">
      <div className="w-full max-w-sm">
        <div className="card text-center border-accent/20">
          <div className="w-12 h-12 rounded-lg bg-accent/10 border border-accent/30 flex items-center justify-center mx-auto mb-4">
            <Lock size={20} className="text-accent" strokeWidth={2} />
          </div>
          <h2 className="text-lg font-bold mb-1.5">Two-Factor Authentication</h2>
          <p className="text-muted text-sm mb-6">Enter the 6-digit code from your authenticator app.</p>
          <input
            className="input text-center text-2xl font-mono tracking-[8px] mb-4"
            placeholder="000000" maxLength={6} inputMode="numeric"
            value={totpCode} onChange={e => setTotpCode(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleTotp()}
            autoFocus
          />
          <button className="btn-primary w-full justify-center" onClick={handleTotp} disabled={loading}>
            {loading ? 'Verifying…' : 'Verify & sign in'}
          </button>
          <p className="text-[11px] text-muted mt-4 mono-label">
            GOOGLE AUTH · AUTHY · MS AUTHENTICATOR · BITWARDEN
          </p>
        </div>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen flex bg-bg">
      {/* Left — form */}
      <div className="flex-1 flex items-center justify-center p-8">
        <div className="w-full max-w-sm">
          <div className="flex items-center gap-2.5 mb-9">
            <div className="w-9 h-9 rounded-lg bg-bg border border-accent/30 flex items-center justify-center flex-shrink-0">
              <ShieldCheck size={18} className="text-accent" strokeWidth={2.25} />
            </div>
            <div>
              <div className="text-base font-bold tracking-tight leading-none brand-text">XSHEHR</div>
              <div className="text-[10px] text-muted mono-label mt-0.5">SECURE TODAY, PROTECT TOMORROW</div>
            </div>
          </div>
          <h1 className="text-xl font-bold mb-1">Sign in to your console</h1>
          <p className="text-muted text-sm mb-7">Authenticate to access scan results and asset inventory.</p>
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            <div>
              <label className="label">Username</label>
              <input {...register('username')} className="input" placeholder="your_username" autoComplete="username" autoFocus />
              {errors.username && <p className="text-red text-xs mt-1">{errors.username.message as string}</p>}
            </div>
            <div>
              <label className="label">Password</label>
              <input {...register('password')} type="password" className="input" placeholder="••••••••••" autoComplete="current-password" />
              {errors.password && <p className="text-red text-xs mt-1">{errors.password.message as string}</p>}
            </div>
            <div className="flex items-center justify-between text-xs">
              <label className="flex items-center gap-2 text-muted cursor-pointer">
                <input type="checkbox" className="accent-accent" /> Remember me
              </label>
              <Link href="/forgot-password" className="text-accent hover:underline">Forgot password?</Link>
            </div>
            <button type="submit" disabled={loading} className="btn-primary w-full justify-center py-2.5 text-sm">
              {loading ? 'Authenticating…' : 'Sign in'}
            </button>
          </form>
          <div className="mt-5">
            <OAuthButtons />
          </div>
          <p className="text-center text-sm text-muted mt-5">
            No account? <Link href="/register" className="text-accent hover:underline">Provision one — free</Link>
          </p>
        </div>
      </div>

      {/* Right — capability panel with scanline signature */}
      <div className="w-[26rem] bg-panel border-l border-border hidden lg:flex flex-col p-8 relative overflow-hidden">
        <div className="absolute inset-0 grid-texture opacity-60 pointer-events-none" />
        <div className="relative scanline">
          <div className="h-px w-full bg-border" />
        </div>
        <div className="relative flex-1 flex flex-col justify-center gap-8">
          <div>
            <div className="mono-label text-[11px] text-accent mb-2">SYSTEM STATUS</div>
            <div className="text-2xl font-bold leading-tight mb-2">Active vulnerability<br />intelligence console</div>
            <p className="text-sm text-muted leading-relaxed">
              DAST · network reconnaissance · CVE correlation · MITRE ATT&CK
              mapping, unified under one risk score per asset.
            </p>
          </div>
          <div className="space-y-2.5">
            {CAPABILITIES.map(({ icon: Icon, label }) => (
              <div key={label} className="flex items-center gap-3 px-3 py-2.5 bg-bg border border-border rounded-lg">
                <Icon size={15} className="text-accent flex-shrink-0" strokeWidth={2} />
                <span className="text-[12.5px] font-medium text-text/90">{label}</span>
              </div>
            ))}
          </div>
          <div className="flex items-center gap-2 text-[11px] text-muted mono-label">
            <KeyRound size={12} strokeWidth={2} />
            TLS 1.3 · RFC 6238 TOTP · ARGON2/BCRYPT
          </div>
        </div>
      </div>
    </div>
  )
}
