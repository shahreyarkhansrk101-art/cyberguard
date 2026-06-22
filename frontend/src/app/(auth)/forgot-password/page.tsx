'use client'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { toast } from 'sonner'
import { authAPI } from '@/lib/api'
import Link from 'next/link'
import { ShieldCheck, Mail, ArrowLeft } from 'lucide-react'

export default function ForgotPasswordPage() {
  const [sent, setSent] = useState(false)
  const [loading, setLoading] = useState(false)
  const { register, handleSubmit } = useForm()

  const onSubmit = async (d: any) => {
    setLoading(true)
    try {
      await authAPI.forgotPassword(d.email)
      setSent(true)
    } catch {
      setSent(true) // always show same message (prevent email enumeration)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-bg p-4 grid-texture">
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-2.5 mb-7 justify-center">
          <div className="w-9 h-9 rounded-lg bg-bg border border-accent/30 flex items-center justify-center">
            <ShieldCheck size={18} className="text-accent" strokeWidth={2.25} />
          </div>
          <div>
            <div className="text-base font-bold tracking-tight leading-none brand-text">XSHEHR</div>
            <div className="text-[10px] text-muted mono-label mt-0.5">ACCOUNT RECOVERY</div>
          </div>
        </div>

        <div className="card">
          {sent ? (
            <div className="text-center py-2">
              <div className="w-12 h-12 rounded-lg bg-green/10 border border-green/30 flex items-center justify-center mx-auto mb-4">
                <Mail size={20} className="text-green" strokeWidth={2} />
              </div>
              <h2 className="text-base font-bold mb-2">Reset link sent</h2>
              <p className="text-sm text-muted mb-1">If that email is registered, a reset link has been sent.</p>
              <p className="text-sm text-muted mb-6">Check your inbox and spam folder. The link expires in <strong className="text-text">1 hour</strong>.</p>
              <Link href="/login" className="btn-outline w-full justify-center">
                <ArrowLeft size={14} strokeWidth={2} /> Back to sign in
              </Link>
            </div>
          ) : (
            <>
              <h1 className="text-lg font-bold mb-1">Reset your password</h1>
              <p className="text-sm text-muted mb-6">Enter your registered email address. We'll send a secure one-time link valid for 1 hour.</p>
              <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
                <div>
                  <label className="label">Email address</label>
                  <input
                    {...register('email')}
                    type="email"
                    className="input"
                    placeholder="you@company.com"
                    required
                    autoFocus
                  />
                </div>
                <button type="submit" disabled={loading} className="btn-primary w-full justify-center py-2.5">
                  {loading ? 'Sending link…' : 'Send reset link'}
                </button>
              </form>
              <Link href="/login" className="flex items-center justify-center gap-1.5 text-sm text-muted hover:text-accent mt-5 transition-colors">
                <ArrowLeft size={13} strokeWidth={2} /> Back to sign in
              </Link>
            </>
          )}
        </div>

        <p className="text-center text-[11px] text-muted mt-5 mono-label">
          NEED HELP? CONTACT YOUR ORG ADMIN
        </p>
      </div>
    </div>
  )
}
