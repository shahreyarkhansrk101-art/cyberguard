'use client'
import { Suspense, useState } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import { useForm } from 'react-hook-form'
import { toast } from 'sonner'
import { authAPI } from '@/lib/api'
import Link from 'next/link'

function ResetPasswordForm() {
  const router = useRouter()
  const params = useSearchParams()
  const token  = params.get('token') || ''
  const [loading, setLoading] = useState(false)
  const [done, setDone] = useState(false)
  const { register, handleSubmit, watch, formState: { errors } } = useForm()
  const password = watch('password')

  const onSubmit = async (d: any) => {
    if (d.password !== d.confirm_password) {
      toast.error('Passwords do not match'); return
    }
    setLoading(true)
    try {
      await authAPI.resetPassword({ token, password: d.password, confirm_password: d.confirm_password })
      setDone(true)
      toast.success('Password reset successfully')
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || 'Reset link is invalid or has expired.')
    } finally {
      setLoading(false)
    }
  }

  if (!token) {
    return (
      <div className="card text-center max-w-sm">
        <div className="w-10 h-10 rounded-lg bg-red/10 border border-red/30 flex items-center justify-center mb-3"><svg xmlns='http://www.w3.org/2000/svg' width='18' height='18' viewBox='0 0 24 24' fill='none' stroke='currentColor' strokeWidth='2' strokeLinecap='round' strokeLinejoin='round' className='text-red'><path d='m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z'/><path d='M12 9v4'/><path d='M12 17h.01'/></svg></div>
        <h1 className="text-lg font-black mb-2">Invalid Link</h1>
        <p className="text-sm text-muted mb-4">This password reset link is missing a token. Please request a new one.</p>
        <Link href="/forgot-password" className="btn-primary w-full justify-center">Request New Link</Link>
      </div>
    )
  }

  return (
    <div className="w-full max-w-sm">
      <div className="card text-center">
        <div className="w-10 h-10 rounded-lg bg-accent/10 border border-accent/30 flex items-center justify-center mb-3"><svg xmlns='http://www.w3.org/2000/svg' width='18' height='18' viewBox='0 0 24 24' fill='none' stroke='currentColor' strokeWidth='2' strokeLinecap='round' strokeLinejoin='round' className='text-accent'><rect width='11' height='11' x='3' y='11' rx='2' ry='2'/><path d='M7 11V7a5 5 0 0 1 10 0v4'/></svg></div>
        <h1 className="text-lg font-black mb-2">Set a New Password</h1>
        {done ? (
          <>
            <p className="text-sm text-green mb-4">✅ Password reset successfully. You can now sign in.</p>
            <button onClick={() => router.push('/login')} className="btn-primary w-full justify-center">
              Go to Sign In →
            </button>
          </>
        ) : (
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4 text-left">
            <div>
              <label className="label">New Password</label>
              <input {...register('password', { required: true, minLength: 10 })}
                type="password" className="input" placeholder="Min 10 characters" autoFocus />
              {errors.password && <p className="text-red text-xs mt-1">At least 10 characters required</p>}
            </div>
            <div>
              <label className="label">Confirm Password</label>
              <input {...register('confirm_password', { required: true })}
                type="password" className="input" placeholder="Repeat password" />
            </div>
            <button type="submit" disabled={loading} className="btn-primary w-full justify-center">
              {loading ? 'Resetting…' : 'Reset Password'}
            </button>
            <Link href="/login" className="text-xs text-muted hover:text-accent block mt-2">← Back to sign in</Link>
          </form>
        )}
      </div>
    </div>
  )
}

export default function ResetPasswordPage() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-bg p-4">
      <Suspense fallback={<div className="text-muted text-sm">Loading…</div>}>
        <ResetPasswordForm />
      </Suspense>
    </div>
  )
}
