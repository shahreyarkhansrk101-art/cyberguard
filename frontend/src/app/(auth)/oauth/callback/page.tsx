'use client'
import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'
import { useAuthStore } from '@/store/auth'

export default function OAuthCallbackPage() {
  const router = useRouter()
  const { setTokensFromOAuth } = useAuthStore()
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const accessToken  = params.get('access_token')
    const refreshToken = params.get('refresh_token')
    const next         = params.get('next') || '/dashboard'
    const oauthError   = params.get('error')

    // Strip tokens/params from the visible URL and browser history
    // immediately — they've already been read into memory above, so
    // there's no reason for them to linger in history or be re-sendable
    // via back/forward navigation.
    window.history.replaceState({}, '', window.location.pathname)

    if (oauthError) {
      setError(oauthError)
      return
    }
    if (!accessToken || !refreshToken) {
      setError('No login information was returned. Please try again.')
      return
    }

    setTokensFromOAuth(accessToken, refreshToken)
      .then(() => router.replace(next))
      .catch(() => setError('Could not complete sign-in. Please try again.'))
  }, [])

  if (error) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-bg p-4">
        <div className="card max-w-sm w-full text-center space-y-4">
          <div className="text-4xl">⚠️</div>
          <div className="font-bold text-lg">Sign-in failed</div>
          <p className="text-sm text-muted">{error}</p>
          <a href="/login" className="btn-primary inline-block">Back to Login</a>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-bg">
      <div className="text-center space-y-3">
        <div className="w-10 h-10 mx-auto border-2 border-accent border-t-transparent rounded-full animate-spin" />
        <p className="text-sm text-muted">Completing sign-in…</p>
      </div>
    </div>
  )
}
