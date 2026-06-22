// src/store/auth.ts
import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import { authAPI } from '@/lib/api'

interface User {
  id: string; username: string; email: string; full_name: string
  role: string; plan: string; avatar_color: string
  avatar_url?: string | null; oauth_provider?: string | null; has_password?: boolean
  totp_enabled: boolean; email_verified: boolean
}

interface AuthState {
  user: User | null
  accessToken: string | null
  refreshToken: string | null
  isLoading: boolean
  login:   (username: string, password: string) => Promise<{ requires2fa: boolean; totp_session?: string }>
  verify2fa: (code: string, session: string) => Promise<void>
  setTokensFromOAuth: (accessToken: string, refreshToken: string) => Promise<void>
  logout:  () => void
  fetchMe: () => Promise<void>
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      user: null, accessToken: null, refreshToken: null, isLoading: false,

      login: async (username, password) => {
        set({ isLoading: true })
        try {
          const { data } = await authAPI.login({ username, password })
          if (data.requires_2fa) {
            set({ isLoading: false })
            return { requires2fa: true, totp_session: data.totp_session }
          }
          localStorage.setItem('cg_access_token',  data.access_token)
          localStorage.setItem('cg_refresh_token', data.refresh_token)
          set({ accessToken: data.access_token, refreshToken: data.refresh_token })
          await get().fetchMe()
          return { requires2fa: false }
        } finally {
          set({ isLoading: false })
        }
      },

      verify2fa: async (code, session) => {
        const { data } = await authAPI.verify2fa({ code, session_token: session })
        localStorage.setItem('cg_access_token',  data.access_token)
        localStorage.setItem('cg_refresh_token', data.refresh_token)
        set({ accessToken: data.access_token, refreshToken: data.refresh_token })
        await get().fetchMe()
      },

      setTokensFromOAuth: async (accessToken, refreshToken) => {
        localStorage.setItem('cg_access_token',  accessToken)
        localStorage.setItem('cg_refresh_token', refreshToken)
        set({ accessToken, refreshToken })
        await get().fetchMe()
      },

      logout: () => {
        localStorage.removeItem('cg_access_token')
        localStorage.removeItem('cg_refresh_token')
        set({ user: null, accessToken: null, refreshToken: null })
      },

      fetchMe: async () => {
        try {
          const { data } = await authAPI.me()
          set({ user: data })
        } catch {
          get().logout()
        }
      },
    }),
    { name: 'cg-auth', partialize: (s) => ({ accessToken: s.accessToken, refreshToken: s.refreshToken }) }
  )
)
