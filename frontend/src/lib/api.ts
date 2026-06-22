// src/lib/api.ts — Axios API client with JWT interceptors
import axios, { AxiosInstance } from 'axios'

const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'

export const api: AxiosInstance = axios.create({
  baseURL: `${API_URL}/api/v1`,
  headers: { 'Content-Type': 'application/json' },
  timeout: 30000,
})

// Attach token to every request
api.interceptors.request.use((config) => {
  if (typeof window !== 'undefined') {
    const token = localStorage.getItem('cg_access_token')
    if (token) config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Refresh tokens are now rotated server-side (the old one is rejected the
// moment a new one is issued). If multiple requests 401 at the same
// moment, only the first refresh attempt may use the current token —
// every other concurrent caller must wait for that same attempt and
// reuse its result, rather than each independently spending the
// (single-use) refresh token and having all but one rejected.
let refreshInFlight: Promise<string> | null = null

async function performRefresh(): Promise<string> {
  const refresh = localStorage.getItem('cg_refresh_token')
  if (!refresh) throw new Error('No refresh token')
  const { data } = await axios.post(`${API_URL}/api/v1/auth/refresh`, { refresh_token: refresh })
  localStorage.setItem('cg_access_token',  data.access_token)
  localStorage.setItem('cg_refresh_token', data.refresh_token)
  return data.access_token
}

// Auto-refresh on 401
api.interceptors.response.use(
  (res) => res,
  async (err) => {
    const original = err.config
    if (err.response?.status === 401 && !original._retry) {
      original._retry = true
      try {
        if (!refreshInFlight) {
          refreshInFlight = performRefresh().finally(() => { refreshInFlight = null })
        }
        const newAccessToken = await refreshInFlight
        original.headers.Authorization = `Bearer ${newAccessToken}`
        return api(original)
      } catch {
        localStorage.removeItem('cg_access_token')
        localStorage.removeItem('cg_refresh_token')
        window.location.href = '/login'
      }
    }
    return Promise.reject(err)
  }
)

// ── API methods ───────────────────────────────────────────────────────────────
export const authAPI = {
  login:          (d: any)  => api.post('/auth/login', d),
  register:       (d: any)  => api.post('/auth/register', d),
  verify2fa:      (d: any)  => api.post('/auth/login/2fa', d),
  me:             ()        => api.get('/auth/me'),
  forgotPassword: (email: string) => api.post('/auth/forgot-password', { email }),
  resetPassword:  (d: any)  => api.post('/auth/reset-password', d),
  changePassword: (d: any)  => api.post('/auth/change-password', d),
  setup2fa:       ()        => api.post('/auth/2fa/setup'),
  enable2fa:      (code: string) => api.post('/auth/2fa/enable', { totp_code: code }),
  disable2fa:     (pw: string)   => api.post('/auth/2fa/disable', { password: pw }),
  refresh:        (token: string) => api.post('/auth/refresh', { refresh_token: token }),
  oauthProviders: ()        => api.get('/auth/oauth/providers'),
}

// OAuth login is a full browser redirect (not an axios call — the browser
// itself must navigate to Google/Facebook), so this just builds the URL
// rather than making a request.
export function oauthLoginUrl(provider: 'google' | 'facebook'): string {
  return `${API_URL}/api/v1/auth/oauth/${provider}/login`
}

export const scansAPI = {
  list:     (p?: any) => api.get('/scans', { params: p }),
  get:      (id: string) => api.get(`/scans/${id}`),
  create:   (d: any) => api.post('/scans', d),
  cancel:   (id: string) => api.post(`/scans/${id}/cancel`),
  delete:   (id: string) => api.delete(`/scans/${id}`),
  schedule: (d: any) => api.post('/scans/schedule', d),
}

export const assetsAPI = {
  list:       (p?: any) => api.get('/assets', { params: p }),
  create:     (d: any)  => api.post('/assets', d),
  delete:     (id: string) => api.delete(`/assets/${id}`),
  bulkImport: (d: any)  => api.post('/assets/bulk-import', d),
}

export const vulnsAPI = {
  list:       (p?: any)     => api.get('/vulnerabilities', { params: p }),
  update:     (id: string, d: any) => api.patch(`/vulnerabilities/${id}`, d),
  createJira: (id: string)  => api.post(`/vulnerabilities/${id}/create-jira`),
}

export const reportsAPI = {
  // Browser-native navigation (a plain <a href> or window.open) never sends
  // the Authorization header — only requests made through this axios
  // instance do, via the interceptor above. The download endpoint requires
  // a Bearer token, so it must be fetched as a blob through axios and saved
  // client-side, not linked to directly.
  downloadPDF: async (scanId: string, filename?: string) => {
    const res = await api.get(`/reports/${scanId}/download`, { responseType: 'blob' })
    const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }))
    const a = document.createElement('a')
    a.href = url
    a.download = filename || `cyberguard-report-${scanId}.pdf`
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  },
  getJSON: (scanId: string) => api.get(`/reports/${scanId}/json`),
  downloadCSV: async (scanId: string, filename?: string) => {
    const res = await api.get(`/reports/${scanId}/csv`, { responseType: 'blob' })
    const url = window.URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = filename || `cyberguard-report-${scanId}.csv`
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  },
}

export const statsAPI = {
  overview: () => api.get('/stats/overview'),
}

export const intelAPI = {
  shodanStatus: () => api.get('/intel/shodan/status'),
  shodanHost:   (ip: string) => api.get(`/intel/shodan/host/${ip}`),
  shodanSearch: (params: any) => api.get('/intel/shodan/search', { params }),
  subdomains:   (domain: string, wordlist?: string[]) =>
    api.post('/intel/subdomains', { domain, wordlist }),
}
