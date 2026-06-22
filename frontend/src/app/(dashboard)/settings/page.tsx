'use client'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { toast } from 'sonner'
import { authAPI, api } from '@/lib/api'
import { useAuthStore } from '@/store/auth'

const TABS = [
  { id:'profile',      label:'👤 Profile' },
  { id:'security',     label:'Password' },
  { id:'2fa',          label:'Two-Factor Auth' },
  { id:'api',          label:'⚡ API Keys' },
  { id:'integrations', label:'Integrations' },
]

export default function SettingsPage() {
  const [tab, setTab]   = useState('profile')
  const { user, fetchMe } = useAuthStore()
  const qc = useQueryClient()

  /* ── Profile ── */
  const { register: rp, handleSubmit: hsp } = useForm<{ email: string; full_name: string; avatar_color: string }>({
    values: { email: user?.email || '', full_name: user?.full_name || '', avatar_color: user?.avatar_color || '#00d4ff' }
  })
  const saveProfile = useMutation({
    mutationFn: (d: any) => api.patch('/auth/me', d),
    onSuccess: () => { toast.success('Profile updated'); fetchMe() },
    onError:   () => toast.error('Update failed'),
  })

  /* ── Password ── */
  const { register: rch, handleSubmit: hsch, reset: resetPw } = useForm()
  const changePw = useMutation({
    mutationFn: (d: any) => authAPI.changePassword(d),
    onSuccess: () => { toast.success('Password changed'); resetPw() },
    onError: (e: any) => toast.error(e?.response?.data?.detail || 'Failed'),
  })

  /* ── 2FA ── */
  const [totpCode, setTotpCode] = useState('')
  const [disablePw, setDisablePw] = useState('')
  const { data: setup2faData, mutate: startSetup, isPending: setupPending } = useMutation({
    mutationFn: () => authAPI.setup2fa().then(r => r.data),
  })
  const enable2fa = useMutation({
    mutationFn: () => authAPI.enable2fa(totpCode),
    onSuccess: () => { toast.success('2FA enabled! Save your backup codes.'); fetchMe(); setTotpCode('') },
    onError: (e: any) => toast.error(e?.response?.data?.detail || 'Invalid code'),
  })
  const disable2fa = useMutation({
    mutationFn: () => authAPI.disable2fa(disablePw),
    onSuccess: () => { toast.success('2FA disabled'); fetchMe(); setDisablePw('') },
    onError: (e: any) => toast.error(e?.response?.data?.detail || 'Incorrect password'),
  })

  /* ── API Keys ── */
  const { data: apiKeys, refetch: refetchKeys } = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => api.get('/auth/api-keys').then(r => r.data),
  })
  const { register: rak, handleSubmit: hsak, reset: resetKey } = useForm()
  const createKey = useMutation({
    mutationFn: (d: any) => api.post('/auth/api-keys', d),
    onSuccess: (res) => {
      toast.success(`Key created. Copy it now — shown once only:\n${res.data.raw_key}`, { duration: 15000 })
      refetchKeys(); resetKey()
    },
    onError: () => toast.error('Failed to create key'),
  })
  const revokeKey = useMutation({
    mutationFn: (id: string) => api.delete(`/auth/api-keys/${id}`),
    onSuccess: () => { toast.success('Key revoked'); refetchKeys() },
  })

  /* ── Integrations ── */
  const { register: rint, handleSubmit: hsint } = useForm()
  const saveIntegration = useMutation({
    mutationFn: (d: any) => api.post('/integrations', d),
    onSuccess: () => toast.success('Integration saved'),
    onError: () => toast.error('Failed to save integration'),
  })

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-black">Settings</h1>

      <div className="flex gap-5">
        {/* Tab sidebar */}
        <div className="w-44 flex-shrink-0">
          <div className="card p-2 space-y-0.5">
            {TABS.map(t => (
              <button key={t.id} onClick={() => setTab(t.id)}
                className={`w-full text-left px-3 py-2 rounded-lg text-sm font-medium transition-all
                  ${tab === t.id ? 'bg-accent/10 text-accent' : 'text-muted hover:bg-white/4 hover:text-text'}`}>
                {t.label}
              </button>
            ))}
          </div>
        </div>

        {/* Content */}
        <div className="flex-1 min-w-0 space-y-4">

          {/* ── Profile ── */}
          {tab === 'profile' && (
            <div className="card space-y-4">
              <div className="font-bold text-base">Profile Information</div>
              <form onSubmit={hsp(d => saveProfile.mutate(d))} className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="label">Username</label>
                    <input value={user?.username || ''} disabled className="input opacity-50" />
                  </div>
                  <div>
                    <label className="label">Full Name</label>
                    <input {...rp('full_name')} className="input" placeholder="Jane Smith" />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="label">Email</label>
                    <input {...rp('email')} type="email" className="input" />
                  </div>
                  <div>
                    <label className="label">Avatar Colour</label>
                    <input {...rp('avatar_color')} type="color" className="input h-10 p-1 cursor-pointer" />
                  </div>
                </div>
                <div className="flex gap-3 flex-wrap text-xs text-muted">
                  <span className="badge badge-info">Plan: {user?.plan?.toUpperCase()}</span>
                  <span className="badge badge-info">Role: {user?.role?.toUpperCase()}</span>
                  <span className="badge badge-info">2FA: {user?.totp_enabled ? '✓ Enabled' : 'Disabled'}</span>
                </div>
                <button type="submit" disabled={saveProfile.isPending} className="btn-primary">
                  {saveProfile.isPending ? 'Saving…' : 'Save Profile'}
                </button>
              </form>
            </div>
          )}

          {/* ── Password ── */}
          {tab === 'security' && (
            <div className="card space-y-4">
              <div className="font-bold text-base">
                {user?.has_password === false ? 'Set a Password' : 'Change Password'}
              </div>
              {user?.has_password === false ? (
                <div className="p-3 rounded-lg bg-accent/5 border border-accent/20 text-xs text-muted">
                  🔗 Your account uses {user?.oauth_provider ? user.oauth_provider.charAt(0).toUpperCase() + user.oauth_provider.slice(1) : 'social'} sign-in and has no password yet.
                  Set one below to also be able to sign in with a username and password.
                </div>
              ) : (
                <div className="p-3 rounded-lg bg-accent/5 border border-accent/20 text-xs text-muted">
                  🔒 Password is hashed with bcrypt (12 rounds). Requirements: ≥10 chars · uppercase · digit · special character.
                </div>
              )}
              <form onSubmit={hsch(d => changePw.mutate(d))} className="space-y-4">
                {user?.has_password !== false && (
                  <div>
                    <label className="label">Current Password</label>
                    <input {...rch('current_password')} type="password" className="input" required autoComplete="current-password" />
                  </div>
                )}
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="label">New Password</label>
                    <input {...rch('new_password')} type="password" className="input" required autoComplete="new-password" />
                  </div>
                  <div>
                    <label className="label">Confirm New</label>
                    <input {...rch('confirm_new')} type="password" className="input" required autoComplete="new-password" />
                  </div>
                </div>
                <button type="submit" disabled={changePw.isPending} className="btn-primary">
                  {changePw.isPending ? 'Saving…' : user?.has_password === false ? 'Set Password' : 'Change Password'}
                </button>
              </form>
            </div>
          )}

          {/* ── 2FA ── */}
          {tab === '2fa' && (
            <div className="card space-y-5">
              <div className="flex items-center justify-between">
                <div className="font-bold text-base">Two-Factor Authentication</div>
                <span className={`badge ${user?.totp_enabled ? 'badge-low' : 'badge-info'}`}>
                  {user?.totp_enabled ? '✓ Enabled' : 'Disabled'}
                </span>
              </div>

              {!user?.totp_enabled ? (
                <div className="space-y-5">
                  <div className="p-4 bg-accent/5 border border-accent/20 rounded-lg text-sm text-muted space-y-2">
                    <p className="font-semibold text-text">How TOTP 2FA works:</p>
                    <p>1. Install an authenticator app (Google Authenticator, Authy, Bitwarden, 1Password)</p>
                    <p>2. Click "Generate Setup Code" below</p>
                    <p>3. Scan the QR code with your app</p>
                    <p>4. Enter the 6-digit code shown in your app to confirm and enable</p>
                  </div>

                  {!setup2faData ? (
                    <button onClick={() => startSetup()} disabled={setupPending} className="btn-primary">
                      {setupPending ? 'Generating…' : 'Generate Setup Code'}
                    </button>
                  ) : (
                    <div className="space-y-4">
                      <div className="grid grid-cols-2 gap-5">
                        <div>
                          <label className="label">Scan with your authenticator app</label>
                          <img src={setup2faData.qr_url} alt="TOTP QR — scan with Google Authenticator, Authy, or similar"
                            className="w-56 h-56 bg-white p-3 rounded-lg" />
                          <p className="text-xs text-muted mt-2">Account name in app: <strong>XSHEHR / {user?.username}</strong></p>
                        </div>
                        <div>
                          <label className="label">Backup codes (save these securely)</label>
                          <div className="grid grid-cols-2 gap-1.5">
                            {setup2faData.backup_codes?.map((c: string) => (
                              <div key={c} className="font-mono text-xs bg-bg border border-border rounded px-2 py-1 text-center text-muted">{c}</div>
                            ))}
                          </div>
                          <p className="text-xs text-muted mt-2">Each code works once, if you lose access to your authenticator app.</p>
                        </div>
                      </div>
                      <div>
                        <label className="label">Step 4 — Enter 6-digit code to confirm</label>
                        <div className="flex gap-3">
                          <input value={totpCode} onChange={e => setTotpCode(e.target.value)}
                            className="input font-mono text-xl tracking-[6px] text-center w-44"
                            placeholder="000000" maxLength={6} inputMode="numeric" autoFocus />
                          <button onClick={() => enable2fa.mutate()} disabled={enable2fa.isPending || totpCode.length !== 6}
                            className="btn-primary">
                            {enable2fa.isPending ? 'Enabling…' : 'Enable 2FA'}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  <div className="pt-2 border-t border-border text-xs text-muted">
                    <p className="font-semibold text-text mb-1">Supported authenticator apps:</p>
                    <p>Google Authenticator (iOS/Android) · Authy (iOS/Android/Desktop) · Microsoft Authenticator · 1Password · Bitwarden · Aegis (Android, open-source)</p>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="p-3 bg-green/5 border border-green/20 rounded-lg text-sm text-green">
                    Your account is protected with TOTP two-factor authentication.
                  </div>
                  <div>
                    <label className="label">Disable 2FA (enter your password to confirm)</label>
                    <div className="flex gap-3">
                      <input type="password" value={disablePw} onChange={e => setDisablePw(e.target.value)}
                        className="input w-60" placeholder="Current password" autoComplete="current-password" />
                      <button onClick={() => disable2fa.mutate()} disabled={disable2fa.isPending || !disablePw}
                        className="btn-danger">
                        {disable2fa.isPending ? 'Disabling…' : 'Disable 2FA'}
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ── API Keys ── */}
          {tab === 'api' && (
            <div className="card space-y-4">
              <div className="font-bold text-base">API Keys</div>
              <div className="p-3 bg-yellow/5 border border-yellow/20 rounded-lg text-xs text-yellow">
                API keys are shown only once at creation. Store them in a password manager or secrets vault.
              </div>
              <form onSubmit={hsak(d => createKey.mutate(d))} className="flex gap-3">
                <input {...rak('label')} className="input flex-1" placeholder="Key label (e.g. CI/CD Pipeline)" required />
                <button type="submit" disabled={createKey.isPending} className="btn-primary flex-shrink-0">
                  {createKey.isPending ? 'Generating…' : '＋ Generate Key'}
                </button>
              </form>
              {Array.isArray(apiKeys) && apiKeys.length > 0 ? (
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-border">
                      {['Label','Prefix','Last Used','Created','Status',''].map(h => (
                        <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted pb-2 px-2">{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {apiKeys.map((k: any) => (
                      <tr key={k.id} className="border-b border-border/40">
                        <td className="px-2 py-2.5 font-semibold">{k.label || 'Unnamed'}</td>
                        <td className="px-2 py-2.5 font-mono text-xs text-accent">{k.key_prefix}…</td>
                        <td className="px-2 py-2.5 text-xs text-muted">{k.last_used?.slice(0,10) || 'Never'}</td>
                        <td className="px-2 py-2.5 text-xs text-muted">{k.created_at?.slice(0,10)}</td>
                        <td className="px-2 py-2.5">
                          <span className={`badge text-[10px] ${k.is_active ? 'badge-low' : 'badge-info'}`}>
                            {k.is_active ? 'Active' : 'Revoked'}
                          </span>
                        </td>
                        <td className="px-2 py-2.5">
                          {k.is_active && (
                            <button onClick={() => { if(confirm('Revoke this key?')) revokeKey.mutate(k.id) }}
                              className="btn-danger btn-sm">Revoke</button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="text-center py-8 text-muted text-sm">No API keys yet.</div>
              )}

              <div className="pt-3 border-t border-border text-xs text-muted space-y-1">
                <p className="font-semibold text-text">API Key usage:</p>
                <p>Add to request header: <code className="font-mono text-accent">Authorization: Bearer cg_live_…</code></p>
                <p>Base URL: <code className="font-mono text-accent">{process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/api/v1/</code></p>
                <p>Docs: <a href="/api/docs" target="_blank" className="text-accent hover:underline">/api/docs</a></p>
              </div>
            </div>
          )}

          {/* ── Integrations ── */}
          {tab === 'integrations' && (
            <div className="space-y-4">
              {[
                { key:'slack',  icon:'💬', name:'Slack',           desc:'Receive scan alerts in your Slack workspace.',
                  fields: [{ name:'config.webhook_url', label:'Webhook URL', placeholder:'https://hooks.slack.com/services/...' }] },
                { key:'jira',   icon:'🎫', name:'Jira',            desc:'Auto-create tickets for critical vulnerabilities.',
                  fields: [
                    { name:'config.url',     label:'Jira URL',     placeholder:'https://company.atlassian.net' },
                    { name:'config.user',    label:'Jira Email',   placeholder:'you@company.com' },
                    { name:'config.token',   label:'API Token',    placeholder:'From id.atlassian.com/manage-profile/security/api-tokens' },
                    { name:'config.project', label:'Project Key',  placeholder:'SEC' },
                  ]},
                { key:'teams',  icon:'🪟', name:'Microsoft Teams', desc:'Send scan alerts to a Teams channel.',
                  fields: [{ name:'config.webhook_url', label:'Webhook URL', placeholder:'https://outlook.office.com/webhook/...' }] },
                { key:'github', icon:'🐙', name:'GitHub',          desc:'Trigger scans from GitHub Actions CI/CD.',
                  fields: [
                    { name:'config.token',   label:'Personal Access Token', placeholder:'ghp_...' },
                    { name:'config.repo',    label:'Repository',            placeholder:'owner/repo' },
                  ]},
              ].map(intg => (
                <div key={intg.key} className="card">
                  <div className="flex items-center gap-3 mb-4">
                    <span className="text-2xl">{intg.icon}</span>
                    <div>
                      <div className="font-bold">{intg.name}</div>
                      <div className="text-xs text-muted">{intg.desc}</div>
                    </div>
                  </div>
                  <form onSubmit={hsint(d => saveIntegration.mutate({ itype: intg.key, name: intg.name, ...d }))}
                    className="space-y-3">
                    {intg.fields.map(f => (
                      <div key={f.name}>
                        <label className="label">{f.label}</label>
                        <input {...rint(f.name as any)} className="input" placeholder={f.placeholder} />
                      </div>
                    ))}
                    <button type="submit" className="btn-primary btn-sm">Save {intg.name}</button>
                  </form>
                </div>
              ))}
            </div>
          )}

        </div>
      </div>
    </div>
  )
}
