'use client'
import { useQuery, useMutation } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useAuthStore } from '@/store/auth'
import { toast } from 'sonner'
import Link from 'next/link'

const PLANS = [
  {
    key: 'free', name: 'Free', price: '$0', period: 'forever',
    color: '#64748b', scans: '10/month', targets: '3',
    features: ['Security headers audit','SSL/TLS check','Basic SQL injection','Basic XSS','Community support'],
    cta: 'Current Plan',
  },
  {
    key: 'professional', name: 'Professional', price: '$1,000', period: '/month',
    color: '#00d4ff', scans: '500/month', targets: '50', popular: false,
    features: ['Everything in Free','Full OWASP Top 10','Network port scanning','CVE matching',
               'API & GraphQL testing','PDF reports','Slack / Jira / Teams','10 team members','Priority support'],
    cta: 'Upgrade to Professional',
  },
  {
    key: 'expert', name: 'Expert', price: '$3,000', period: '/month',
    color: '#f59e0b', scans: 'Unlimited', targets: 'Unlimited', popular: true,
    features: ['Everything in Professional','AI vulnerability analysis','MITRE ATT&CK mapping',
               'Business logic testing','Continuous monitoring','CI/CD integration (GitHub/GitLab)',
               'Cloud asset scanning (AWS/Azure/GCP)','Custom scan rules','Compliance reports (PCI/ISO/NIST)',
               'Unlimited team members','Dedicated Slack support','SLA guarantee'],
    cta: 'Upgrade to Expert',
  },
]

const COMPARE = [
  ['Scans per month',          ['10','500','Unlimited']],
  ['Targets',                  ['3','50','Unlimited']],
  ['Team members',             ['1','10','Unlimited']],
  ['Security headers (12pt)',  ['✓','✓','✓']],
  ['SSL / TLS inspection',     ['✓','✓','✓']],
  ['SQL Injection',            ['Basic','Full','Full']],
  ['XSS Detection',            ['Basic','Full','Full']],
  ['CSRF / SSRF / XXE',        ['—','✓','✓']],
  ['Network port scanning',    ['—','✓','✓']],
  ['CVE matching (NVD)',       ['—','✓','✓']],
  ['Directory enumeration',    ['—','✓','✓']],
  ['API / GraphQL testing',    ['—','✓','✓']],
  ['AI vulnerability analysis',['—','—','✓']],
  ['MITRE ATT&CK mapping',    ['—','—','✓']],
  ['Continuous monitoring',    ['—','—','✓']],
  ['CI/CD integration',        ['—','—','✓']],
  ['Cloud asset scanning',     ['—','—','✓']],
  ['Custom scan rules',        ['—','—','✓']],
  ['PDF reports',              ['—','✓','✓']],
  ['Compliance reports',       ['—','—','✓']],
  ['API access',               ['—','✓','✓']],
  ['Support',                  ['Community','Priority email','Dedicated Slack']],
]

export default function BillingPage() {
  const { user } = useAuthStore()
  const currentPlan = user?.plan || 'free'

  const { data: payments } = useQuery({
    queryKey: ['payments'],
    queryFn: () => api.get('/billing/payments').then(r => r.data).catch(() => []),
  })

  const checkout = useMutation({
    mutationFn: (plan: string) => api.post('/billing/checkout', {
      plan,
      success_url: `${window.location.origin}/billing?success=1`,
      cancel_url:  `${window.location.origin}/billing`,
    }),
    onSuccess: (res) => {
      if (res.data.url) window.location.href = res.data.url
      else toast.info(res.data.message || 'Plan updated (demo mode)')
    },
    onError: (e: any) => toast.error(e?.response?.data?.detail || 'Checkout failed'),
  })

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-xl font-black">Billing & Plans</h1>
        <p className="text-sm text-muted mt-1">
          Current plan: <span className="font-bold text-accent">{currentPlan.charAt(0).toUpperCase()+currentPlan.slice(1)}</span>
        </p>
      </div>

      {/* Plan cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {PLANS.map(p => {
          const isCurrent = currentPlan === p.key
          return (
            <div key={p.key} className={`card relative flex flex-col ${p.popular ? 'border-yellow/40' : ''}`}
              style={{ borderTopWidth: 2, borderTopColor: p.color }}>
              {p.popular && (
                <div className="absolute -top-3 left-1/2 -translate-x-1/2 bg-yellow text-bg text-[10px] font-black px-3 py-0.5 rounded-full">
                  MOST POPULAR
                </div>
              )}
              <div className="mb-4">
                <div className="font-black text-base mb-1" style={{ color: p.color }}>{p.name}</div>
                <div className="flex items-baseline gap-1">
                  <span className="text-3xl font-black">{p.price}</span>
                  <span className="text-sm text-muted">{p.period}</span>
                </div>
                <div className="text-xs text-muted mt-1">{p.scans} · {p.targets} targets</div>
              </div>
              <ul className="flex-1 space-y-2 mb-5">
                {p.features.map(f => (
                  <li key={f} className="flex items-start gap-2 text-xs">
                    <span style={{ color: p.color }} className="mt-0.5 flex-shrink-0">✓</span>
                    <span className="text-muted">{f}</span>
                  </li>
                ))}
              </ul>
              {isCurrent ? (
                <div className="btn btn-outline w-full justify-center opacity-50 cursor-not-allowed">Current Plan</div>
              ) : p.key === 'free' ? (
                <div className="btn btn-outline w-full justify-center opacity-50 cursor-not-allowed">Free</div>
              ) : (
                <button
                  onClick={() => checkout.mutate(p.key)}
                  disabled={checkout.isPending}
                  className="btn w-full justify-center font-bold py-2.5"
                  style={{ background: `linear-gradient(135deg, ${p.color}, ${p.color}aa)`, color: p.key==='professional'?'#000':'#000' }}>
                  {checkout.isPending ? 'Loading…' : p.cta}
                </button>
              )}
            </div>
          )
        })}
      </div>

      {/* Stripe info */}
      <div className="p-4 rounded-xl border border-border bg-panel/50 flex items-start gap-3">
        <span className="text-2xl flex-shrink-0">💳</span>
        <div className="text-sm">
          <div className="font-bold mb-1">Secure Payments via Stripe</div>
          <p className="text-muted text-xs leading-relaxed">
            All payments are processed by Stripe. We never store your card details.
            To activate real payments, set <code className="font-mono text-accent">STRIPE_PUBLISHABLE_KEY</code>,{' '}
            <code className="font-mono text-accent">STRIPE_SECRET_KEY</code>, and the{' '}
            <code className="font-mono text-accent">STRIPE_PRICE_*</code> IDs in your <code className="font-mono text-accent">.env</code> file.
            Get your keys at <a href="https://dashboard.stripe.com/apikeys" target="_blank" className="text-accent hover:underline">dashboard.stripe.com</a>.
          </p>
        </div>
      </div>

      {/* Feature comparison */}
      <div className="card overflow-x-auto">
        <div className="font-bold text-base mb-4">Full Feature Comparison</div>
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border">
              <th className="text-left text-xs font-bold text-muted pb-3 pr-4 w-52">Feature</th>
              {PLANS.map(p => (
                <th key={p.key} className="text-center text-xs font-bold pb-3 px-4" style={{ color: p.color }}>
                  {p.name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {COMPARE.map(([feat, vals]) => (
              <tr key={feat as string} className="border-b border-border/40">
                <td className="py-2.5 pr-4 text-xs text-muted">{feat as string}</td>
                {(vals as string[]).map((v, i) => (
                  <td key={i} className={`py-2.5 px-4 text-center text-xs font-medium ${
                    v === '✓' ? 'text-green' : v === '—' ? 'text-muted' : 'text-text'
                  }`}>{v}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Payment history */}
      <div className="card">
        <div className="font-bold text-base mb-4">Payment History</div>
        {Array.isArray(payments) && payments.length > 0 ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border">
                {['Date','Plan','Amount','Status'].map(h => (
                  <th key={h} className="text-left text-[10px] font-bold uppercase tracking-wide text-muted pb-2 px-2">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {payments.map((p: any) => (
                <tr key={p.id} className="border-b border-border/40">
                  <td className="px-2 py-2.5 text-xs text-muted">{p.created_at?.slice(0,10)}</td>
                  <td className="px-2 py-2.5"><span className="badge badge-info capitalize">{p.plan}</span></td>
                  <td className="px-2 py-2.5 font-mono font-bold">${((p.amount_cents||0)/100).toFixed(2)}</td>
                  <td className="px-2 py-2.5">
                    <span className={`badge text-[10px] ${p.status==='paid'?'badge-low':p.status==='pending'?'badge-medium':'badge-info'}`}>
                      {p.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="text-center py-8 text-sm text-muted">No payments yet.</div>
        )}
      </div>
    </div>
  )
}
