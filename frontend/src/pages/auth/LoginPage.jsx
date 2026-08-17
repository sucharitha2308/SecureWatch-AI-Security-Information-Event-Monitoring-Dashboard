import { useState, useEffect } from 'react'
import { Navigate } from 'react-router-dom'
import { MdShield, MdVisibility, MdVisibilityOff, MdLock, MdPerson } from 'react-icons/md'
import { useAuth } from '../../context/AuthContext'
import toast from 'react-hot-toast'

// Animated background particles
function MatrixRain() {
  return (
    <div className="absolute inset-0 overflow-hidden pointer-events-none opacity-20">
      <div className="absolute inset-0 bg-grid-pattern opacity-30" />
    </div>
  )
}

export default function LoginPage() {
  const { login, user } = useAuth()
  const [form, setForm]       = useState({ username: '', password: '', remember_me: false })
  const [showPwd, setShowPwd] = useState(false)
  const [loading, setLoading] = useState(false)
  const [threats, setThreats] = useState(0)

  // Demo: animate a "threats detected today" counter
  useEffect(() => {
    const interval = setInterval(() => setThreats(p => p < 247 ? p + 7 : 247), 30)
    return () => clearInterval(interval)
  }, [])

  if (user) return <Navigate to="/dashboard" replace />

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (!form.username || !form.password) {
      toast.error('Please enter your credentials')
      return
    }
    setLoading(true)
    try {
      await login(form.username, form.password, form.remember_me)
    } catch (err) {
      const msg = err.response?.data?.detail || 'Authentication failed'
      toast.error(msg)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#0a0f1e] flex overflow-hidden">
      <MatrixRain />

      {/* Left panel — branding */}
      <div className="hidden lg:flex lg:w-1/2 flex-col justify-between p-12 relative">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 bg-blue-600 rounded-xl flex items-center justify-center">
            <MdShield className="text-white text-xl" />
          </div>
          <div>
            <div className="text-white font-bold text-lg">SecureWatch AI</div>
            <div className="text-blue-400 text-xs tracking-widest font-semibold">SECURITY OPERATIONS CENTER</div>
          </div>
        </div>

        <div className="max-w-md">
          <div className="inline-flex items-center gap-2 bg-red-500/10 border border-red-500/30 text-red-400 text-xs px-3 py-1.5 rounded-full mb-6 animate-pulse">
            <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
            THREAT MONITORING ACTIVE
          </div>
          <h1 className="text-4xl font-bold text-white leading-tight mb-4">
            Enterprise-Grade<br />
            <span className="bg-gradient-to-r from-blue-400 to-cyan-400 bg-clip-text text-transparent">
              Security Intelligence
            </span>
          </h1>
          <p className="text-[#64748b] text-base leading-relaxed mb-8">
            Real-time threat detection, MITRE ATT&CK mapping, incident response, and ML-powered anomaly detection in one unified platform.
          </p>

          {/* Stats */}
          <div className="grid grid-cols-3 gap-4">
            {[
              { label: 'Threats Today',  value: threats,      color: 'red' },
              { label: 'Rules Active',   value: '9',          color: 'blue' },
              { label: 'Uptime',         value: '99.9%',      color: 'green' },
            ].map(({ label, value, color }) => (
              <div key={label} className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 text-center">
                <div className={`text-2xl font-bold ${color === 'red' ? 'text-red-400' : color === 'blue' ? 'text-blue-400' : 'text-emerald-400'} font-mono`}>
                  {value}
                </div>
                <div className="text-[#64748b] text-xs mt-1">{label}</div>
              </div>
            ))}
          </div>
        </div>

        {/* Feature list */}
        <div className="flex flex-wrap gap-2">
          {['SIEM','SOC','MITRE ATT&CK','ML Anomaly Detection','JWT Auth','RBAC'].map(t => (
            <span key={t} className="text-xs bg-[#1e293b] text-[#94a3b8] px-2.5 py-1 rounded-full border border-[#334155]">
              {t}
            </span>
          ))}
        </div>
      </div>

      {/* Right panel — login form */}
      <div className="flex-1 flex items-center justify-center p-6 lg:p-12 relative">
        <div className="w-full max-w-md">
          {/* Mobile logo */}
          <div className="lg:hidden flex items-center justify-center gap-3 mb-8">
            <div className="w-10 h-10 bg-blue-600 rounded-xl flex items-center justify-center">
              <MdShield className="text-white text-xl" />
            </div>
            <div>
              <div className="text-white font-bold text-lg">SecureWatch AI</div>
              <div className="text-blue-400 text-xs tracking-widest font-semibold">SOC PLATFORM</div>
            </div>
          </div>

          <div className="bg-[#0f172a] border border-[#1e293b] rounded-2xl p-8 shadow-2xl">
            <div className="mb-8">
              <h2 className="text-2xl font-bold text-white">Secure Access</h2>
              <p className="text-[#64748b] text-sm mt-1">Sign in with your SOC credentials</p>
            </div>

            <form onSubmit={handleSubmit} className="space-y-5">
              {/* Username */}
              <div>
                <label className="sw-label">Username or Email</label>
                <div className="relative">
                  <MdPerson className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" size={18} />
                  <input
                    type="text"
                    autoComplete="username"
                    value={form.username}
                    onChange={e => setForm(f => ({ ...f, username: e.target.value }))}
                    placeholder="admin or user@securewatch.ai"
                    className="sw-input pl-10"
                    disabled={loading}
                  />
                </div>
              </div>

              {/* Password */}
              <div>
                <label className="sw-label">Password</label>
                <div className="relative">
                  <MdLock className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" size={18} />
                  <input
                    type={showPwd ? 'text' : 'password'}
                    autoComplete="current-password"
                    value={form.password}
                    onChange={e => setForm(f => ({ ...f, password: e.target.value }))}
                    placeholder="Your secure password"
                    className="sw-input pl-10 pr-10"
                    disabled={loading}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPwd(s => !s)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[#64748b] hover:text-white transition-colors"
                  >
                    {showPwd ? <MdVisibilityOff size={18} /> : <MdVisibility size={18} />}
                  </button>
                </div>
              </div>

              {/* Remember */}
              <div className="flex items-center gap-2">
                <input
                  type="checkbox"
                  id="remember"
                  checked={form.remember_me}
                  onChange={e => setForm(f => ({ ...f, remember_me: e.target.checked }))}
                  className="w-4 h-4 rounded border-[#334155] bg-[#0a0f1e] accent-blue-500"
                />
                <label htmlFor="remember" className="text-sm text-[#94a3b8]">Keep me signed in</label>
              </div>

              {/* Submit */}
              <button
                type="submit"
                disabled={loading}
                className="w-full bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed
                           text-white font-semibold py-3 rounded-xl transition-all duration-200
                           flex items-center justify-center gap-2 text-sm"
              >
                {loading ? (
                  <>
                    <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                    Authenticating...
                  </>
                ) : (
                  <>
                    <MdLock size={18} />
                    Sign In to SOC Platform
                  </>
                )}
              </button>
            </form>

            {/* Demo credentials hint */}
            <div className="mt-6 p-4 bg-blue-500/5 border border-blue-500/20 rounded-xl">
              <p className="text-xs font-semibold text-blue-400 mb-2">Demo Credentials</p>
              <div className="space-y-1">
                <p className="text-xs text-[#64748b] font-mono">Username: <span className="text-[#94a3b8]">admin</span></p>
                <p className="text-xs text-[#64748b] font-mono">Password: <span className="text-[#94a3b8]">Admin@SecureWatch2024!</span></p>
              </div>
            </div>
          </div>

          <p className="text-center text-xs text-[#475569] mt-6">
            SecureWatch AI v1.0.0 · Protected by enterprise-grade encryption
          </p>
        </div>
      </div>
    </div>
  )
}
