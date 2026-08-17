/**
 * SecureWatch AI - Authentication Context
 * Global auth state via React Context + Zustand-inspired pattern
 */
import { createContext, useContext, useState, useEffect, useCallback } from 'react'
import { authAPI } from '../services/api'
import toast from 'react-hot-toast'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user,    setUser]    = useState(null)
  const [loading, setLoading] = useState(true)
  const [token,   setToken]   = useState(() => localStorage.getItem('access_token'))

  // ── Bootstrap: restore session from localStorage ─────────────────────────
  useEffect(() => {
    const init = async () => {
      const stored = localStorage.getItem('access_token')
      if (!stored) { setLoading(false); return }
      try {
        const { data } = await authAPI.me()
        setUser(data)
        setToken(stored)
      } catch {
        localStorage.removeItem('access_token')
        localStorage.removeItem('refresh_token')
        setUser(null)
      } finally {
        setLoading(false)
      }
    }
    init()
  }, [])

  const login = useCallback(async (username, password, rememberMe = false) => {
    const { data } = await authAPI.login({ username, password, remember_me: rememberMe })
    localStorage.setItem('access_token',  data.access_token)
    localStorage.setItem('refresh_token', data.refresh_token)
    setToken(data.access_token)
    setUser(data.user)
    toast.success(`Welcome back, ${data.user.full_name}!`)
    return data
  }, [])

  const logout = useCallback(async () => {
    try { await authAPI.logout() } catch { /* ignore */ }
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    setUser(null)
    setToken(null)
    toast('Logged out', { icon: '🔒' })
  }, [])

  const updateUser = useCallback((updates) => {
    setUser((prev) => ({ ...prev, ...updates }))
  }, [])

  const hasRole   = useCallback((...roles) => roles.includes(user?.role), [user])
  const isAdmin   = useCallback(() => user?.role === 'admin', [user])
  const isAnalyst = useCallback(() => ['admin','soc_analyst','incident_responder'].includes(user?.role), [user])

  const value = { user, token, loading, login, logout, updateUser, hasRole, isAdmin, isAnalyst }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export const useAuth = () => {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
