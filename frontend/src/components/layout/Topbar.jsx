import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  MdMenu, MdSearch, MdNotifications, MdRefresh,
  MdCircle, MdKeyboardArrowDown
} from 'react-icons/md'
import { format } from 'date-fns'
import { useAuth } from '../../context/AuthContext'

export default function Topbar({ onMenuClick }) {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [now, setNow] = useState(new Date())
  const [searchQ, setSearchQ] = useState('')
  const [dropOpen, setDropOpen] = useState(false)

  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000)
    return () => clearInterval(t)
  }, [])

  const handleSearch = (e) => {
    e.preventDefault()
    if (searchQ.trim()) {
      navigate(`/search?q=${encodeURIComponent(searchQ.trim())}`)
      setSearchQ('')
    }
  }

  return (
    <header className="h-16 bg-[#0f172a] border-b border-[#1e293b] flex items-center px-4 gap-4 shrink-0">
      {/* Menu toggle */}
      <button
        onClick={onMenuClick}
        className="text-[#64748b] hover:text-white transition-colors p-1.5 rounded-lg hover:bg-[#1e293b]"
      >
        <MdMenu size={22} />
      </button>

      {/* Search bar */}
      <form onSubmit={handleSearch} className="flex-1 max-w-md">
        <div className="relative">
          <MdSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-[#64748b]" size={18} />
          <input
            value={searchQ}
            onChange={(e) => setSearchQ(e.target.value)}
            placeholder="Search IPs, users, events, threats..."
            className="w-full bg-[#0a0f1e] border border-[#1e293b] text-[#e2e8f0] rounded-lg
                       pl-9 pr-4 py-2 text-sm placeholder-[#475569] focus:outline-none
                       focus:ring-1 focus:ring-blue-500/50 focus:border-blue-500/50 transition-all"
          />
        </div>
      </form>

      {/* Right area */}
      <div className="ml-auto flex items-center gap-4">
        {/* Live clock */}
        <div className="hidden md:flex items-center gap-2 text-[#64748b] text-sm font-mono">
          <span className="live-dot" />
          <span>{format(now, 'HH:mm:ss')} UTC</span>
        </div>

        {/* System status */}
        <div className="hidden md:flex items-center gap-1.5 text-xs text-emerald-400 bg-emerald-400/10 border border-emerald-400/20 px-2.5 py-1.5 rounded-lg">
          <MdCircle size={8} className="animate-pulse" />
          SYSTEMS OPERATIONAL
        </div>

        {/* Notifications bell */}
        <button className="relative text-[#64748b] hover:text-white transition-colors p-2 rounded-lg hover:bg-[#1e293b]">
          <MdNotifications size={20} />
          <span className="absolute top-1 right-1 w-2 h-2 bg-red-500 rounded-full animate-pulse" />
        </button>

        {/* User menu */}
        <div className="relative">
          <button
            onClick={() => setDropOpen(o => !o)}
            className="flex items-center gap-2 hover:bg-[#1e293b] px-2 py-1.5 rounded-lg transition-colors"
          >
            <div className="w-7 h-7 rounded-full bg-blue-600 flex items-center justify-center text-white font-bold text-xs">
              {user?.full_name?.[0]?.toUpperCase() || 'U'}
            </div>
            <div className="hidden md:block text-left">
              <p className="text-sm font-medium text-[#e2e8f0] leading-none">{user?.full_name}</p>
              <p className="text-xs text-[#64748b] capitalize leading-tight mt-0.5">
                {user?.role?.replace('_', ' ')}
              </p>
            </div>
            <MdKeyboardArrowDown size={16} className="text-[#64748b]" />
          </button>

          {dropOpen && (
            <div className="absolute right-0 mt-1 w-48 bg-[#0f172a] border border-[#1e293b] rounded-xl shadow-2xl z-50 py-1 animate-fade-in">
              <button
                onClick={() => { navigate('/settings'); setDropOpen(false) }}
                className="w-full text-left px-4 py-2.5 text-sm text-[#94a3b8] hover:text-white hover:bg-[#1e293b] transition-colors"
              >
                Profile & Settings
              </button>
              <div className="border-t border-[#1e293b] my-1" />
              <button
                onClick={() => { logout(); setDropOpen(false) }}
                className="w-full text-left px-4 py-2.5 text-sm text-red-400 hover:bg-red-500/10 transition-colors"
              >
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
