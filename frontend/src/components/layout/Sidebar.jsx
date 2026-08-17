import { NavLink } from 'react-router-dom'
import {
  MdDashboard, MdBugReport, MdNotifications, MdSearch,
  MdBarChart, MdSettings, MdLogout, MdShield,
  MdSecurity, MdWarning, MdPublic, MdSmartToy,
  MdAssignment, MdFolderOpen, MdChevronLeft, MdChevronRight,
} from 'react-icons/md'
import { useAuth } from '../../context/AuthContext'
import clsx from 'clsx'

const NAV_GROUPS = [
  {
    label: 'Core',
    items: [
      { to: '/dashboard',     icon: MdDashboard,   label: 'Dashboard' },
      { to: '/alerts',        icon: MdNotifications, label: 'Alerts' },
      { to: '/incidents',     icon: MdBugReport,   label: 'Incidents' },
    ],
  },
  {
    label: 'Intelligence',
    items: [
      { to: '/threats',       icon: MdPublic,      label: 'Threat Intel' },
      { to: '/logs',          icon: MdFolderOpen,  label: 'Log Collection' },
      { to: '/search',        icon: MdSearch,      label: 'Search' },
    ],
  },
  {
    label: 'Analytics',
    items: [
      { to: '/visualization', icon: MdBarChart,    label: 'Visualization' },
      { to: '/ml',            icon: MdSmartToy,    label: 'AI / ML Engine' },
      { to: '/reports',       icon: MdAssignment,  label: 'Reports' },
    ],
  },
  {
    label: 'System',
    items: [
      { to: '/settings',      icon: MdSettings,    label: 'Settings' },
    ],
  },
]

export default function Sidebar({ open, onToggle }) {
  const { user, logout } = useAuth()

  return (
    <aside
      className={clsx(
        'flex flex-col bg-[#0f172a] border-r border-[#1e293b] transition-all duration-300 shrink-0 relative',
        open ? 'w-60' : 'w-16'
      )}
    >
      {/* Logo */}
      <div className="flex items-center gap-3 px-4 h-16 border-b border-[#1e293b] shrink-0">
        <div className="w-8 h-8 bg-blue-600 rounded-lg flex items-center justify-center shrink-0">
          <MdShield className="text-white text-lg" />
        </div>
        {open && (
          <div className="overflow-hidden">
            <div className="text-white font-bold text-sm leading-none">SecureWatch</div>
            <div className="text-blue-400 text-xs font-semibold tracking-widest">AI · SOC</div>
          </div>
        )}
      </div>

      {/* Toggle button */}
      <button
        onClick={onToggle}
        className="absolute -right-3 top-20 w-6 h-6 bg-[#1e293b] border border-[#334155] rounded-full flex items-center justify-center text-[#64748b] hover:text-white z-10 transition-colors"
      >
        {open ? <MdChevronLeft size={14} /> : <MdChevronRight size={14} />}
      </button>

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto py-4 px-2 space-y-5 no-scrollbar">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            {open && (
              <p className="text-[10px] font-semibold uppercase tracking-widest text-[#475569] px-3 mb-1">
                {group.label}
              </p>
            )}
            <div className="space-y-0.5">
              {group.items.map(({ to, icon: Icon, label }) => (
                <NavLink
                  key={to}
                  to={to}
                  className={({ isActive }) =>
                    clsx(
                      'flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-200',
                      isActive
                        ? 'bg-blue-600/20 text-blue-400 border-l-2 border-blue-500'
                        : 'text-[#64748b] hover:text-[#e2e8f0] hover:bg-[#1e293b]',
                      !open && 'justify-center'
                    )
                  }
                  title={!open ? label : undefined}
                >
                  <Icon size={18} className="shrink-0" />
                  {open && <span className="truncate">{label}</span>}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      {/* User Footer */}
      <div className={clsx('border-t border-[#1e293b] p-3', open ? '' : 'flex justify-center')}>
        {open ? (
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-full bg-blue-600 flex items-center justify-center text-white font-bold text-sm shrink-0">
              {user?.full_name?.[0]?.toUpperCase() || 'U'}
            </div>
            <div className="flex-1 overflow-hidden">
              <p className="text-sm font-medium text-[#e2e8f0] truncate">{user?.full_name}</p>
              <p className="text-xs text-[#64748b] capitalize">{user?.role?.replace('_', ' ')}</p>
            </div>
            <button
              onClick={logout}
              className="text-[#64748b] hover:text-red-400 transition-colors p-1 rounded"
              title="Logout"
            >
              <MdLogout size={18} />
            </button>
          </div>
        ) : (
          <button
            onClick={logout}
            className="text-[#64748b] hover:text-red-400 transition-colors p-2 rounded"
            title="Logout"
          >
            <MdLogout size={18} />
          </button>
        )}
      </div>
    </aside>
  )
}
