import { useState } from 'react'
import { MdSettings, MdPerson, MdSecurity, MdPeople, MdNotifications, MdSave } from 'react-icons/md'
import { useAuth } from '../../context/AuthContext'
import { authAPI } from '../../services/api'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

export default function SettingsPage() {
  const { user, updateUser, isAdmin } = useAuth()
  const [tab, setTab] = useState('profile')
  const [users, setUsers] = useState([])
  const [loadingUsers, setLoadingUsers] = useState(false)

  const [profile, setProfile] = useState({
    full_name:   user?.full_name  || '',
    email:       user?.email      || '',
    department:  user?.department || '',
    phone:       user?.phone      || '',
  })
  const [passwords, setPasswords] = useState({ current_password:'', new_password:'', confirm:'' })
  const [prefs, setPrefs] = useState({
    theme:                  user?.preferences?.theme               || 'dark',
    notifications_enabled:  user?.preferences?.notifications_enabled ?? true,
    email_alerts:           user?.preferences?.email_alerts        ?? true,
    sound_alerts:           user?.preferences?.sound_alerts        ?? true,
  })
  const [saving, setSaving] = useState(false)

  const fetchUsers = async () => {
    setLoadingUsers(true)
    try { const { data } = await authAPI.listUsers(); setUsers(data.items||[]) }
    catch {} finally { setLoadingUsers(false) }
  }

  const handleTabChange = (t) => { setTab(t); if (t==='users') fetchUsers() }

  const handleSaveProfile = async () => {
    setSaving(true)
    try {
      await authAPI.updateMe(profile)
      updateUser(profile)
      toast.success('Profile updated')
    } catch { toast.error('Update failed') }
    finally { setSaving(false) }
  }

  const handleChangePassword = async () => {
    if (passwords.new_password !== passwords.confirm) { toast.error("Passwords don't match"); return }
    if (passwords.new_password.length < 8) { toast.error('Password too short'); return }
    setSaving(true)
    try {
      await authAPI.changePassword({ current_password: passwords.current_password, new_password: passwords.new_password })
      setPasswords({ current_password:'', new_password:'', confirm:'' })
      toast.success('Password changed successfully')
    } catch (e) { toast.error(e.response?.data?.detail || 'Password change failed') }
    finally { setSaving(false) }
  }

  const handleSavePrefs = async () => {
    try {
      await authAPI.updateMe({ preferences: prefs })
      updateUser({ preferences: prefs })
      toast.success('Preferences saved')
    } catch { toast.error('Failed to save preferences') }
  }

  const handleToggleUserStatus = async (userId, isActive) => {
    try {
      await authAPI.updateStatus(userId, !isActive)
      toast.success(`User ${!isActive ? 'activated' : 'deactivated'}`)
      fetchUsers()
    } catch { toast.error('Failed') }
  }

  const TABS = [
    { id:'profile',  icon:MdPerson,  label:'Profile'   },
    { id:'security', icon:MdSecurity,label:'Security'  },
    { id:'prefs',    icon:MdSettings, label:'Preferences' },
    ...(isAdmin() ? [
      { id:'users',  icon:MdPeople,  label:'Users'     },
    ] : []),
  ]

  return (
    <div className="space-y-6">
      <PageHeader icon={MdSettings} title="Settings"
        subtitle="Manage your profile, security, and platform preferences"
      />

      <div className="flex gap-6">
        {/* Sidebar tabs */}
        <nav className="w-48 shrink-0 space-y-1">
          {TABS.map(t=>(
            <button key={t.id} onClick={()=>handleTabChange(t.id)}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all
                ${tab===t.id?'bg-blue-600/20 text-blue-400 border border-blue-500/30':'text-[#64748b] hover:bg-[#1e293b] hover:text-white'}`}>
              <t.icon size={18}/>{t.label}
            </button>
          ))}
        </nav>

        {/* Content */}
        <div className="flex-1 min-w-0">
          {tab === 'profile' && (
            <div className="sw-card space-y-5">
              <h3 className="text-sm font-semibold text-white">Profile Information</h3>
              <div className="flex items-center gap-5">
                <div className="w-16 h-16 rounded-2xl bg-blue-600 flex items-center justify-center text-white font-bold text-2xl">
                  {user?.full_name?.[0]?.toUpperCase()||'U'}
                </div>
                <div>
                  <p className="font-semibold text-white">{user?.full_name}</p>
                  <p className="text-sm text-[#64748b] capitalize">{user?.role?.replace('_',' ')} · {user?.department||'No department'}</p>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[
                  { label:'Full Name',   key:'full_name',  type:'text' },
                  { label:'Email',       key:'email',      type:'email' },
                  { label:'Department',  key:'department', type:'text' },
                  { label:'Phone',       key:'phone',      type:'tel' },
                ].map(({ label, key, type }) => (
                  <div key={key}>
                    <label className="sw-label">{label}</label>
                    <input type={type} value={profile[key]||''} onChange={e=>setProfile(p=>({...p,[key]:e.target.value}))} className="sw-input"/>
                  </div>
                ))}
              </div>
              <div className="pt-2">
                <button onClick={handleSaveProfile} disabled={saving} className="btn-primary">
                  <MdSave size={16}/>{saving?'Saving...':'Save Profile'}
                </button>
              </div>
            </div>
          )}

          {tab === 'security' && (
            <div className="sw-card space-y-5">
              <h3 className="text-sm font-semibold text-white">Change Password</h3>
              <div className="max-w-md space-y-4">
                {[
                  { label:'Current Password',  key:'current_password',  type:'password' },
                  { label:'New Password',       key:'new_password',      type:'password' },
                  { label:'Confirm New Password',key:'confirm',          type:'password' },
                ].map(({ label, key, type }) => (
                  <div key={key}>
                    <label className="sw-label">{label}</label>
                    <input type={type} value={passwords[key]} onChange={e=>setPasswords(p=>({...p,[key]:e.target.value}))} className="sw-input"/>
                  </div>
                ))}
                <div className="bg-blue-500/5 border border-blue-500/20 rounded-xl p-4 text-xs text-[#64748b]">
                  Password requirements: 8+ chars, uppercase, lowercase, digit, and special character (@$!%*?&-_#^)
                </div>
                <button onClick={handleChangePassword} disabled={saving} className="btn-primary">
                  <MdSecurity size={16}/>{saving?'Changing...':'Change Password'}
                </button>
              </div>

              <div className="border-t border-[#1e293b] pt-5">
                <h3 className="text-sm font-semibold text-white mb-3">Account Info</h3>
                <div className="space-y-2 text-sm">
                  {[
                    ['Last Login',    user?.last_login ? new Date(user.last_login).toLocaleString() : 'N/A'],
                    ['Account Status', user?.status || 'active'],
                    ['Role',           user?.role?.replace('_',' ')],
                    ['User ID',        user?.id],
                  ].map(([k,v])=>(
                    <div key={k} className="flex justify-between py-2 border-b border-[#1e293b]">
                      <span className="text-[#64748b]">{k}</span>
                      <span className="text-white font-mono text-xs">{v}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {tab === 'prefs' && (
            <div className="sw-card space-y-6">
              <h3 className="text-sm font-semibold text-white">Preferences</h3>
              {[
                { key:'notifications_enabled', label:'Dashboard Notifications', desc:'Show popup alerts in the UI' },
                { key:'email_alerts',          label:'Email Alerts',           desc:'Receive critical alerts via email' },
                { key:'sound_alerts',          label:'Sound Alerts',           desc:'Play alarm sound for critical events' },
              ].map(({ key, label, desc }) => (
                <label key={key} className="flex items-center justify-between cursor-pointer">
                  <div>
                    <p className="text-sm font-medium text-white">{label}</p>
                    <p className="text-xs text-[#64748b] mt-0.5">{desc}</p>
                  </div>
                  <div
                    onClick={() => setPrefs(p=>({...p,[key]:!p[key]}))}
                    className={`relative w-12 h-6 rounded-full transition-all cursor-pointer ${prefs[key]?'bg-blue-600':'bg-[#1e293b] border border-[#334155]'}`}
                  >
                    <span className={`absolute top-1 left-1 w-4 h-4 bg-white rounded-full transition-transform ${prefs[key]?'translate-x-6':''}`}/>
                  </div>
                </label>
              ))}
              <button onClick={handleSavePrefs} className="btn-primary"><MdSave size={16}/>Save Preferences</button>
            </div>
          )}

          {tab === 'users' && isAdmin() && (
            <div className="sw-card p-0 overflow-hidden">
              <div className="p-4 border-b border-[#1e293b] flex justify-between">
                <h3 className="text-sm font-semibold text-white">User Management</h3>
                <button onClick={fetchUsers} className="btn-secondary text-xs px-3 py-1.5">Refresh</button>
              </div>
              <div className="overflow-x-auto">
                <table className="sw-table">
                  <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last Login</th><th>Actions</th></tr></thead>
                  <tbody>
                    {loadingUsers ? (
                      Array.from({length:5}).map((_,i)=><tr key={i}><td colSpan={5}><div className="h-8 bg-[#1e293b] rounded animate-pulse"/></td></tr>)
                    ) : users.map(u=>(
                      <tr key={u._id}>
                        <td>
                          <div className="flex items-center gap-2">
                            <div className="w-7 h-7 rounded-full bg-blue-600 flex items-center justify-center text-white text-xs font-bold shrink-0">
                              {u.full_name?.[0]?.toUpperCase()||'?'}
                            </div>
                            <div>
                              <p className="text-sm font-medium text-white">{u.full_name}</p>
                              <p className="text-xs text-[#64748b]">{u.email}</p>
                            </div>
                          </div>
                        </td>
                        <td><span className="text-xs bg-blue-500/10 text-blue-400 px-2 py-0.5 rounded capitalize border border-blue-500/20">{u.role?.replace('_',' ')}</span></td>
                        <td><span className={`text-xs px-2 py-0.5 rounded ${u.is_active?'bg-emerald-500/10 text-emerald-400':'bg-red-500/10 text-red-400'}`}>{u.is_active?'Active':'Inactive'}</span></td>
                        <td className="text-xs text-[#64748b]">{u.last_login ? new Date(u.last_login).toLocaleDateString() : '—'}</td>
                        <td>
                          <button onClick={()=>handleToggleUserStatus(u._id, u.is_active)}
                            className={`text-xs px-2.5 py-1 rounded transition-colors ${u.is_active?'bg-red-500/10 text-red-400 hover:bg-red-500/20':'bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20'}`}>
                            {u.is_active?'Deactivate':'Activate'}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
