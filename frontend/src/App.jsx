import { Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider, useAuth } from './context/AuthContext'
import Layout from './components/layout/Layout'

// Auth pages
import LoginPage from './pages/auth/LoginPage'

// Main pages
import DashboardPage       from './pages/dashboard/DashboardPage'
import LogsPage            from './pages/logs/LogsPage'
import AlertsPage          from './pages/alerts/AlertsPage'
import AlertDetailPage     from './pages/alerts/AlertDetailPage'
import IncidentsPage       from './pages/incidents/IncidentsPage'
import IncidentDetailPage  from './pages/incidents/IncidentDetailPage'
import ThreatIntelPage     from './pages/threats/ThreatIntelPage'
import VisualizationPage   from './pages/visualization/VisualizationPage'
import SearchPage          from './pages/search/SearchPage'
import MLPage              from './pages/ml/MLPage'
import ReportsPage         from './pages/reports/ReportsPage'
import SettingsPage        from './pages/settings/SettingsPage'
import NotFoundPage        from './pages/NotFoundPage'

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth()
  if (loading) return <FullScreenLoader />
  if (!user)   return <Navigate to="/login" replace />
  return children
}

function FullScreenLoader() {
  return (
    <div className="min-h-screen bg-[#0a0f1e] flex items-center justify-center">
      <div className="text-center">
        <div className="w-12 h-12 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-4" />
        <p className="text-[#64748b] text-sm">Initializing SecureWatch AI...</p>
      </div>
    </div>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<LoginPage />} />

        <Route
          path="/"
          element={
            <ProtectedRoute>
              <Layout />
            </ProtectedRoute>
          }
        >
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="dashboard"            element={<DashboardPage />} />
          <Route path="logs"                 element={<LogsPage />} />
          <Route path="alerts"               element={<AlertsPage />} />
          <Route path="alerts/:id"           element={<AlertDetailPage />} />
          <Route path="incidents"            element={<IncidentsPage />} />
          <Route path="incidents/:id"        element={<IncidentDetailPage />} />
          <Route path="threats"              element={<ThreatIntelPage />} />
          <Route path="visualization"        element={<VisualizationPage />} />
          <Route path="search"               element={<SearchPage />} />
          <Route path="ml"                   element={<MLPage />} />
          <Route path="reports"              element={<ReportsPage />} />
          <Route path="settings"             element={<SettingsPage />} />
        </Route>

        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </AuthProvider>
  )
}
