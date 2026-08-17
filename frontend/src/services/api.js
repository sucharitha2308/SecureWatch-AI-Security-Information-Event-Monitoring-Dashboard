/**
 * SecureWatch AI - Axios API Client
 * Centralized HTTP client with auth interceptors and error handling
 */
import axios from 'axios'
import toast from 'react-hot-toast'

const BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'

const api = axios.create({
  baseURL: BASE_URL,
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
})

// ── Request Interceptor: inject JWT ──────────────────────────────────────────
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('access_token')
    if (token) config.headers.Authorization = `Bearer ${token}`
    return config
  },
  (error) => Promise.reject(error)
)

// ── Response Interceptor: handle 401 refresh ─────────────────────────────────
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config

    if (error.response?.status === 401 && !original._retry) {
      original._retry = true
      const refreshToken = localStorage.getItem('refresh_token')

      if (refreshToken) {
        try {
          const { data } = await axios.post(`${BASE_URL}/auth/refresh`, {
            refresh_token: refreshToken,
          })
          localStorage.setItem('access_token',  data.access_token)
          localStorage.setItem('refresh_token', data.refresh_token)
          original.headers.Authorization = `Bearer ${data.access_token}`
          return api(original)
        } catch {
          localStorage.clear()
          window.location.href = '/login'
        }
      } else {
        localStorage.clear()
        window.location.href = '/login'
      }
    }

    if (error.response?.status === 423) {
      toast.error(error.response.data?.detail || 'Account locked')
    } else if (error.response?.status === 403) {
      toast.error('Access denied — insufficient permissions')
    } else if (error.response?.status >= 500) {
      toast.error('Server error — please try again')
    }

    return Promise.reject(error)
  }
)

// ── Typed API Calls ───────────────────────────────────────────────────────────
export const authAPI = {
  login:          (data)           => api.post('/auth/login', data),
  logout:         ()               => api.post('/auth/logout'),
  refresh:        (token)          => api.post('/auth/refresh', { refresh_token: token }),
  me:             ()               => api.get('/auth/me'),
  updateMe:       (data)           => api.put('/auth/me', data),
  changePassword: (data)           => api.post('/auth/change-password', data),
  listUsers:      (p=1, ps=20)     => api.get(`/auth/users?page=${p}&page_size=${ps}`),
  createUser:     (data)           => api.post('/auth/users', data),
  updateRole:     (id, role)       => api.put(`/auth/users/${id}/role?role=${role}`),
  updateStatus:   (id, active)     => api.put(`/auth/users/${id}/status?is_active=${active}`),
  deleteUser:     (id)             => api.delete(`/auth/users/${id}`),
}

export const dashboardAPI = {
  stats:               ()          => api.get('/dashboard/stats'),
  health:              ()          => api.get('/dashboard/health'),
  timeline:            (h=24)      => api.get(`/dashboard/timeline?hours=${h}`),
  topAttackers:        (n=10)      => api.get(`/dashboard/top-attackers?limit=${n}`),
  attackMap:           ()          => api.get('/dashboard/attack-map'),
  severityDist:        ()          => api.get('/dashboard/severity-distribution'),
  mitreHeatmap:        ()          => api.get('/dashboard/mitre-heatmap'),
  recentIncidents:     (n=5)       => api.get(`/dashboard/recent-incidents?limit=${n}`),
}

export const logsAPI = {
  list:     (params)  => api.get('/logs', { params }),
  get:      (id)      => api.get(`/logs/${id}`),
  simulate: (params)  => api.post('/logs/simulate', null, { params }),
  upload:   (file, source) => {
    const fd = new FormData()
    fd.append('file', file)
    return api.post(`/logs/upload?source=${source}`, fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  stats:    ()        => api.get('/logs/stats/summary'),
}

export const alertsAPI = {
  list:     (params)      => api.get('/alerts', { params }),
  get:      (id)          => api.get(`/alerts/${id}`),
  stats:    ()            => api.get('/alerts/stats'),
  update:   (id, data)    => api.put(`/alerts/${id}/status`, data),
  assign:   (id, data)    => api.put(`/alerts/${id}/assign`, data),
  addNote:  (id, data)    => api.post(`/alerts/${id}/notes`, data),
  escalate: (id, reason)  => api.post(`/alerts/${id}/escalate?reason=${encodeURIComponent(reason)}`),
  delete:   (id)          => api.delete(`/alerts/${id}`),
}

export const incidentsAPI = {
  list:         (params)  => api.get('/incidents', { params }),
  get:          (id)      => api.get(`/incidents/${id}`),
  create:       (data)    => api.post('/incidents', data),
  update:       (id, d)   => api.put(`/incidents/${id}`, d),
  addTimeline:  (id, d)   => api.post(`/incidents/${id}/timeline`, d),
  assign:       (id, d)   => api.put(`/incidents/${id}/assign`, d),
  playbook:     (id)      => api.get(`/incidents/${id}/playbook`),
}

export const threatsAPI = {
  checkIP:      (ip)     => api.get(`/threats/ip/${ip}`),
  topMalicious: (n=10)   => api.get(`/threats/top-malicious?limit=${n}`),
  stats:        ()       => api.get('/threats/stats'),
  list:         (params) => api.get('/threats', { params }),
}

export const mlAPI = {
  currentAnomaly: ()   => api.get('/ml/anomaly/current'),
  retrain:        ()   => api.post('/ml/anomaly/retrain'),
  modelStatus:    ()   => api.get('/ml/model/status'),
}

export const reportsAPI = {
  generatePDF: (type, days) => api.post(`/reports/generate/pdf?report_type=${type}&period_days=${days}`, null, { responseType: 'blob' }),
  generateCSV: (type, days) => api.post(`/reports/generate/csv?export_type=${type}&period_days=${days}`, null, { responseType: 'blob' }),
  list:        ()            => api.get('/reports/list'),
}

export const searchAPI = {
  search: (params) => api.get('/search', { params }),
}

export default api
