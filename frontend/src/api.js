import axios from 'axios';

const API_BASE = 'http://localhost:5000/api';

const api = axios.create({
  baseURL: API_BASE,
  headers: { 'Content-Type': 'application/json' },
});

// JWT interceptor
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('siem_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('siem_token');
      localStorage.removeItem('siem_user');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

// Auth
export const login = (username, password) =>
  api.post('/auth/login', { username, password });

export const register = (username, password, role = 'analyst') =>
  api.post('/auth/register', { username, password, role });

export const getMe = () => api.get('/auth/me');

// Events
export const getEvents = (params = {}) => api.get('/events', { params });
export const getEvent = (id) => api.get(`/events/${id}`);
export const pivotEvents = (params) => api.get('/events/pivot', { params });
export const exportEvents = (params) => api.get('/events/export', { params });

// Alerts
export const getAlerts = (params = {}) => api.get('/alerts', { params });
export const getAlert = (id) => api.get(`/alerts/${id}`);
export const updateAlert = (id, data) => api.patch(`/alerts/${id}`, data);
export const getAlertStats = () => api.get('/alerts/stats');

// Stats
export const getOverview = () => api.get('/stats/overview');
export const getTimeline = (range = '24h') => api.get('/stats/timeline', { params: { range } });
export const getTrending = () => api.get('/stats/trending');
export const getGeo = (range = '24h') => api.get('/stats/geo', { params: { range } });

// Rules
export const getRules = () => api.get('/rules');
export const getRule = (id) => api.get(`/rules/${id}`);
export const createRule = (data) => api.post('/rules', data);
export const updateRule = (id, data) => api.put(`/rules/${id}`, data);
export const deleteRule = (id) => api.delete(`/rules/${id}`);
export const runCorrelation = () => api.post('/rules/run');

export default api;
