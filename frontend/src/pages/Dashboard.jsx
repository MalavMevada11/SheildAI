import { useState, useEffect } from 'react';
import { getOverview, getTimeline, getGeo, getTrending, getAlertStats } from '../api';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar, Legend,
} from 'recharts';
import {
  Activity, AlertTriangle, Shield, Globe, TrendingUp, TrendingDown, Minus
} from 'lucide-react';

const SEVERITY_COLORS = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308',
  low: '#22c55e', informational: '#3b82f6',
};

const PIE_COLORS = ['#3b82f6', '#8b5cf6', '#06b6d4', '#ec4899', '#f97316', '#22c55e'];

const formatTime = (ts) => {
  try {
    const d = new Date(ts);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch { return ts; }
};

export default function Dashboard() {
  const [overview, setOverview] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [geo, setGeo] = useState([]);
  const [trending, setTrending] = useState(null);
  const [alertStats, setAlertStats] = useState(null);
  const [timeRange, setTimeRange] = useState('24h');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadData();
  }, [timeRange]);

  const loadData = async () => {
    setLoading(true);
    try {
      const [ovRes, tlRes, geoRes, trendRes, alertRes] = await Promise.all([
        getOverview(),
        getTimeline(timeRange),
        getGeo(timeRange),
        getTrending(),
        getAlertStats(),
      ]);
      setOverview(ovRes.data);
      setTimeline(tlRes.data.timeline || []);
      setGeo(geoRes.data.geo_distribution || []);
      setTrending(trendRes.data);
      setAlertStats(alertRes.data);
    } catch (err) {
      console.error('Dashboard load error:', err);
    } finally {
      setLoading(false);
    }
  };

  if (loading || !overview) {
    return <div className="loading-container"><div className="spinner" /></div>;
  }

  const severityData = Object.entries(overview.severity_distribution || {}).map(([name, value]) => ({
    name: name.charAt(0).toUpperCase() + name.slice(1), value
  }));

  const typeData = Object.entries(overview.event_type_distribution || {}).map(([name, value]) => ({
    name: name.charAt(0).toUpperCase() + name.slice(1), value
  }));

  const TrendIcon = trending?.change_pct > 10 ? TrendingUp : trending?.change_pct < -10 ? TrendingDown : Minus;
  const trendClass = trending?.change_pct > 10 ? 'up' : trending?.change_pct < -10 ? 'down' : 'stable';

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Security Dashboard</h2>
          <p>Real-time security monitoring and threat analytics</p>
        </div>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          <select className="filter-select" value={timeRange} onChange={e => setTimeRange(e.target.value)}>
            <option value="1h">Last Hour</option>
            <option value="6h">Last 6 Hours</option>
            <option value="12h">Last 12 Hours</option>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="30d">Last 30 Days</option>
          </select>
          <button className="btn btn-secondary" onClick={loadData}>Refresh</button>
        </div>
      </div>

      {/* Stat Cards */}
      <div className="stat-grid">
        <div className="stat-card blue">
          <div className="stat-icon blue"><Activity size={24} /></div>
          <div>
            <div className="stat-value">{overview.events_24h?.toLocaleString()}</div>
            <div className="stat-label">Events (24h)</div>
            <div className={`stat-change ${trendClass}`}>
              <TrendIcon size={12} />
              {Math.abs(trending?.change_pct || 0)}% vs previous period
            </div>
          </div>
        </div>
        <div className="stat-card red">
          <div className="stat-icon red"><AlertTriangle size={24} /></div>
          <div>
            <div className="stat-value">{overview.critical_alerts}</div>
            <div className="stat-label">Critical Alerts</div>
            <div className="stat-change up">{overview.open_alerts} open total</div>
          </div>
        </div>
        <div className="stat-card green">
          <div className="stat-icon green"><Shield size={24} /></div>
          <div>
            <div className="stat-value">{overview.unique_sources}</div>
            <div className="stat-label">Active Sources</div>
            <div className="stat-change stable">Unique IPs detected</div>
          </div>
        </div>
        <div className="stat-card purple">
          <div className="stat-icon purple"><Globe size={24} /></div>
          <div>
            <div className="stat-value">{overview.avg_risk_score}</div>
            <div className="stat-label">Avg Risk Score</div>
            <div className={`stat-change ${overview.avg_risk_score > 50 ? 'up' : 'down'}`}>
              {overview.avg_risk_score > 50 ? 'Elevated' : 'Normal'} threat level
            </div>
          </div>
        </div>
      </div>

      {/* Charts Row 1: Timeline + Severity */}
      <div className="charts-grid">
        <div className="card">
          <div className="card-header">
            <span className="card-title">Event Timeline</span>
            <span className="card-subtitle">{timeline.length} data points</span>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <AreaChart data={timeline}>
              <defs>
                <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gradCritical" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2740" />
              <XAxis dataKey="timestamp" tickFormatter={formatTime} stroke="#64748b" fontSize={11} />
              <YAxis stroke="#64748b" fontSize={11} />
              <Tooltip
                contentStyle={{ background: '#1a1f35', border: '1px solid #2a3352', borderRadius: '8px', fontSize: '0.82rem' }}
                labelFormatter={formatTime}
              />
              <Area type="monotone" dataKey="total" stroke="#3b82f6" fill="url(#gradTotal)" strokeWidth={2} name="Total" />
              <Area type="monotone" dataKey="critical" stroke="#ef4444" fill="url(#gradCritical)" strokeWidth={2} name="Critical" />
              <Area type="monotone" dataKey="high" stroke="#f97316" fill="transparent" strokeWidth={1.5} name="High" strokeDasharray="4 4" />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Severity Distribution</span>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <PieChart>
              <Pie
                data={severityData}
                cx="50%" cy="50%"
                innerRadius={60} outerRadius={100}
                paddingAngle={3}
                dataKey="value"
              >
                {severityData.map((entry, i) => (
                  <Cell key={i} fill={SEVERITY_COLORS[entry.name.toLowerCase()] || PIE_COLORS[i]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ background: '#1a1f35', border: '1px solid #2a3352', borderRadius: '8px', fontSize: '0.82rem' }}
              />
              <Legend
                wrapperStyle={{ fontSize: '0.78rem' }}
                formatter={(value) => <span style={{ color: '#94a3b8' }}>{value}</span>}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Charts Row 2: Event Types + Top Sources */}
      <div className="charts-grid-equal">
        <div className="card">
          <div className="card-header">
            <span className="card-title">Events by Type</span>
          </div>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={typeData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2740" />
              <XAxis type="number" stroke="#64748b" fontSize={11} />
              <YAxis dataKey="name" type="category" width={80} stroke="#64748b" fontSize={11} />
              <Tooltip
                contentStyle={{ background: '#1a1f35', border: '1px solid #2a3352', borderRadius: '8px', fontSize: '0.82rem' }}
              />
              <Bar dataKey="value" fill="#8b5cf6" radius={[0, 4, 4, 0]} barSize={20} name="Count" />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Top Source IPs</span>
            <span className="card-subtitle">{overview.top_sources?.length} unique</span>
          </div>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={(overview.top_sources || []).slice(0, 8)}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2740" />
              <XAxis dataKey="ip" stroke="#64748b" fontSize={10} angle={-30} textAnchor="end" height={60} />
              <YAxis stroke="#64748b" fontSize={11} />
              <Tooltip
                contentStyle={{ background: '#1a1f35', border: '1px solid #2a3352', borderRadius: '8px', fontSize: '0.82rem' }}
              />
              <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} barSize={24} name="Events" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Geographic + Alert Stats */}
      <div className="charts-grid-equal">
        <div className="card">
          <div className="card-header">
            <span className="card-title">Attack Origins by Country</span>
          </div>
          {geo.length > 0 ? (
            <div style={{ padding: '8px 0' }}>
              {geo.sort((a, b) => b.count - a.count).slice(0, 10).map((g, i) => {
                const max = geo[0]?.count || 1;
                return (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: '12px', padding: '6px 0' }}>
                    <span style={{ width: 120, fontSize: '0.82rem', color: 'var(--text-secondary)' }}>{g.country}</span>
                    <div style={{ flex: 1, height: 8, background: 'var(--bg-input)', borderRadius: 4, overflow: 'hidden' }}>
                      <div style={{
                        width: `${(g.count / max) * 100}%`, height: '100%',
                        background: i === 0 ? 'var(--critical)' : i < 3 ? 'var(--high)' : 'var(--accent-cyan)',
                        borderRadius: 4, transition: 'width 0.5s'
                      }} />
                    </div>
                    <span style={{ fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', width: 40, textAlign: 'right' }}>{g.count}</span>
                  </div>
                );
              })}
            </div>
          ) : <div className="empty-state"><p>No geographic data available</p></div>}
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Alert Statistics</span>
          </div>
          {alertStats && (
            <div style={{ padding: '8px 0' }}>
              {[
                { label: 'Open Alerts', value: alertStats.open, color: 'var(--critical)' },
                { label: 'Acknowledged', value: alertStats.acknowledged, color: 'var(--medium)' },
                { label: 'Resolved', value: alertStats.resolved, color: 'var(--low)' },
                { label: 'Last 24h', value: alertStats.last_24h, color: 'var(--accent-cyan)' },
                { label: 'Last 7 Days', value: alertStats.last_7d, color: 'var(--accent-purple)' },
              ].map((item, i) => (
                <div key={i} style={{
                  display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                  padding: '10px 0', borderBottom: '1px solid var(--border-secondary)'
                }}>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>{item.label}</span>
                  <span style={{ fontSize: '1.1rem', fontWeight: 700, color: item.color, fontVariantNumeric: 'tabular-nums' }}>
                    {item.value}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
