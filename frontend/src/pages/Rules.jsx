import { useState, useEffect } from 'react';
import { getRules, createRule, updateRule, deleteRule, runCorrelation } from '../api';
import { Settings, Plus, Trash2, Play, X } from 'lucide-react';

export default function Rules() {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showCreate, setShowCreate] = useState(false);
  const [correlationResult, setCorrelationResult] = useState(null);
  const [newRule, setNewRule] = useState({
    name: '', description: '', rule_type: 'threshold',
    severity: 'medium', risk_score: 50, enabled: true,
    conditions: { event_type: '', threshold: 5, time_window_minutes: 10, group_by: 'source_ip' }
  });

  useEffect(() => { loadRules(); }, []);

  const loadRules = async () => {
    setLoading(true);
    try {
      const res = await getRules();
      setRules(res.data.rules);
    } catch (err) {
      console.error('Rules error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleToggle = async (rule) => {
    try {
      await updateRule(rule.id, { enabled: !rule.enabled });
      loadRules();
    } catch (err) {
      console.error('Toggle error:', err);
    }
  };

  const handleDelete = async (id) => {
    if (!confirm('Delete this rule?')) return;
    try {
      await deleteRule(id);
      loadRules();
    } catch (err) {
      console.error('Delete error:', err);
    }
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    try {
      await createRule(newRule);
      setShowCreate(false);
      setNewRule({
        name: '', description: '', rule_type: 'threshold',
        severity: 'medium', risk_score: 50, enabled: true,
        conditions: { event_type: '', threshold: 5, time_window_minutes: 10, group_by: 'source_ip' }
      });
      loadRules();
    } catch (err) {
      console.error('Create error:', err);
    }
  };

  const handleRunCorrelation = async () => {
    try {
      const res = await runCorrelation();
      setCorrelationResult(res.data);
      setTimeout(() => setCorrelationResult(null), 5000);
    } catch (err) {
      console.error('Correlation error:', err);
    }
  };

  if (loading) return <div className="loading-container"><div className="spinner" /></div>;

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Correlation Rules</h2>
          <p>{rules.length} rules configured</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-secondary" onClick={handleRunCorrelation}>
            <Play size={16} /> Run Correlation
          </button>
          <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
            <Plus size={16} /> New Rule
          </button>
        </div>
      </div>

      {correlationResult && (
        <div className="card" style={{
          marginBottom: 'var(--space-lg)',
          borderColor: 'var(--accent-green)',
          background: 'rgba(16,185,129,0.08)'
        }}>
          <p style={{ fontSize: '0.85rem' }}>
            ✅ {correlationResult.message}
          </p>
        </div>
      )}

      <div className="rules-grid">
        {rules.map(rule => (
          <div className="rule-card" key={rule.id}>
            <div className="rule-header">
              <span className="rule-name">{rule.name}</span>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <span className={`severity-badge ${rule.severity}`}>
                  {rule.severity}
                </span>
                <div
                  className={`toggle-switch ${rule.enabled ? 'active' : ''}`}
                  onClick={() => handleToggle(rule)}
                />
              </div>
            </div>
            <p className="rule-desc">{rule.description}</p>
            <div className="rule-meta">
              <span>Type: {rule.rule_type}</span>
              <span>Risk: {rule.risk_score}</span>
              <span style={{ marginLeft: 'auto' }}>
                <button className="btn-icon" onClick={() => handleDelete(rule.id)}>
                  <Trash2 size={16} />
                </button>
              </span>
            </div>
          </div>
        ))}
      </div>

      {/* Create Rule Modal */}
      {showCreate && (
        <>
          <div className="detail-panel-overlay" onClick={() => setShowCreate(false)} />
          <div className="detail-panel">
            <div className="detail-header">
              <h3>Create Correlation Rule</h3>
              <button className="btn-icon" onClick={() => setShowCreate(false)}>
                <X size={20} />
              </button>
            </div>
            <form onSubmit={handleCreate} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div className="form-group">
                <label>Rule Name</label>
                <input value={newRule.name}
                  onChange={e => setNewRule({...newRule, name: e.target.value})}
                  placeholder="e.g., Suspicious Activity" required />
              </div>
              <div className="form-group">
                <label>Description</label>
                <input value={newRule.description}
                  onChange={e => setNewRule({...newRule, description: e.target.value})}
                  placeholder="Describe the detection scenario" />
              </div>
              <div className="form-group">
                <label>Severity</label>
                <select className="filter-select" style={{ width: '100%' }}
                  value={newRule.severity}
                  onChange={e => setNewRule({...newRule, severity: e.target.value})}>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div className="form-group">
                <label>Event Type</label>
                <select className="filter-select" style={{ width: '100%' }}
                  value={newRule.conditions.event_type}
                  onChange={e => setNewRule({...newRule, conditions: {...newRule.conditions, event_type: e.target.value}})}>
                  <option value="">Any</option>
                  <option value="auth">Authentication</option>
                  <option value="firewall">Firewall</option>
                  <option value="ids">IDS</option>
                  <option value="web">Web</option>
                  <option value="system">System</option>
                </select>
              </div>
              <div className="form-group">
                <label>Threshold (event count)</label>
                <input type="number" value={newRule.conditions.threshold}
                  onChange={e => setNewRule({...newRule, conditions: {...newRule.conditions, threshold: +e.target.value}})}
                  min={1} />
              </div>
              <div className="form-group">
                <label>Time Window (minutes)</label>
                <input type="number" value={newRule.conditions.time_window_minutes}
                  onChange={e => setNewRule({...newRule, conditions: {...newRule.conditions, time_window_minutes: +e.target.value}})}
                  min={1} />
              </div>
              <div className="form-group">
                <label>Group By</label>
                <select className="filter-select" style={{ width: '100%' }}
                  value={newRule.conditions.group_by}
                  onChange={e => setNewRule({...newRule, conditions: {...newRule.conditions, group_by: e.target.value}})}>
                  <option value="source_ip">Source IP</option>
                  <option value="username">Username</option>
                  <option value="hostname">Hostname</option>
                </select>
              </div>
              <div className="form-group">
                <label>Risk Score</label>
                <input type="number" value={newRule.risk_score}
                  onChange={e => setNewRule({...newRule, risk_score: +e.target.value})}
                  min={0} max={100} />
              </div>
              <button type="submit" className="btn btn-primary" style={{ marginTop: 8 }}>
                Create Rule
              </button>
            </form>
          </div>
        </>
      )}
    </div>
  );
}
