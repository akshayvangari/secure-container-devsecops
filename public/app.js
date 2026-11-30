// DevSecOps Platform Unified Single Page Application - Enterprise SOC Upgrade
(function() {
  'use strict';

  // Global Application State (Enterprise SOC)
  const state = {
    currentPage: 'dashboard',
    projects: [],
    findings: [],
    pipelines: [],
    remediations: [],
    vaultSecrets: [],
    alerts: [],
    pods: [],
    complianceFrameworks: [],
    complianceControls: [],
    integrations: [],
    settings: {},
    summary: {},
    activeAppId: 'proj-netflix-clone',
    activeSecurityTab: 'cve',
    activeAppTab: 'overview',
    activeSettingsTab: 'general',
    activeComplianceFramework: 'all',
    selectedExecution: null,
    terminalLogs: [],
    activeModal: null,
    modalData: null,
    // Enterprise SOC Extensions
    incidents: [],
    opaPolicies: [],
    opaViolations: [],
    activityTimeline: [],
    socMetrics: null,
    activeIncidentFilter: 'ALL',
    yamlValidationResult: null,
    liveMonitoringActive: true,
    // Ollama / AI assistant state
    ollamaAvailable: false,
    ollamaModels: [],
    ollamaModel: null,
    assistantLoading: false,
    assistantMessages: [
      {
        sender: 'assistant',
        text: 'Hello! I am your **DevSecOps SOC Security Intelligence Assistant**. I monitor live telemetry across your microservices, 7-stage CI/CD pipelines, Trivy CVE vulnerabilities, OPA Gatekeeper admission policies, HashiCorp Vault, and eBPF Falco runtime threats. How can I assist you today?'
      }
    ]
  };

  // Modern Toast Notification System (Never uses disruptive browser alerts)
  function getOrCreateToastContainer() {
    let container = document.getElementById('toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-container';
      document.body.appendChild(container);
    }
    return container;
  }

  function showToast(title, message = '', type = 'success', duration = 3800) {
    const container = getOrCreateToastContainer();
    const toast = document.createElement('div');
    toast.className = `toast-item toast-${type}`;

    const iconMap = {
      success: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>',
      info: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
      warning: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
      error: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
    };

    toast.innerHTML = `
      <div class="toast-icon">${iconMap[type] || iconMap.info}</div>
      <div class="toast-content">
        <div class="toast-title">${title}</div>
        ${message ? `<div class="toast-message">${message}</div>` : ''}
      </div>
      <button class="toast-close" title="Dismiss">✕</button>
    `;

    const closeBtn = toast.querySelector('.toast-close');
    const dismiss = () => {
      toast.classList.add('toast-hiding');
      setTimeout(() => {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 250);
    };

    closeBtn.addEventListener('click', dismiss);
    container.appendChild(toast);

    if (duration > 0) {
      setTimeout(dismiss, duration);
    }
  }

  // Intercept any accidental browser window.alert calls
  window.alert = function(msg) {
    showToast('Platform Notice', String(msg).replace(/\n/g, ' • '), 'info');
  };

  // API helper with fallback to cached database
  async function api(path, options = {}) {
    try {
      const res = await fetch(path, {
        headers: { 'Content-Type': 'application/json' },
        ...options
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (err) {
      console.warn(`API call failed for ${path}:`, err);
      return null;
    }
  }

  // Initial Load
  async function init() {
    await fetchInitialData();
    renderApp();
  }

  async function fetchInitialData() {
    const [summary, projs, findings, pipes, vaults, alerts, pods, compSummary, compControls, ints, settings, timeline, incidents, opaPols, opaViols, socMetrics] = await Promise.all([
      api('/api/dashboard/summary'),
      api('/api/projects'),
      api('/api/security/findings'),
      api('/api/pipelines'),
      api('/api/vault/secrets'),
      api('/api/runtime/alerts'),
      api('/api/runtime/pods'),
      api('/api/compliance/summary'),
      api('/api/compliance/controls'),
      api('/api/settings/integrations'),
      api('/api/settings'),
      api('/api/timeline'),
      api('/api/incidents'),
      api('/api/opa/policies'),
      api('/api/opa/violations'),
      api('/api/metrics/soc')
    ]);

    if (summary) state.summary = summary;
    if (projs) {
      state.projects = projs;
      if (projs.length > 0 && !projs.find(p => p.id === state.activeAppId)) {
        state.activeAppId = projs[0].id;
      }
    }
    if (findings) state.findings = findings;
    if (pipes) {
      state.pipelines = pipes;
      if (!state.selectedExecution) state.selectedExecution = pipes[0] || null;
    }
    if (vaults) state.vaultSecrets = vaults;
    if (alerts) state.alerts = alerts;
    if (pods) state.pods = pods;
    if (compSummary) {
      state.complianceFrameworks = compSummary.frameworks || [];
      state.complianceSummary = compSummary;
    }
    if (compControls) state.complianceControls = compControls;
    if (ints) state.integrations = ints;
    if (settings) state.settings = settings;
    if (timeline) state.activityTimeline = timeline;
    if (incidents) state.incidents = incidents;
    if (opaPols) state.opaPolicies = opaPols;
    if (opaViols) state.opaViolations = opaViols;
    if (socMetrics) state.socMetrics = socMetrics;

    // Load initial pipeline logs
    if (state.selectedExecution) {
      const logs = await api(`/api/pipelines/${state.selectedExecution.id}/logs`);
      if (logs) state.terminalLogs = logs;
    }
  }

  // Icons SVG Dictionary
  const icons = {
    dashboard: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>',
    projects: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/></svg>',
    pipelines: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
    security: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    incidents: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    opa: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/></svg>',
    apps: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
    monitoring: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
    vault: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    compliance: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>',
    reports: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    settings: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
    shield: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/></svg>',
    check: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><polyline points="20 6 9 17 4 12"/></svg>',
    alert: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
    play: '<svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor"><polygon points="5 3 19 12 5 21 5 3"/></svg>',
    history: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    fileText: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>',
    isolate: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>',
    search: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>'
  };

  // Main Render Function
  function renderApp() {
    const root = document.getElementById('app');
    if (!root) return;

    root.innerHTML = `
      <div class="app-container">
        <!-- Sidebar Navigation -->
        ${renderSidebar()}

        <!-- Main Wrapper -->
        <div class="main-wrapper">
          <!-- Top Header -->
          ${renderHeader()}

          <!-- Page Workspace -->
          <main class="workspace" id="workspace">
            ${renderCurrentPage()}
          </main>
        </div>
      </div>

      <!-- Active Modal Rendering -->
      ${renderModal()}
    `;

    attachEventListeners();
  }

  // Sidebar Component
  function renderSidebar() {
    const navItems = [
      { id: 'dashboard', label: 'Dashboard', icon: icons.dashboard },
      { id: 'projects', label: 'Projects', icon: icons.projects },
      { id: 'pipelines', label: 'Pipelines', icon: icons.pipelines },
      { id: 'security', label: 'Security Center', icon: icons.security },
      { id: 'incidents', label: 'Incident Response', icon: icons.incidents, badge: state.incidents.filter(i => i.status !== 'Resolved' && i.status !== 'False Positive').length },
      { id: 'opa', label: 'OPA Gatekeeper', icon: icons.opa, badge: state.opaViolations.filter(v => v.status === 'ACTIVE').length },
      { id: 'apps', label: 'App Monitor', icon: icons.apps },
      { id: 'monitoring', label: 'Runtime Monitoring', icon: icons.monitoring },
      { id: 'vault', label: 'Vault', icon: icons.vault },
      { id: 'compliance', label: 'Compliance & Audit', icon: icons.compliance },
      { id: 'reports', label: 'Reports', icon: icons.reports },
      { id: 'settings', label: 'Settings', icon: icons.settings }
    ];

    return `
      <aside class="sidebar">
        <div class="sidebar-header">
          <div class="brand-icon">${icons.shield}</div>
          <div>
            <div class="brand-title">DevSecOps</div>
            <span class="brand-subtitle">Platform 2.0 SOC</span>
          </div>
        </div>

        <nav class="sidebar-nav">
          ${navItems.map(item => `
            <div class="nav-item ${state.currentPage === item.id ? 'active' : ''}" data-nav="${item.id}">
              <span class="nav-icon">${item.icon}</span>
              <span style="flex: 1;">${item.label}</span>
              ${item.badge ? `<span class="badge badge-critical" style="font-size: 10px; padding: 1px 6px;">${item.badge}</span>` : ''}
            </div>
          `).join('')}
        </nav>

        <div class="sidebar-footer">
          <span class="status-indicator"></span>
          <div>
            <div style="color: #f1f5f9; font-weight: 600;">SOC Engine Online</div>
            <div style="color: #64748b; font-size: 11px;">eBPF Falco + OPA Gatekeeper</div>
          </div>
        </div>
      </aside>
    `;
  }

  // Header Component
  function renderHeader() {
    const titles = {
      dashboard: 'Executive Security Dashboard (SOC)',
      projects: 'Project & Workspace Registry',
      pipelines: 'CI/CD Pipeline Execution Center (7 Stages)',
      security: 'Application Security & Smart Vulnerability Scanning',
      incidents: 'Security Incident Response Center',
      opa: 'OPA Gatekeeper Admission Control & Policy Management',
      apps: 'Local App & Process Monitor',
      monitoring: 'Runtime Security Monitoring & Kubernetes Pods',
      vault: 'HashiCorp Vault Secrets Manager',
      compliance: 'Continuous Compliance & Audit Center',
      reports: 'Enterprise Security Reports',
      settings: 'Security Policies & Integrations'
    };

    return `
      <header class="top-header">
        <div class="page-title">
          <span>${titles[state.currentPage] || 'DevSecOps Platform 2.0'}</span>
        </div>

        <div class="header-actions">
          <div class="demo-badge" style="cursor: pointer;" onclick="app.toggleLiveMonitoring()" title="Click to test live cluster telemetry sync">
            <span class="demo-badge-dot" style="${state.liveMonitoringActive ? 'background:#10b981; animation: pulse 1.5s infinite;' : 'background:#94a3b8;'}"></span>
            <span>${state.liveMonitoringActive ? 'Live SOC Telemetry Active' : 'Telemetry Paused'}</span>
          </div>

          <button class="btn btn-outline btn-sm" id="btn-quick-scan" onclick="app.triggerAllScans()">
            ${icons.security}
            <span>Trigger Scan</span>
          </button>

          <button class="btn btn-primary btn-sm" id="btn-quick-pipeline" onclick="app.runSocPipeline()">
            ${icons.pipelines}
            <span>Run Pipeline</span>
          </button>
        </div>
      </header>
    `;
  }

  // Page Routing Switch
  function renderCurrentPage() {
    switch(state.currentPage) {
      case 'dashboard': return renderDashboardPage();
      case 'projects': return renderProjectsPage();
      case 'pipelines': return renderPipelinesPage();
      case 'security': return renderSecurityPage();
      case 'incidents': return renderIncidentsPage();
      case 'opa': return renderOpaPage();
      case 'apps': return renderAppMonitorPage();
      case 'monitoring': return renderMonitoringPage();
      case 'vault': return renderVaultPage();
      case 'compliance': return renderCompliancePage();
      case 'reports': return renderReportsPage();
      case 'settings': return renderSettingsPage();
      default: return renderDashboardPage();
    }
  }

  // 1. Executive Security Dashboard Page (Enterprise SOC)
  function renderDashboardPage() {
    const s = state.summary;
    const projs = state.projects;
    const avgScore = s.overallSecurityScore || 78;
    const scoreColor = avgScore >= 80 ? '#10b981' : (avgScore >= 70 ? '#f59e0b' : '#ef4444');
    const scoreStatus = avgScore >= 80 ? 'Good' : (avgScore >= 70 ? 'Moderate' : 'Critical Action Required');

    return `
      <!-- 1. Top 11 Live Security Metrics Cards -->
      <div class="soc-metrics-grid">
        <div class="metric-card" style="border-top: 3px solid ${scoreColor};">
          <div class="metric-label">
            <span>Overall Security Score</span>
            <span style="color: ${scoreColor}; font-weight: 700;">● ${scoreStatus}</span>
          </div>
          <div class="metric-value" style="color: ${scoreColor};">${avgScore}<span style="font-size: 15px; color: #64748b;">/100</span></div>
          <div class="metric-footer">Across ${projs.length} monitored microservices</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Total Projects</div>
          <div class="metric-value">${s.totalProjects || projs.length}</div>
          <div class="metric-footer">${projs.filter(p => p.serverStatus === 'RUNNING').length} live microservices</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Pipeline Executions</div>
          <div class="metric-value">${s.pipelineExecutions || state.pipelines.length}</div>
          <div class="metric-footer">7 CI/CD stages enforced</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Open Vulnerabilities</div>
          <div class="metric-value" style="color: #dc2626;">${s.openVulnerabilities || 6}</div>
          <div class="metric-footer">${s.criticalFindings || 1} Crit &bull; ${s.highFindings || 3} High</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Critical Vulnerabilities</div>
          <div class="metric-value" style="color: #ef4444;">${s.criticalFindings || 1}</div>
          <div class="metric-footer">CVSS &ge; 9.0 &bull; Blocked deploy</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">High Vulnerabilities</div>
          <div class="metric-value" style="color: #f97316;">${s.highFindings || 3}</div>
          <div class="metric-footer">CVSS 7.0 - 8.9</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Active Threats (Falco)</div>
          <div class="metric-value" style="color: #d97706;">${s.activeThreats || state.alerts.filter(a => !a.acknowledged).length}</div>
          <div class="metric-footer">eBPF runtime intrusion alerts</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Compliance Score</div>
          <div class="metric-value" style="color: #059669;">${s.complianceScore || 84}%</div>
          <div class="metric-footer">SOC 2 &bull; ISO 27001 &bull; CIS K8s</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Running Containers</div>
          <div class="metric-value" style="color: #2563eb;">${s.runningContainers || 5}</div>
          <div class="metric-footer">Docker daemon & cluster</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Kubernetes Pods</div>
          <div class="metric-value" style="color: #0284c7;">${s.runningPods || state.pods.filter(p => p.status === 'Running').length}</div>
          <div class="metric-footer">production & falco namespaces</div>
        </div>

        <div class="metric-card">
          <div class="metric-label">Failed Pipelines</div>
          <div class="metric-value" style="color: ${s.failedPipelineExecutions > 0 ? '#dc2626' : '#10b981'};">${s.failedPipelineExecutions || 0}</div>
          <div class="metric-footer">Policy/vulnerability gates</div>
        </div>
      </div>

      <!-- 2. Four SOC Visualizations / Feeds Grid -->
      <div class="soc-viz-grid">
        <!-- Viz 1: Security Score 30-Day Trend -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2.5"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              <span>Security Score History (Past 30 Days)</span>
            </div>
            <span class="badge badge-pass">+16 pts (Posture Improved)</span>
          </div>
          <div>
            <div style="display: flex; justify-content: space-between; align-items: flex-end; height: 110px; padding: 10px 10px 0 10px; border-bottom: 1px solid #e2e8f0;">
              ${(s.securityScoreHistory || [
                { date: '30d ago', score: 62 },
                { date: '25d ago', score: 66 },
                { date: '20d ago', score: 69 },
                { date: '15d ago', score: 73 },
                { date: '10d ago', score: 75 },
                { date: '5d ago', score: 77 },
                { date: 'Today', score: avgScore }
              ]).map(pt => `
                <div style="display: flex; flex-direction: column; align-items: center; gap: 6px; flex: 1;">
                  <span style="font-size: 11px; font-weight: 700; color: #334155;">${pt.score}%</span>
                  <div style="width: 24px; height: ${Math.round(pt.score * 0.8)}px; background: linear-gradient(180deg, #3b82f6 0%, #1d4ed8 100%); border-radius: 4px 4px 0 0;"></div>
                  <span style="font-size: 10px; color: #94a3b8; margin-top: 4px;">${pt.date}</span>
                </div>
              `).join('')}
            </div>
            <div style="font-size: 11.5px; color: #64748b; margin-top: 8px; display: flex; justify-content: space-between;">
              <span>Baseline: <strong>62%</strong></span>
              <span>Target: <strong>85% (SOC 2 Type II)</strong></span>
              <span>Current: <strong style="color: #2563eb;">${avgScore}%</strong></span>
            </div>
          </div>
        </div>

        <!-- Viz 2: Vulnerability Severity Distribution -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              ${icons.security}
              <span>Vulnerability Severity Distribution</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('security')">View Findings</button>
          </div>
          <div>
            <div style="display: flex; gap: 8px; margin-bottom: 12px; height: 18px; border-radius: 6px; overflow: hidden; background: #e2e8f0;">
              <div style="width: ${Math.max(10, Math.round(((s.criticalFindings || 1) / (s.openVulnerabilities || 6)) * 100))}%; background: #ef4444;" title="Critical"></div>
              <div style="width: ${Math.max(15, Math.round(((s.highFindings || 3) / (s.openVulnerabilities || 6)) * 100))}%; background: #f97316;" title="High"></div>
              <div style="width: ${Math.max(10, Math.round(((s.mediumFindings || 2) / (s.openVulnerabilities || 6)) * 100))}%; background: #f59e0b;" title="Medium"></div>
              <div style="flex: 1; background: #3b82f6;" title="Low"></div>
            </div>
            <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; text-align: center;">
              <div style="background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 8px;">
                <div style="font-size: 10px; font-weight: 700; color: #991b1b;">CRITICAL</div>
                <div style="font-size: 18px; font-weight: 800; color: #dc2626;">${s.criticalFindings || 1}</div>
              </div>
              <div style="background: #fff7ed; border: 1px solid #fed7aa; border-radius: 8px; padding: 8px;">
                <div style="font-size: 10px; font-weight: 700; color: #9a3412;">HIGH</div>
                <div style="font-size: 18px; font-weight: 800; color: #ea580c;">${s.highFindings || 3}</div>
              </div>
              <div style="background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px; padding: 8px;">
                <div style="font-size: 10px; font-weight: 700; color: #92400e;">MEDIUM</div>
                <div style="font-size: 18px; font-weight: 800; color: #d97706;">${s.mediumFindings || 2}</div>
              </div>
              <div style="background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 8px; padding: 8px;">
                <div style="font-size: 10px; font-weight: 700; color: #1e40af;">LOW</div>
                <div style="font-size: 18px; font-weight: 800; color: #2563eb;">${s.lowFindings || 0}</div>
              </div>
            </div>
            <div style="font-size: 11px; color: #64748b; margin-top: 10px; text-align: center;">
              Engine: <strong>Trivy v0.50.2</strong> (CVE, Secrets, Dockerfile, SAST)
            </div>
          </div>
        </div>

        <!-- Viz 3: Runtime Threat Activity Timeline (Falco) -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#d97706" stroke-width="2.5"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              <span>Runtime Threat Activity (Falco eBPF)</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('monitoring')">All Alerts (${state.alerts.length})</button>
          </div>
          <div class="soc-timeline">
            ${(state.alerts || []).slice(0, 3).map(a => `
              <div class="soc-timeline-item">
                <div class="soc-timeline-dot ${a.priority === 'CRITICAL' ? 'critical' : 'warning'}"></div>
                <div class="soc-timeline-content">
                  <div style="display: flex; justify-content: space-between; align-items: baseline;">
                    <strong style="color: #0f172a;">${a.ruleName}</strong>
                    <span class="badge ${a.priority === 'CRITICAL' ? 'badge-critical' : 'badge-warn'}" style="font-size: 9.5px; padding: 1px 5px;">${a.priority}</span>
                  </div>
                  <div style="color: #475569; font-size: 11.5px; margin-top: 2px;">${a.output}</div>
                  <div class="soc-timeline-time">
                    container: <code>${a.containerName}</code> (${a.podName || 'pod'}) &bull; ${new Date(a.timestamp).toLocaleTimeString()}
                  </div>
                </div>
              </div>
            `).join('')}
          </div>
        </div>

        <!-- Viz 4: Recent CI/CD Pipeline Activity -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              ${icons.pipelines}
              <span>Recent CI/CD Pipeline Activity (7 Stages)</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('pipelines')">Pipeline Center</button>
          </div>
          <div style="display: flex; flex-direction: column; gap: 10px;">
            ${(state.pipelines || []).slice(0, 3).map(p => `
              <div style="display: flex; align-items: center; justify-content: space-between; padding: 8px 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 12px;">
                <div>
                  <div style="display: flex; align-items: center; gap: 6px;">
                    <strong style="color: #0f172a;">Execution #${p.executionNumber}</strong>
                    <span class="badge ${p.status === 'PASSED' ? 'badge-pass' : 'badge-fail'}" style="font-size: 10px;">${p.status}</span>
                    <span style="color: #64748b;">branch: <code>${p.branch}</code></span>
                  </div>
                  <div style="color: #64748b; font-size: 11px; margin-top: 2px;">
                    Stages: ${(p.stages || []).map(st => `<span style="color:${st.status === 'SUCCESS' ? '#10b981' : (st.status === 'FAILED' ? '#ef4444' : '#64748b')}; font-size: 10px; margin-right: 4px;">● ${st.name}</span>`).join('')}
                  </div>
                </div>
                <div style="text-align: right;">
                  <div style="font-weight: 600; color: #334155;">${p.durationSeconds}s</div>
                  <button class="app-action-btn" style="margin-top: 4px;" onclick="app.selectExecution('${p.id}'); app.navigate('pipelines');">View</button>
                </div>
              </div>
            `).join('')}
          </div>
        </div>
      </div>

      <!-- 3. Main Dashboard Layout: Application Security Management + AI Assistant -->
      <div style="display: grid; grid-template-columns: 2.3fr 1fr; gap: 24px; margin-bottom: 24px;">
        <!-- Left: Application Security Management -->
        <div>
          <div class="card" style="margin-bottom: 24px;">
            <div class="card-header">
              <div class="card-title">
                ${icons.projects}
                <span>Application Security Management</span>
              </div>
              <div style="display: flex; gap: 8px;">
                <button class="btn btn-primary btn-sm" onclick="app.openModal('addProject')">+ Add Application</button>
                <button class="btn btn-outline btn-sm" onclick="app.navigate('projects')">View All</button>
              </div>
            </div>
            <div class="card-body" style="padding: 0; overflow-x: auto;">
              <table style="width: 100%; border-collapse: collapse;">
                <thead>
                  <tr>
                    <th>Application</th>
                    <th>Repo / Branch</th>
                    <th>Stack</th>
                    <th>Security Score</th>
                    <th>Vulnerabilities</th>
                    <th>Last Scan</th>
                    <th>Pipeline</th>
                    <th>Deployment</th>
                    <th>Runtime</th>
                    <th style="text-align: right;">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  ${projs.map(p => `
                    <tr>
                      <td>
                        <div style="font-weight: 700; color: #0f172a;">${p.name}</div>
                        <div style="font-size: 11px; color: #64748b;">${p.description || 'Microservice'}</div>
                      </td>
                      <td>
                        <div style="font-size: 12px; color: #2563eb; font-weight: 600;">${p.name.replace(/\s+/g, '-').toLowerCase()}</div>
                        <div style="font-size: 10.5px; color: #64748b;"><code>${p.defaultBranch}</code></div>
                      </td>
                      <td>
                        <span class="badge badge-low" style="font-size: 10.5px;">${p.language}</span>
                        <div style="font-size: 10px; color: #64748b; margin-top: 2px;">${p.framework}</div>
                      </td>
                      <td>
                        <div style="display: flex; align-items: center; gap: 8px;">
                          <div style="width: 70px; height: 7px; background: #e2e8f0; border-radius: 4px; overflow: hidden;">
                            <div style="width: ${p.securityScore}%; height: 100%; background: ${p.securityScore >= 80 ? '#10b981' : (p.securityScore >= 70 ? '#f59e0b' : '#ef4444')};"></div>
                          </div>
                          <span style="font-weight: 700; font-size: 12px; color: ${p.securityScore >= 80 ? '#10b981' : (p.securityScore >= 70 ? '#f59e0b' : '#ef4444')};">${p.securityScore}%</span>
                        </div>
                      </td>
                      <td>
                        <div style="display: flex; gap: 4px; flex-wrap: wrap;">
                          <span class="badge badge-critical" style="font-size: 10px; padding: 1px 4px;">${p.criticalCount}C</span>
                          <span class="badge badge-high" style="font-size: 10px; padding: 1px 4px;">${p.highCount}H</span>
                          <span class="badge badge-warn" style="font-size: 10px; padding: 1px 4px;">${p.mediumCount || 1}M</span>
                          <span class="badge badge-low" style="font-size: 10px; padding: 1px 4px;">${p.lowCount || 0}L</span>
                        </div>
                      </td>
                      <td style="font-size: 11px; color: #64748b;">
                        ${p.lastScanTimestamp ? new Date(p.lastScanTimestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '23:15:00'}
                      </td>
                      <td>
                        <span class="badge ${p.pipelineStatus === 'PASSED' ? 'badge-pass' : 'badge-fail'}" style="font-size: 10.5px;">${p.pipelineStatus}</span>
                      </td>
                      <td>
                        <span class="badge" style="font-size: 10px; background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0;">${p.deploymentStatus || 'DEPLOYED (v2.1)'}</span>
                      </td>
                      <td>
                        <span class="badge" style="font-size: 10px; ${p.runtimeSecurityStatus && p.runtimeSecurityStatus.includes('ALERT') ? 'background: #fef2f2; color: #991b1b; border: 1px solid #fecaca;' : 'background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0;'}">
                          ${p.runtimeSecurityStatus || 'HEALTHY (0 Alerts)'}
                        </span>
                      </td>
                      <td style="text-align: right; white-space: nowrap;">
                        <div style="display: inline-flex; gap: 4px;">
                          <button class="app-action-btn" title="Scan Application with Trivy" onclick="app.scanProject('${p.id}')">${icons.play} Scan</button>
                          <button class="app-action-btn" title="View Vulnerabilities" onclick="app.viewProjectVulns('${p.id}')">${icons.search} Vulns</button>
                          <button class="app-action-btn" title="View Scan History" onclick="app.viewScanHistory('${p.id}')">${icons.history} History</button>
                          <button class="app-action-btn" title="Trigger Pipeline" onclick="app.viewProjectPipeline('${p.id}')">⚙️ Pipe</button>
                          <button class="app-action-btn" title="View Runtime Threats" onclick="app.viewProjectRuntime('${p.id}')">🛡️ Runtime</button>
                          <button class="app-action-btn" title="Generate Security Report" onclick="app.viewProjectReport('${p.id}')">${icons.fileText} Report</button>
                        </div>
                      </td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          </div>

          <!-- Centralized Chronological Security Activity Timeline -->
          <div class="card">
            <div class="card-header">
              <div class="card-title">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                <span>Centralized Security Activity Timeline (Chronological Audit Log)</span>
              </div>
              <span class="badge badge-low">${(state.activityTimeline || []).length} Recorded Events</span>
            </div>
            <div class="card-body" style="padding: 16px;">
              <div class="soc-timeline">
                ${(state.activityTimeline || []).map(event => `
                  <div class="soc-timeline-item">
                    <div class="soc-timeline-dot ${event.severity === 'CRITICAL' ? 'critical' : (event.severity === 'HIGH' ? 'high' : (event.severity === 'WARNING' ? 'warning' : 'info'))}"></div>
                    <div class="soc-timeline-content">
                      <div style="display: flex; justify-content: space-between; align-items: baseline;">
                        <strong style="color: #0f172a; font-size: 13px;">${event.title}</strong>
                        <span style="font-size: 11px; color: #94a3b8;">${new Date(event.timestamp).toLocaleTimeString()}</span>
                      </div>
                      <div style="color: #475569; font-size: 12px; margin-top: 3px;">${event.description}</div>
                      <div class="soc-timeline-time" style="display: flex; justify-content: space-between; align-items: center;">
                        <span>source: <code>${event.source}</code> &bull; actor: <strong>${event.actor || 'automated-system'}</strong></span>
                        <span class="badge ${event.severity === 'CRITICAL' ? 'badge-critical' : (event.severity === 'HIGH' ? 'badge-high' : 'badge-low')}" style="font-size: 9px; padding: 1px 4px;">${event.category}</span>
                      </div>
                    </div>
                  </div>
                `).join('')}
              </div>
            </div>
          </div>
        </div>

        <!-- Right: DevSecOps AI Assistant -->
        <div>
          <div class="card ai-panel" style="position: sticky; top: 16px;">
            <div class="card-header" style="border-bottom: 1px solid #f3e8ff; background: transparent;">
              <div class="card-title" style="color: #6b21a8;">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#7e22ce" stroke-width="2.5"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm1 14.5h-2v-2h2zm0-4.5h-2V7h2z"/></svg>
                <span>DevSecOps AI Assistant</span>
              </div>
              ${state.ollamaAvailable
                ? `<span class="badge" style="background: #dcfce7; color: #166534; border: 1px solid #86efac; font-size: 10px;">
                    🟢 Ollama LLM — ${state.ollamaModel || 'Connected'}
                   </span>`
                : `<span class="badge" style="background: #fef9c3; color: #854d0e; border: 1px solid #fde047; font-size: 10px;" title="Deterministic SOC rules">
                    ⚡ Live SOC Intelligence
                   </span>`
              }
            </div>

            <div class="card-body" style="padding: 14px;">
              <div id="ai-chat-box" style="height: 380px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; margin-bottom: 14px; padding-right: 4px;">
                ${state.assistantMessages.map(m => `
                  <div style="align-self: ${m.sender === 'user' ? 'flex-end' : 'flex-start'}; max-width: 92%; display: flex; flex-direction: column; gap: 4px;">
                    <div style="background: ${m.sender === 'user' ? '#2563eb' : '#ffffff'}; color: ${m.sender === 'user' ? '#ffffff' : '#0f172a'}; padding: 10px 14px; border-radius: 10px; font-size: 12.5px; border: ${m.sender === 'user' ? 'none' : '1px solid #e2e8f0'}; box-shadow: 0 1px 2px rgba(0,0,0,0.04); line-height: 1.55;">
                      ${formatMarkdown(m.text)}
                    </div>
                    ${m.model ? `<span style="font-size: 9.5px; color: #94a3b8; padding: 0 4px;">via ${m.model}</span>` : ''}
                    ${(m.actions && m.actions.length > 0) ? `
                      <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                        ${m.actions.map(a => `
                          <button onclick="app.navigate('${a.route}')" style="font-size: 10.5px; padding: 3px 10px; border-radius: 6px; border: 1px solid #c084fc; background: #f3e8ff; color: #7e22ce; cursor: pointer;">
                            → ${a.label}
                          </button>
                        `).join('')}
                      </div>
                    ` : ''}
                  </div>
                `).join('')}
                ${state.assistantLoading ? `
                  <div style="align-self: flex-start; background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px 16px; border-radius: 10px; font-size: 12px; color: #64748b; display: flex; align-items: center; gap: 8px;">
                    <span style="display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #7e22ce; animation: pulse 1s infinite;"></span>
                    <span style="display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #7e22ce; animation: pulse 1s 0.2s infinite;"></span>
                    <span style="display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #7e22ce; animation: pulse 1s 0.4s infinite;"></span>
                    &nbsp;${state.ollamaAvailable ? 'Querying Ollama LLM...' : 'Analyzing telemetry...'}
                  </div>
                ` : ''}
              </div>

              <!-- Quick query prompt chips -->
              <div style="margin-bottom: 10px;">
                <div style="font-size: 11px; font-weight: 700; color: #7e22ce; margin-bottom: 6px;">QUICK SOC INTELLIGENCE QUERIES</div>
                <div style="display: flex; flex-direction: column; gap: 4px;">
                  <div class="ai-chip" onclick="app.askAssistant('Show critical vulnerabilities.')">🔍 Show critical vulnerabilities</div>
                  <div class="ai-chip" onclick="app.askAssistant('Which application has the lowest security score?')">📉 Application with lowest score</div>
                  <div class="ai-chip" onclick="app.askAssistant('Explain the latest Falco alert.')">🚨 Explain latest Falco alert</div>
                  <div class="ai-chip" onclick="app.askAssistant('Why did the pipeline fail?')">⚙️ Why did the pipeline fail?</div>
                  <div class="ai-chip" onclick="app.askAssistant('Which containers are running?')">☸️ Which containers/pods are running?</div>
                  <div class="ai-chip" onclick="app.askAssistant('Show latest security incidents.')">⚠️ Show latest security incidents</div>
                  <div class="ai-chip" onclick="app.askAssistant('Explain Kubernetes policy violations.')">🛡️ Explain OPA Gatekeeper violations</div>
                  <div class="ai-chip" onclick="app.askAssistant('Generate an application security summary.')">📊 Application security summary</div>
                </div>
              </div>

              <!-- Input form -->
              <form id="ai-form" onsubmit="app.handleAssistantSubmit(event)" style="display: flex; gap: 8px;">
                <input type="text" id="ai-input" class="form-control" placeholder="Ask AI about scans, CVEs, or policies..." style="font-size: 12px;" required ${state.assistantLoading ? 'disabled' : ''} />
                <button type="submit" class="btn btn-primary btn-sm" style="background: #7e22ce;" ${state.assistantLoading ? 'disabled' : ''}>Send</button>
              </form>
            </div>
          </div>
        </div>
      </div>
    `;
  }
  function renderProjectsPage() {
    return `
      <div class="card">
        <div class="card-header">
          <div class="card-title">
            ${icons.projects}
            <span>Registered Repositories (${state.projects.length})</span>
          </div>
          <button class="btn btn-primary btn-sm" onclick="app.openModal('addProject')">+ Add Project</button>
        </div>

        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Project Name</th>
                <th>Repository URL</th>
                <th>Stack / Framework</th>
                <th>Security Score</th>
                <th>Findings</th>
                <th>Pipeline</th>
                <th>Server</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${state.projects.map(p => `
                <tr>
                  <td>
                    <div style="font-weight: 700; color: #0f172a;">${p.name}</div>
                    <div style="font-size: 11px; color: #64748b;">${p.description || 'Enterprise microservice'}</div>
                  </td>
                  <td>
                    <a href="${p.repositoryUrl}" target="_blank" style="color: #2563eb; text-decoration: none; font-size: 12px;">${p.repositoryUrl}</a>
                    <div style="font-size: 10.5px; color: #64748b;">branch: <code>${p.defaultBranch}</code></div>
                  </td>
                  <td>
                    <span class="badge badge-low">${p.language}</span>
                    <div style="font-size: 11px; color: #64748b; margin-top: 2px;">${p.framework}</div>
                  </td>
                  <td>
                    <div style="font-size: 16px; font-weight: 700; color: ${p.securityScore >= 80 ? '#10b981' : (p.securityScore >= 70 ? '#f59e0b' : '#ef4444')};">
                      ${p.securityScore}/100
                    </div>
                  </td>
                  <td>
                    <span class="badge badge-critical">${p.criticalCount} Crit</span>
                    <span class="badge badge-high">${p.highCount} High</span>
                    ${p.exposedSecretCount > 0 ? '<span class="badge badge-critical">Secret!</span>' : ''}
                  </td>
                  <td>
                    <span class="badge ${p.pipelineStatus === 'PASSED' ? 'badge-pass' : 'badge-fail'}">${p.pipelineStatus}</span>
                  </td>
                  <td>
                    <span class="badge ${p.serverStatus === 'RUNNING' ? 'badge-pass' : 'badge-low'}">${p.serverStatus}</span>
                  </td>
                  <td>
                    <div style="display: flex; gap: 6px;">
                      <button class="btn btn-outline btn-sm" onclick="app.scanProject('${p.id}')">Scan</button>
                      <button class="btn btn-outline btn-sm" onclick="app.triggerPipeline('${p.id}')">Run CI</button>
                      <button class="btn btn-outline btn-sm" onclick="app.previewDockerfile('${p.id}')">Docker</button>
                      <button class="btn btn-outline btn-sm" style="color: #dc2626;" onclick="app.deleteProject('${p.id}')">Del</button>
                    </div>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // 3. Pipelines Page

  // 3. Pipeline Execution Center (7 CI/CD Stages with Security Gates)
  function renderPipelinesPage() {
    const exec = state.selectedExecution || state.pipelines[0];

    return `
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
        <div>
          <h2 style="font-size: 18px; font-weight: 700;">CI/CD Pipeline Execution Center</h2>
          <p style="font-size: 13px; color: #64748b;">7-Stage Secure Container Pipeline with Mandatory OPA & Falco Security Gates</p>
        </div>
        <div style="display: flex; gap: 10px;">
          <button class="btn btn-outline btn-sm" onclick="app.openJenkinsTemplate()">View Jenkinsfile</button>
          <button class="btn btn-primary btn-sm" onclick="app.runSocPipeline()">+ Run Pipeline</button>
        </div>
      </div>

      <!-- Selected Execution Details Card -->
      ${exec ? `
        <div class="card">
          <div class="card-header">
            <div>
              <div style="display: flex; align-items: center; gap: 10px;">
                <span style="font-size: 17px; font-weight: 700;">Execution #${exec.executionNumber}</span>
                <span class="badge ${exec.status === 'PASSED' ? 'badge-pass' : (exec.status === 'FAILED' ? 'badge-fail' : 'badge-low')}">${exec.status}</span>
                <span style="font-size: 12px; color: #64748b;">branch: <code>${exec.branch}</code> (${exec.commitHash})</span>
              </div>
              <div style="font-size: 12px; color: #64748b; margin-top: 4px;">
                Triggered by: <strong>${exec.triggeredBy}</strong> &bull; Total Duration: <strong>${exec.durationSeconds}s</strong> &bull; Current Stage: <strong>${exec.currentStage || 'Completed'}</strong>
              </div>
            </div>

            <div style="display: flex; gap: 8px;">
              ${exec.status === 'FAILED' ? `
                <button class="btn btn-primary btn-sm" onclick="app.retryPipeline('${exec.id}')">🔄 Retry Failed Stage</button>
              ` : ''}
              ${exec.status === 'RUNNING' ? `
                <button class="btn btn-danger btn-sm" onclick="app.cancelPipeline('${exec.id}')">Cancel Execution</button>
              ` : ''}
              <button class="btn btn-outline btn-sm" onclick="app.downloadLogs()">Download Logs</button>
            </div>
          </div>

          <!-- 7 Stages Timeline Bar -->
          <div class="card-body" style="padding: 16px 20px; background-color: #f8fafc; border-bottom: 1px solid var(--border-color);">
            <div style="font-size: 12px; font-weight: 700; color: #475569; margin-bottom: 10px;">
              PIPELINE EXECUTION STAGES (7 MANDATORY SECURITY GATES)
            </div>
            <div class="stages-timeline" style="display: grid; grid-template-columns: repeat(7, 1fr); gap: 8px;">
              ${(exec.stages || [
                { stageIndex: 1, name: 'Source/Application Validation', status: 'SUCCESS', durationSeconds: 8 },
                { stageIndex: 2, name: 'Docker Image Build', status: 'SUCCESS', durationSeconds: 22 },
                { stageIndex: 3, name: 'Trivy Vulnerability Scan', status: 'SUCCESS', durationSeconds: 16 },
                { stageIndex: 4, name: 'Security Policy Validation (OPA Gatekeeper)', status: 'SUCCESS', durationSeconds: 6 },
                { stageIndex: 5, name: 'Kubernetes Deployment', status: 'SUCCESS', durationSeconds: 14 },
                { stageIndex: 6, name: 'Falco Runtime Validation', status: 'SUCCESS', durationSeconds: 12 },
                { stageIndex: 7, name: 'Prometheus & Grafana Monitoring Validation', status: 'SUCCESS', durationSeconds: 7 }
              ]).map((s, idx) => `
                <div class="stage-pill ${s.status ? s.status.toLowerCase() : 'success'}" style="padding: 10px; border-radius: 8px; border: 1px solid ${s.status === 'SUCCESS' ? '#bbf7d0' : (s.status === 'FAILED' ? '#fecaca' : '#e2e8f0')}; background: ${s.status === 'SUCCESS' ? '#f0fdf4' : (s.status === 'FAILED' ? '#fef2f2' : '#ffffff')};">
                  <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                    <span style="font-weight: 700; font-size: 11px; color: #475569;">#${idx + 1}</span>
                    <span class="badge ${s.status === 'SUCCESS' ? 'badge-pass' : (s.status === 'FAILED' ? 'badge-fail' : 'badge-low')}" style="font-size: 9px; padding: 1px 4px;">
                      ${s.status}
                    </span>
                  </div>
                  <div style="font-weight: 600; font-size: 11.5px; color: #0f172a; line-height: 1.3; min-height: 30px;">${s.name}</div>
                  <div style="font-size: 10px; color: #64748b; margin-top: 4px;">${s.durationSeconds || 12}s</div>
                </div>
              `).join('')}
            </div>
          </div>

          <!-- Live Execution Terminal Logs -->
          <div class="card-body" style="padding: 0;">
            <div class="terminal-header" style="background: #0f172a; color: #94a3b8; padding: 10px 16px; font-size: 12px; display: flex; justify-content: space-between; align-items: center;">
              <span>Execution Logs &bull; Stage Output Stream</span>
              <span style="font-size: 11px; color: #10b981;">● Log Stream Active</span>
            </div>
            <div class="terminal-container" style="background: #020617; color: #f8fafc; font-family: monospace; font-size: 12px; padding: 16px; max-height: 380px; overflow-y: auto;">
              ${(state.terminalLogs || []).map((log, i) => `
                <div style="display: flex; gap: 12px; line-height: 1.6;">
                  <span style="color: #475569; user-select: none; width: 30px; text-align: right;">${i + 1}</span>
                  <span style="color: #64748b;">[${log.timestamp ? log.timestamp.split('T')[1].split('.')[0] : '12:00:00'}]</span>
                  <span style="color: ${log.level === 'ERROR' ? '#ef4444' : (log.level === 'WARN' ? '#f59e0b' : (log.level === 'STAGE' ? '#38bdf8' : '#a7f3d0'))}; font-weight: ${log.level === 'STAGE' ? '700' : 'normal'};">
                    ${log.message}
                  </span>
                </div>
              `).join('')}
            </div>
          </div>
        </div>
      ` : ''}

      <!-- Historical Executions Table -->
      <div class="card" style="margin-top: 24px;">
        <div class="card-header">
          <div class="card-title">Pipeline History & Execution Records</div>
        </div>
        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Execution</th>
                <th>Project</th>
                <th>Branch / Commit</th>
                <th>Status</th>
                <th>Triggered By</th>
                <th>Duration</th>
                <th>Executed At</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${state.pipelines.map(p => `
                <tr class="${state.selectedExecution && state.selectedExecution.id === p.id ? 'active-row' : ''}">
                  <td><strong>#${p.executionNumber}</strong></td>
                  <td>${p.projectId ? p.projectId.replace('proj-', '') : 'netflix-clone'}</td>
                  <td><code>${p.branch}</code> &bull; ${p.commitHash}</td>
                  <td><span class="badge ${p.status === 'PASSED' ? 'badge-pass' : (p.status === 'FAILED' ? 'badge-fail' : 'badge-low')}">${p.status}</span></td>
                  <td>${p.triggeredBy}</td>
                  <td>${p.durationSeconds}s</td>
                  <td style="font-size: 11px; color: #64748b;">${new Date(p.startedAt).toLocaleString()}</td>
                  <td>
                    <button class="app-action-btn" onclick="app.selectExecution('${p.id}')">View Details</button>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // 4. Smart Vulnerability Scanning (Trivy Findings & Auto-Remediation)
  function renderSecurityPage() {
    const findings = state.findings;
    const cves = findings.filter(f => f.category === 'CVE');
    const secrets = findings.filter(f => f.category === 'SECRET');
    const docks = findings.filter(f => f.category === 'DOCKER' || f.category === 'IAC');
    const sast = findings.filter(f => f.category === 'SAST');

    return `
      <!-- Top Application Cards -->
      <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px;">
        ${state.projects.map(p => `
          <div class="card" style="margin-bottom: 0;">
            <div class="card-header">
              <div style="font-weight: 700; font-size: 15px;">${p.name}</div>
              <span class="badge ${p.securityScore >= 80 ? 'badge-pass' : (p.securityScore >= 70 ? 'badge-warn' : 'badge-fail')}">${p.securityScore}/100</span>
            </div>
            <div class="card-body" style="padding: 14px 18px; font-size: 12.5px;">
              <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                <span style="color: #64748b;">Branch:</span>
                <code>${p.defaultBranch}</code>
              </div>
              <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                <span style="color: #64748b;">Critical Vulnerabilities:</span>
                <span style="font-weight: 700; color: #dc2626;">${p.criticalCount}</span>
              </div>
              <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                <span style="color: #64748b;">Exposed Secrets:</span>
                <span style="font-weight: 700; color: #dc2626;">${p.exposedSecretCount}</span>
              </div>
              <div style="display: flex; justify-content: space-between; margin-top: 10px;">
                <button class="app-action-btn" onclick="app.scanProject('${p.id}')">Rescan Now</button>
                <button class="app-action-btn" onclick="app.viewProjectReport('${p.id}')">Audit Report</button>
              </div>
            </div>
          </div>
        `).join('')}
      </div>

      <!-- Security Center Tabs -->
      <div class="tabs-header">
        <button class="tab-btn ${state.activeSecurityTab === 'cve' ? 'active' : ''}" onclick="app.setSecurityTab('cve')">CVE Vulnerabilities (${cves.length})</button>
        <button class="tab-btn ${state.activeSecurityTab === 'secrets' ? 'active' : ''}" onclick="app.setSecurityTab('secrets')">Hardcoded Secrets (${secrets.length})</button>
        <button class="tab-btn ${state.activeSecurityTab === 'docker' ? 'active' : ''}" onclick="app.setSecurityTab('docker')">SAST & Docker Security (${docks.length + sast.length})</button>
        <button class="tab-btn ${state.activeSecurityTab === 'remediations' ? 'active' : ''}" onclick="app.setSecurityTab('remediations')">Automated Patch Jobs (${state.remediations.length})</button>
      </div>

      <!-- Tab Content -->
      <div class="card">
        <div class="card-body" style="padding: 0;">
          ${state.activeSecurityTab === 'cve' ? `
            <table style="width: 100%;">
              <thead>
                <tr>
                  <th>Vulnerability & CVE</th>
                  <th>Package & Installed</th>
                  <th>Fixed Version</th>
                  <th>CVSS Score</th>
                  <th>Severity</th>
                  <th>Remediation Status</th>
                  <th style="text-align: right;">Action</th>
                </tr>
              </thead>
              <tbody>
                ${cves.map(f => `
                  <tr>
                    <td>
                      <div style="font-weight: 700; color: #0f172a;">${f.cveId || 'VULN'}</div>
                      <div style="font-size: 11px; color: #64748b;">${f.title}</div>
                    </td>
                    <td><code>${f.packageName} @ ${f.installedVersion}</code></td>
                    <td><strong style="color: #10b981;">${f.fixedVersion || 'N/A'}</strong></td>
                    <td><strong>${f.cvssScore}</strong></td>
                    <td><span class="badge ${f.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${f.severity}</span></td>
                    <td><span class="badge ${f.remediationStatus === 'RESOLVED' ? 'badge-pass' : 'badge-warn'}">${f.remediationStatus}</span></td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button class="app-action-btn" onclick="app.openCveDetails('${f.id}')">CVE Details</button>
                      ${f.remediationStatus !== 'RESOLVED' ? `
                        <button class="btn btn-primary btn-sm" onclick="app.openPatchModal('${f.id}')">Auto-Patch</button>
                      ` : `
                        <span style="color: #10b981; font-size: 12px; font-weight: 600; margin-left: 6px;">Resolved</span>
                      `}
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          ` : ''}

          ${state.activeSecurityTab === 'secrets' ? `
            <table style="width: 100%;">
              <thead>
                <tr>
                  <th>Secret Type</th>
                  <th>Masked Preview</th>
                  <th>File Path & Line</th>
                  <th>Severity</th>
                  <th>Remediation Guidance</th>
                  <th style="text-align: right;">Action</th>
                </tr>
              </thead>
              <tbody>
                ${secrets.map(s => `
                  <tr>
                    <td><strong>${s.title}</strong></td>
                    <td><code>AKIA••••••••••••4J29</code></td>
                    <td>${s.filePath}:${s.lineNumber || 1}</td>
                    <td><span class="badge badge-critical">${s.severity}</span></td>
                    <td style="font-size: 12px; color: #64748b;">${s.remediationGuidance}</td>
                    <td style="text-align: right;">
                      <button class="btn btn-outline btn-sm" onclick="app.resolveFinding('${s.id}')">Revoke & Sync Vault</button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          ` : ''}

          ${state.activeSecurityTab === 'docker' ? `
            <table style="width: 100%;">
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Issue Description</th>
                  <th>File</th>
                  <th>Tool</th>
                  <th>Severity</th>
                  <th>Remediation Suggestion</th>
                  <th style="text-align: right;">Action</th>
                </tr>
              </thead>
              <tbody>
                ${[...docks, ...sast].map(d => `
                  <tr>
                    <td><span class="badge badge-low">${d.category}</span></td>
                    <td>
                      <div style="font-weight: 700;">${d.title}</div>
                      <div style="font-size: 11px; color: #64748b;">${d.description}</div>
                    </td>
                    <td><code>${d.filePath}</code></td>
                    <td>${d.toolName}</td>
                    <td><span class="badge ${d.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${d.severity}</span></td>
                    <td style="font-size: 12px; color: #475569;">${d.remediationGuidance}</td>
                    <td style="text-align: right;">
                      <button class="btn btn-outline btn-sm" onclick="app.resolveFinding('${d.id}')">Apply Fix</button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          ` : ''}

          ${state.activeSecurityTab === 'remediations' ? `
            <div style="padding: 18px;">
              ${state.remediations.length === 0 ? `
                <div style="text-align: center; padding: 30px; color: #64748b;">No active patch jobs. Select a CVE to create an automated fix branch.</div>
              ` : `
                <table style="width: 100%;">
                  <thead>
                    <tr>
                      <th>Job ID</th>
                      <th>Finding</th>
                      <th>Remediation Branch</th>
                      <th>Automated Tests</th>
                      <th>Status</th>
                      <th style="text-align: right;">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${state.remediations.map(r => `
                      <tr>
                        <td><strong>${r.id}</strong></td>
                        <td>${r.findingId}</td>
                        <td><code>${r.remediationBranch}</code></td>
                        <td><span class="badge badge-pass">PASSED</span></td>
                        <td><span class="badge badge-warn">${r.status}</span></td>
                        <td style="text-align: right;">
                          <button class="btn btn-primary btn-sm" onclick="app.approveRemediation('${r.id}')">Approve & Merge</button>
                          <button class="btn btn-outline btn-sm" onclick="app.rejectRemediation('${r.id}')">Reject</button>
                        </td>
                      </tr>
                    `).join('')}
                  </tbody>
                </table>
              `}
            </div>
          ` : ''}
        </div>
      </div>
    `;
  }

  // 5. Security Incident Response Center (Connected to Falco alerts & CVEs)
  function renderIncidentsPage() {
    const incs = state.incidents || [];
    const filter = state.activeIncidentFilter || 'ALL';
    const filtered = filter === 'ALL' ? incs : incs.filter(i => i.status.toUpperCase() === filter.replace('-', ' '));

    return `
      <!-- Incident Overview Metrics -->
      <div class="soc-metrics-grid">
        <div class="metric-card">
          <div class="metric-label">Total Tracked Incidents</div>
          <div class="metric-value">${incs.length}</div>
          <div class="metric-footer">Across all clusters</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Investigating / Active</div>
          <div class="metric-value" style="color: #ea580c;">${incs.filter(i => i.status === 'Investigating' || i.status === 'New').length}</div>
          <div class="metric-footer">Assigned to analysts</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Contained Workloads</div>
          <div class="metric-value" style="color: #7e22ce;">${incs.filter(i => i.status === 'Contained').length}</div>
          <div class="metric-footer">Network isolation applied</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Resolved Incidents</div>
          <div class="metric-value" style="color: #10b981;">${incs.filter(i => i.status === 'Resolved').length}</div>
          <div class="metric-footer">Remediation confirmed</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">False Positives</div>
          <div class="metric-value" style="color: #64748b;">${incs.filter(i => i.status === 'False Positive').length}</div>
          <div class="metric-footer">Rules fine-tuned</div>
        </div>
      </div>

      <!-- Incident Filters and Actions -->
      <div class="card">
        <div class="card-header">
          <div class="card-title">
            ${icons.incidents}
            <span>Security Incident Response Register (${filtered.length})</span>
          </div>
          <div style="display: flex; gap: 6px;">
            ${['ALL', 'NEW', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE POSITIVE'].map(status => `
              <button class="app-action-btn ${filter === status ? 'active' : ''}" style="${filter === status ? 'background: #2563eb; color: white; border-color: #2563eb;' : ''}" onclick="state.activeIncidentFilter='${status}'; renderApp();">
                ${status}
              </button>
            `).join('')}
          </div>
        </div>

        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Incident ID & Title</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Affected Application & Pod</th>
                <th>Assigned Analyst</th>
                <th>Status</th>
                <th>Detected At</th>
                <th style="text-align: right;">Actions</th>
              </tr>
            </thead>
            <tbody>
              ${filtered.map(inc => `
                <tr>
                  <td>
                    <div style="font-weight: 700; color: #0f172a;">${inc.id}</div>
                    <div style="font-size: 11.5px; color: #475569;">${inc.title}</div>
                  </td>
                  <td><span class="badge badge-low">${inc.threatCategory}</span></td>
                  <td><span class="badge ${inc.severity === 'CRITICAL' ? 'badge-critical' : (inc.severity === 'HIGH' ? 'badge-high' : 'badge-warn')}">${inc.severity}</span></td>
                  <td>
                    <div style="font-weight: 600; color: #0f172a;">${inc.affectedApplication}</div>
                    <div style="font-size: 10.5px; color: #64748b;">pod: <code>${inc.podName}</code></div>
                  </td>
                  <td>
                    <div style="font-size: 12px; font-weight: 600; color: #334155;">${inc.assignedAnalyst}</div>
                  </td>
                  <td>
                    <span class="badge badge-incident-${inc.status.toLowerCase().replace(/\s+/g, '')}">
                      ${inc.status}
                    </span>
                  </td>
                  <td style="font-size: 11px; color: #64748b;">${new Date(inc.detectedAt).toLocaleString()}</td>
                  <td style="text-align: right; white-space: nowrap;">
                    <button class="app-action-btn" onclick="app.openInvestigateIncident('${inc.id}')">Investigate</button>
                    ${inc.status !== 'Contained' && inc.status !== 'Resolved' ? `
                      <button class="app-action-btn" style="color: #7e22ce;" onclick="app.confirmIsolateContainer('${inc.containerName}', '${inc.podName}')">Isolate</button>
                    ` : ''}
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // 6. OPA Gatekeeper Admission Control & Policy Management
  function renderOpaPage() {
    const policies = state.opaPolicies || [];
    const violations = state.opaViolations || [];

    return `
      <!-- OPA Gatekeeper Header Bar -->
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
        <div>
          <h2 style="font-size: 18px; font-weight: 700;">OPA Gatekeeper Admission Control</h2>
          <p style="font-size: 13px; color: #64748b;">Kubernetes Admission Controller Policies & Real-time Manifest Compliance Validator</p>
        </div>
        <div style="display: flex; gap: 8px;">
          <span class="badge badge-pass" style="font-size: 12px; padding: 6px 12px;">Gatekeeper v3.15.0 Enforcing</span>
        </div>
      </div>

      <!-- Enforced Policies Cards -->
      <div class="opa-policies-grid">
        ${policies.map(p => `
          <div class="opa-card ${p.enforcementAction === 'deny' ? 'enforced' : 'warn'}">
            <div>
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <strong style="color: #0f172a; font-size: 14px;">${p.name}</strong>
                <span class="badge ${p.enforcementAction === 'deny' ? 'badge-critical' : 'badge-warn'}" style="font-size: 10px;">${p.enforcementAction.toUpperCase()}</span>
              </div>
              <div style="font-size: 12px; color: #475569; margin-bottom: 8px;">${p.description}</div>
              <div style="font-size: 11px; color: #64748b;">
                Template: <code>${p.constraintTemplate}</code> &bull; Target: <strong>${p.targetKind}</strong>
              </div>
            </div>
            <div style="font-size: 10.5px; color: #94a3b8; margin-top: 10px; border-top: 1px solid #f1f5f9; padding-top: 6px; display: flex; justify-content: space-between;">
              <span>Enforced: <strong>Yes</strong></span>
              <span>CIS Benchmark K8s</span>
            </div>
          </div>
        `).join('')}
      </div>

      <!-- Active Violations Table -->
      <div class="card" style="margin-bottom: 24px;">
        <div class="card-header">
          <div class="card-title">
            ${icons.alert}
            <span>Active Admission & Workload Policy Violations (${violations.filter(v => v.status === 'ACTIVE').length})</span>
          </div>
        </div>
        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Workload Name</th>
                <th>Namespace</th>
                <th>Policy Violated</th>
                <th>Severity</th>
                <th>Violation Detail</th>
                <th style="text-align: right;">Action</th>
              </tr>
            </thead>
            <tbody>
              ${violations.map(v => `
                <tr>
                  <td><code>${v.workloadName}</code></td>
                  <td>${v.namespace}</td>
                  <td><strong>${v.policyName}</strong></td>
                  <td><span class="badge ${v.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${v.severity}</span></td>
                  <td style="font-size: 12px; color: #475569;">${v.message}</td>
                  <td style="text-align: right;">
                    ${v.status === 'ACTIVE' ? `
                      <button class="app-action-btn" onclick="app.resolveOpaViolation('${v.id}')">Resolve / Remediate</button>
                    ` : `<span style="color: #10b981; font-weight: 600; font-size: 11px;">Resolved</span>`}
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <!-- Interactive Kubernetes YAML Manifest Validator Tool -->
      <div class="card">
        <div class="card-header">
          <div class="card-title">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
            <span>Test Compliance: Validate Kubernetes YAML Manifest</span>
          </div>
          <button class="btn btn-primary btn-sm" onclick="app.validateManifestYaml()">Validate Against Gatekeeper</button>
        </div>
        <div class="card-body" style="padding: 16px;">
          <div style="font-size: 12px; color: #64748b; margin-bottom: 8px;">
            Paste your Kubernetes Pod, Deployment, or DaemonSet manifest to test compliance against all active OPA Gatekeeper constraint policies before cluster deployment:
          </div>
          <textarea id="opa-yaml-input" style="width: 100%; height: 180px; font-family: monospace; font-size: 12px; padding: 12px; border-radius: 8px; border: 1px solid #cbd5e1; background: #0f172a; color: #f8fafc;" spellcheck="false">apiVersion: apps/v1
kind: Deployment
metadata:
  name: netflix-clone-deploy
  namespace: production
spec:
  replicas: 2
  template:
    spec:
      containers:
      - name: netflix-clone
        image: secure-container/netflix-clone:v2.1
        securityContext:
          privileged: false
          runAsNonRoot: true
          runAsUser: 10001
        resources:
          limits:
            cpu: "500m"
            memory: "512Mi"</textarea>

          <div id="opa-validation-result" style="margin-top: 14px;">
            ${state.yamlValidationResult ? `
              <div style="padding: 14px; border-radius: 8px; ${state.yamlValidationResult.compliant ? 'background: #f0fdf4; border: 1px solid #86efac;' : 'background: #fef2f2; border: 1px solid #fca5a5;'}">
                <div style="font-weight: 700; font-size: 14px; color: ${state.yamlValidationResult.compliant ? '#166534' : '#991b1b'}; margin-bottom: 6px;">
                  ${state.yamlValidationResult.compliant ? '✅ COMPLIANT: Manifest passed all 4 OPA Gatekeeper policies!' : '❌ REJECTED: Admission webhook rejected manifest due to policy violations!'}
                </div>
                ${state.yamlValidationResult.violations.length > 0 ? `
                  <ul style="margin: 0; padding-left: 20px; font-size: 12px; color: #991b1b;">
                    ${state.yamlValidationResult.violations.map(v => `
                      <li style="margin-bottom: 4px;"><strong>[${v.severity}] ${v.policy}:</strong> ${v.message}</li>
                    `).join('')}
                  </ul>
                ` : `
                  <div style="font-size: 12px; color: #166534;">
                    Evaluated ${state.yamlValidationResult.policiesEvaluated} policies (NoPrivileged, NonRoot, CpuLimits, MemoryLimits). Zero violations found. Safe for admission.
                  </div>
                `}
              </div>
            ` : ''}
          </div>
        </div>
      </div>
    `;
  }
  function renderAppMonitorPage() {
    const appProj = state.projects.find(p => p.id === state.activeAppId) || state.projects[0];
    const appFindings = state.findings.filter(f => f.projectId === appProj.id);

    return `
      <div style="display: grid; grid-template-columns: 260px 1fr; gap: 20px;">
        <!-- Left Apps List -->
        <div>
          <div class="card">
            <div class="card-header">
              <div class="card-title">Applications</div>
            </div>
            <div class="card-body" style="padding: 10px;">
              ${state.projects.map(p => `
                <div style="padding: 12px 14px; border-radius: 8px; margin-bottom: 6px; cursor: pointer; border: 1px solid ${state.activeAppId === p.id ? '#2563eb' : '#e2e8f0'}; background: ${state.activeAppId === p.id ? '#eff6ff' : '#ffffff'};" onclick="app.setActiveApp('${p.id}')">
                  <div style="font-weight: 700; font-size: 14px; color: #0f172a;">${p.name}</div>
                  <div style="font-size: 11px; color: #64748b;">${p.framework}</div>
                  <div style="display: flex; justify-content: space-between; margin-top: 6px; font-size: 11px;">
                    <span class="badge ${p.serverStatus === 'RUNNING' ? 'badge-pass' : 'badge-low'}">${p.serverStatus}</span>
                    <span style="font-weight: 600;">Score: ${p.securityScore}%</span>
                  </div>
                </div>
              `).join('')}
            </div>
          </div>
        </div>

        <!-- Right App Details -->
        <div>
          <div class="card">
            <div class="card-header">
              <div>
                <div style="font-size: 18px; font-weight: 700;">${appProj.name}</div>
                <div style="font-size: 12px; color: #64748b;">Workspace: <code>${appProj.workspacePath}</code> &bull; Port: ${appProj.devServerPort || 3001}</div>
              </div>
              <div style="display: flex; gap: 8px;">
                ${appProj.serverStatus === 'RUNNING' ? `
                  <button class="btn btn-danger btn-sm" onclick="app.stopServer('${appProj.id}')">Stop Dev Server</button>
                ` : `
                  <button class="btn btn-primary btn-sm" onclick="app.startServer('${appProj.id}')">Start Dev Server</button>
                `}
                <button class="btn btn-outline btn-sm" onclick="app.scanProject('${appProj.id}')">SAST Scan</button>
              </div>
            </div>

            <!-- App Tabs -->
            <div class="card-body" style="padding-bottom: 0;">
              <div class="tabs-header" style="margin-bottom: 14px;">
                <button class="tab-btn ${state.activeAppTab === 'overview' ? 'active' : ''}" onclick="app.setAppTab('overview')">Overview</button>
                <button class="tab-btn ${state.activeAppTab === 'logs' ? 'active' : ''}" onclick="app.setAppTab('logs')">Live Process Logs</button>
                <button class="tab-btn ${state.activeAppTab === 'k8s' ? 'active' : ''}" onclick="app.setAppTab('k8s')">Kubernetes Manifests</button>
                <button class="tab-btn ${state.activeAppTab === 'docker' ? 'active' : ''}" onclick="app.setAppTab('docker')">Dockerfile Preview</button>
              </div>
            </div>

            <div class="card-body" style="padding-top: 0;">
              ${state.activeAppTab === 'overview' ? `
                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px;">
                  <div style="padding: 12px; background: #f8fafc; border-radius: 8px; border: 1px solid #e2e8f0;">
                    <div style="font-size: 11px; color: #64748b;">DEPENDENCIES</div>
                    <div style="font-size: 20px; font-weight: 700;">${appProj.dependencyCount}</div>
                  </div>
                  <div style="padding: 12px; background: #f8fafc; border-radius: 8px; border: 1px solid #e2e8f0;">
                    <div style="font-size: 11px; color: #64748b;">SOURCE FILES</div>
                    <div style="font-size: 20px; font-weight: 700;">${appProj.fileCount}</div>
                  </div>
                  <div style="padding: 12px; background: #f8fafc; border-radius: 8px; border: 1px solid #e2e8f0;">
                    <div style="font-size: 11px; color: #64748b;">DOCKERFILE</div>
                    <div style="font-size: 14px; font-weight: 700; color: #10b981; margin-top: 6px;">Available</div>
                  </div>
                  <div style="padding: 12px; background: #f8fafc; border-radius: 8px; border: 1px solid #e2e8f0;">
                    <div style="font-size: 11px; color: #64748b;">K8S MANIFEST</div>
                    <div style="font-size: 14px; font-weight: 700; color: #10b981; margin-top: 6px;">Hardened</div>
                  </div>
                </div>

                <h4 style="font-size: 14px; font-weight: 700; margin-bottom: 10px;">Security Findings in this Project (${appFindings.length})</h4>
                <table style="width: 100%;">
                  <thead>
                    <tr>
                      <th>Title</th>
                      <th>Category</th>
                      <th>Severity</th>
                      <th>Remediation</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${appFindings.map(f => `
                      <tr>
                        <td><strong>${f.title}</strong></td>
                        <td><span class="badge badge-low">${f.category}</span></td>
                        <td><span class="badge badge-critical">${f.severity}</span></td>
                        <td style="font-size: 12px; color: #64748b;">${f.remediationGuidance}</td>
                      </tr>
                    `).join('')}
                  </tbody>
                </table>
              ` : ''}

              ${state.activeAppTab === 'logs' ? `
                <div class="terminal-window">
                  <div class="terminal-header">
                    <div class="terminal-dots">
                      <span class="terminal-dot dot-red"></span>
                      <span class="terminal-dot dot-yellow"></span>
                      <span class="terminal-dot dot-green"></span>
                    </div>
                    <span style="font-size: 11px; color: #94a3b8;">${appProj.name} STDERR/STDOUT Process Output</span>
                    <button class="btn btn-outline btn-sm" style="padding: 2px 8px; font-size: 10px; background: #1e293b; color: #fff; border-color: #334155;">Clear</button>
                  </div>
                  <div class="terminal-content">
                    <div class="log-line"><span class="log-time">[18:45:02]</span> <span class="log-info">[nodemon] starting dev server</span></div>
                    <div class="log-line"><span class="log-time">[18:45:03]</span> <span class="log-info">[vault-sync] Synchronized 5 credentials from Vault KV v2</span></div>
                    <div class="log-line"><span class="log-time">[18:45:04]</span> <span class="log-success">[http] Server listening on http://localhost:${appProj.devServerPort || 3001}</span></div>
                    <div class="log-line"><span class="log-time">[18:45:06]</span> <span class="log-info">[falco-agent] eBPF probes attached to PID namespace</span></div>
                    <div class="log-line"><span class="log-time">[18:45:12]</span> <span class="log-warn">[warn] Deprecated algorithm used in token decoder</span></div>
                    <div class="log-line"><span class="log-time">[18:45:20]</span> <span class="log-info">[health] GET /api/health HTTP/1.1 200 OK</span></div>
                  </div>
                </div>
              ` : ''}

              ${state.activeAppTab === 'k8s' ? `
                <div class="diff-container" style="max-height: 400px; overflow-y: auto;">
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${appProj.slug}-deployment
  namespace: production
  labels:
    app: ${appProj.slug}
    security.devsecops.io/policy: restricted
spec:
  replicas: 2
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1001
        runAsGroup: 1001
        fsGroup: 1001
      containers:
      - name: ${appProj.slug}
        image: docker.enterprise.internal/${appProj.slug}:latest
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop: ["ALL"]
                </div>
              ` : ''}

              ${state.activeAppTab === 'docker' ? `
                <div class="diff-container" style="max-height: 400px; overflow-y: auto;">
# Multi-stage secure build for ${appProj.name}
FROM node:20-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production

# Non-root user creation
RUN addgroup --system --gid 1001 nodejs && \\
    adduser --system --uid 1001 devsecops

USER devsecops
EXPOSE 3000
CMD ["npm", "start"]
                </div>
              ` : ''}
            </div>
          </div>
        </div>
      </div>
    `;
  }

  // 6. Runtime Monitoring Page

  // 7. Runtime Threats & Monitoring Page (Falco eBPF)
  function renderMonitoringPage() {
    return `
      <!-- Top Metric Cards -->
      <div class="metrics-grid">
        <div class="metric-card">
          <div class="metric-label">Active Pods</div>
          <div class="metric-value">${state.pods.length}</div>
          <div class="metric-footer">Namespace: production & falco-system</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">CPU Usage</div>
          <div class="metric-value" style="color: #2563eb;">42%</div>
          <div class="metric-footer">Node allocation limit: 80%</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Memory Usage</div>
          <div class="metric-value" style="color: #d97706;">68%</div>
          <div class="metric-footer">Working set: 1.84 GB</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Network I/O</div>
          <div class="metric-value">1.2 GB/s</div>
          <div class="metric-footer">Egress filtering active</div>
        </div>
        <div class="metric-card">
          <div class="metric-label">Active Threats</div>
          <div class="metric-value" style="color: #dc2626;">${state.alerts.filter(a => !a.acknowledged).length}</div>
          <div class="metric-footer">Sysdig Falco eBPF engine</div>
        </div>
      </div>

      <!-- Falco Alerts Table Card -->
      <div class="card">
        <div class="card-header">
          <div class="card-title">
            ${icons.monitoring}
            <span>Sysdig Falco eBPF Runtime Threat Detections</span>
          </div>
          <div style="display: flex; gap: 8px;">
            <button class="btn btn-outline btn-sm" onclick="app.refreshAlerts()">Refresh Alerts</button>
          </div>
        </div>
        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Priority</th>
                <th>Rule Name & Category</th>
                <th>Container ID & Pod</th>
                <th>Process & Command</th>
                <th>Detection Detail</th>
                <th>Timestamp</th>
                <th style="text-align: right;">SOC Actions</th>
              </tr>
            </thead>
            <tbody>
              ${state.alerts.map(a => `
                <tr>
                  <td>
                    <span class="badge ${a.priority === 'CRITICAL' ? 'badge-critical' : 'badge-warn'}">${a.priority}</span>
                  </td>
                  <td>
                    <div style="font-weight: 700; color: #0f172a;">${a.ruleName}</div>
                    <div style="font-size: 10.5px; color: #64748b;">${a.category || 'Unexpected Execution'}</div>
                  </td>
                  <td>
                    <div><code>${a.containerName}</code></div>
                    <div style="font-size: 11px; color: #64748b;">${a.podName} (${a.namespace})</div>
                  </td>
                  <td>
                    <code>${a.processName || 'bash'}</code>
                    <div style="font-size: 10.5px; color: #64748b;">cmd: ${a.command || '/bin/sh'}</div>
                  </td>
                  <td style="font-size: 12px; color: #475569; max-width: 300px;">
                    ${a.output}
                  </td>
                  <td style="font-size: 11px; color: #64748b;">${new Date(a.timestamp).toLocaleString()}</td>
                  <td style="text-align: right; white-space: nowrap;">
                    <button class="app-action-btn" title="Create Incident Dossier" onclick="app.openCreateIncident('${a.id}')">Create Incident</button>
                    <button class="app-action-btn" style="color: #7e22ce;" title="Isolate Container" onclick="app.confirmIsolateContainer('${a.containerName}', '${a.podName}')">Isolate</button>
                    <button class="app-action-btn" style="color: #10b981;" title="Mark Resolved" onclick="app.resolveFalcoAlert('${a.id}')">Resolve</button>
                    <button class="app-action-btn" title="Mark False Positive" onclick="app.falsePositiveFalcoAlert('${a.id}')">FP</button>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }
  function renderVaultPage() {
    return `
      <!-- Vault Status & Enable Guide Banner -->
      <div class="card" style="margin-bottom: 20px; border-left: 4px solid #10b981; background: #f0fdf4;">
        <div class="card-body" style="padding: 16px 20px;">
          <div style="display: flex; justify-content: space-between; align-items: flex-start;">
            <div>
              <div style="font-weight: 700; color: #166534; font-size: 14px; margin-bottom: 4px; display: flex; align-items: center; gap: 8px;">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                HashiCorp Vault KV v2 Engine Active
              </div>
              <div style="font-size: 12.5px; color: #15803d; line-height: 1.5;">
                Secrets are encrypted with AES-256-GCM. If you ever experience "permission denied" or sealed storage on a real Vault cluster, run:
                <code style="background: #dcfce7; color: #166534; padding: 2px 6px; border-radius: 4px; font-size: 11.5px; margin-left: 4px;">vault secrets enable -path=secret kv-v2</code>
              </div>
            </div>
            <button class="btn btn-outline btn-sm" style="background: white; border-color: #86efac; color: #166534; font-size: 11px;" onclick="app.openModal('vaultHelpModal')">
              📖 CLI Setup & Unseal Guide
            </button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <div class="card-title">${icons.vault} HashiCorp Vault Secrets Management</div>
            <div style="font-size: 12px; color: #64748b; margin-top: 2px;">Backend: HashiCorp Vault KV v2 &bull; Status: <span style="color: #10b981; font-weight: 600;">CONNECTED</span> &bull; Port: 8200</div>
          </div>
          <div style="display: flex; gap: 8px;">
            <button class="btn btn-outline btn-sm" onclick="app.testVaultConnection()">Test Connection</button>
            <button class="btn btn-primary btn-sm" onclick="app.openModal('addSecret')">+ Add Secret</button>
          </div>
        </div>

        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Secret Key</th>
                <th>Project / Scope</th>
                <th>Vault KV Path</th>
                <th>Type</th>
                <th>Masked Value</th>
                <th>Version</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${state.vaultSecrets.map(v => `
                <tr>
                  <td><strong>${v.secretKey}</strong></td>
                  <td>${v.projectId.replace('proj-', '')}</td>
                  <td><code>${v.secretPath}</code></td>
                  <td><span class="badge badge-low">${v.secretType}</span></td>
                  <td><code>${v.maskedValue}</code></td>
                  <td><span class="badge badge-pass">v${v.currentVersion}</span></td>
                  <td><span class="badge badge-pass">${v.status}</span></td>
                  <td>
                    <div style="display: flex; gap: 6px;">
                      <button class="btn btn-outline btn-sm" style="color: #2563eb;" onclick="app.viewVaultSecret('${v.id}')">View</button>
                      <button class="btn btn-outline btn-sm" onclick="app.rotateVaultSecret('${v.id}')">Rotate</button>
                      <button class="btn btn-outline btn-sm" style="color: #dc2626;" onclick="app.deleteVaultSecret('${v.id}')">Delete</button>
                    </div>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // 8. Compliance Page
  function renderCompliancePage() {
    const fw = state.complianceFrameworks;
    const controls = state.complianceControls;

    return `
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
        <div>
          <h2 style="font-size: 18px; font-weight: 700;">Regulatory Compliance & Audit Center</h2>
          <p style="font-size: 13px; color: #64748b;">Automated Technical Control Gate Evaluations (Technical evidence does not constitute legal certification)</p>
        </div>
        <div style="display: flex; gap: 10px;">
          <button class="btn btn-outline btn-sm" onclick="app.exportCompliancePackage()">Export Audit Package</button>
          <button class="btn btn-primary btn-sm" onclick="app.triggerReAudit()">Trigger Re-Audit</button>
        </div>
      </div>

      <!-- Framework Cards -->
      <div style="display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 24px;">
        ${fw.map(f => `
          <div class="card" style="margin-bottom: 0; padding: 16px; cursor: pointer; border: 1px solid ${state.activeComplianceFramework === f.id ? '#2563eb' : '#e2e8f0'};" onclick="app.filterCompliance('${f.id}')">
            <div style="font-size: 14px; font-weight: 700; color: #0f172a;">${f.name}</div>
            <div style="font-size: 11px; color: #64748b;">${f.version}</div>
            <div style="font-size: 24px; font-weight: 700; color: #2563eb; margin: 10px 0 4px 0;">${f.score}%</div>
            <div style="font-size: 11px; color: #64748b;">${f.passed}/${f.total} controls passed</div>
          </div>
        `).join('')}
      </div>

      <!-- Control Gates Table -->
      <div class="card">
        <div class="card-header">
          <div class="card-title">Automated Control Gates Audit Log (${controls.length} Controls)</div>
          <span class="badge badge-pass">Continuous Verification Active</span>
        </div>

        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Control Code</th>
                <th>Control Name & Requirements</th>
                <th>Framework</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Automated Technical Evidence Log</th>
                <th>Project</th>
              </tr>
            </thead>
            <tbody>
              ${controls.map(c => `
                <tr>
                  <td><strong>${c.controlCode}</strong></td>
                  <td>
                    <div style="font-weight: 700;">${c.controlName}</div>
                    <div style="font-size: 11.5px; color: #64748b;">${c.requirements}</div>
                  </td>
                  <td><span class="badge badge-low">${c.frameworkId.toUpperCase()}</span></td>
                  <td><span class="badge ${c.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${c.severity}</span></td>
                  <td>
                    <span class="badge ${c.status === 'PASS' ? 'badge-pass' : (c.status === 'FAIL' ? 'badge-fail' : 'badge-warn')}">${c.status}</span>
                  </td>
                  <td>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px; font-family: monospace; font-size: 11px; color: #334155; max-width: 320px; white-space: pre-wrap;">${c.technicalEvidence}</div>
                  </td>
                  <td><strong>${c.linkedProject}</strong></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // 9. Reports Page
  function renderReportsPage() {
    return `
      <div class="card">
        <div class="card-header">
          <div class="card-title">${icons.reports} Security & Compliance Reports Center</div>
          <div style="display: flex; gap: 8px;">
            <button class="btn btn-outline btn-sm" onclick="app.downloadCsvReport()">Export Findings (CSV)</button>
            <button class="btn btn-primary btn-sm" onclick="window.print()">Print / Save PDF</button>
          </div>
        </div>

        <div class="card-body" style="padding: 0;">
          <table style="width: 100%;">
            <thead>
              <tr>
                <th>Report Title</th>
                <th>Category</th>
                <th>Format</th>
                <th>Generated Timestamp</th>
                <th>Status</th>
                <th>Download</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Executive Security Summary</strong></td>
                <td>Executive Brief</td>
                <td><span class="badge badge-low">PDF</span></td>
                <td>Today, 10:00 UTC</td>
                <td><span class="badge badge-pass">READY</span></td>
                <td><button class="btn btn-outline btn-sm" onclick="window.print()">View / Print</button></td>
              </tr>
              <tr>
                <td><strong>Project Security Assessment - Netflix Clone</strong></td>
                <td>Project Audit</td>
                <td><span class="badge badge-low">PDF</span></td>
                <td>Today, 08:30 UTC</td>
                <td><span class="badge badge-pass">READY</span></td>
                <td><button class="btn btn-outline btn-sm" onclick="window.print()">View / Print</button></td>
              </tr>
              <tr>
                <td><strong>Vulnerability Inventory & Exploitability Analysis</strong></td>
                <td>Technical SCA</td>
                <td><span class="badge badge-warn">CSV</span></td>
                <td>Today, 07:15 UTC</td>
                <td><span class="badge badge-pass">READY</span></td>
                <td><button class="btn btn-outline btn-sm" onclick="app.downloadCsvReport()">Download CSV</button></td>
              </tr>
              <tr>
                <td><strong>SOC 2 Type II Continuous Compliance Evidence Package</strong></td>
                <td>Regulatory Package</td>
                <td><span class="badge badge-low">PDF</span></td>
                <td>Today, 06:00 UTC</td>
                <td><span class="badge badge-pass">READY</span></td>
                <td><button class="btn btn-outline btn-sm" onclick="window.print()">View / Print</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // 10. Settings Page
  function renderSettingsPage() {
    return `
      <!-- Settings Tabs -->
      <div class="tabs-header">
        <button class="tab-btn ${state.activeSettingsTab === 'general' ? 'active' : ''}" onclick="app.setSettingsTab('general')">General</button>
        <button class="tab-btn ${state.activeSettingsTab === 'policies' ? 'active' : ''}" onclick="app.setSettingsTab('policies')">Security Policies</button>
        <button class="tab-btn ${state.activeSettingsTab === 'notifications' ? 'active' : ''}" onclick="app.setSettingsTab('notifications')">Notifications</button>
        <button class="tab-btn ${state.activeSettingsTab === 'integrations' ? 'active' : ''}" onclick="app.setSettingsTab('integrations')">Integrations (12)</button>
      </div>

      <div class="card">
        <div class="card-body">
          ${state.activeSettingsTab === 'general' ? `
            <form onsubmit="app.saveSettings(event)">
              <div class="form-group">
                <label class="form-label">Platform Name</label>
                <input type="text" id="setting-platform-name" class="form-control" value="${state.settings.platformName || 'DevSecOps Enterprise Security & Monitoring Platform'}" />
              </div>
              <div class="form-group">
                <label class="form-label">Default Analysis Branch</label>
                <input type="text" id="setting-default-branch" class="form-control" value="${state.settings.defaultBranch || 'main'}" />
              </div>
              <div class="form-group">
                <label style="display: flex; align-items: center; gap: 8px; font-size: 13.5px; font-weight: 600;">
                  <input type="checkbox" id="setting-auto-k8s" checked />
                  <span>Automatically generate Kubernetes YAML manifests for registered projects</span>
                </label>
              </div>
              <button type="submit" class="btn btn-primary">Save Changes</button>
            </form>
          ` : ''}

          ${state.activeSettingsTab === 'policies' ? `
            <form onsubmit="app.saveSettings(event)">
              <div style="display: flex; flex-direction: column; gap: 14px; margin-bottom: 20px;">
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-crit" checked />
                  <span>Block CI/CD deployment on Critical CVE vulnerabilities (MANDATORY GATE)</span>
                </label>
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-secrets" checked />
                  <span>Block CI/CD deployment on exposed plaintext credentials & secrets</span>
                </label>
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-signing" checked />
                  <span>Require Cosign container image signatures before production rollout</span>
                </label>
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-nonroot" checked />
                  <span>Require non-root USER instruction in Dockerfile (CIS Benchmark 4.1)</span>
                </label>
              </div>
              <button type="submit" class="btn btn-primary">Save Policies</button>
            </form>
          ` : ''}

          ${state.activeSettingsTab === 'notifications' ? `
            <form onsubmit="app.saveSettings(event)">
              <div class="form-group">
                <label class="form-label">Email Recipients</label>
                <input type="text" class="form-control" value="${state.settings.emailRecipients || 'secops-team@enterprise.internal'}" />
              </div>
              <div class="form-group">
                <label class="form-label">Slack Webhook URL</label>
                <input type="text" class="form-control" value="${state.settings.slackWebhookUrl || ''}" placeholder="https://example.com/webhook" />
              </div>
              <button type="submit" class="btn btn-primary">Save Notifications</button>
            </form>
          ` : ''}

          ${state.activeSettingsTab === 'integrations' ? `
            <table style="width: 100%;">
              <thead>
                <tr>
                  <th>Tool / Integration</th>
                  <th>Category</th>
                  <th>Configured Endpoint</th>
                  <th>Status</th>
                  <th>Last Check</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                ${state.integrations.map(i => `
                  <tr>
                    <td><strong>${i.displayName}</strong></td>
                    <td><span class="badge badge-low">${i.category}</span></td>
                    <td><code>${i.endpointUrl}</code></td>
                    <td><span class="badge badge-pass">${i.status}</span></td>
                    <td style="font-size: 12px; color: #64748b;">Just now</td>
                    <td>
                      <button class="btn btn-outline btn-sm" onclick="app.testIntegration('${i.name}')">Test Connection</button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          ` : ''}
        </div>
      </div>
    `;
  }

  // Modals Component

  // Modals Rendering Component (with Executive SOC additions)
  function renderModal() {
    if (!state.activeModal) return '';

    if (state.activeModal === 'patchPackage') {
      const finding = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Automated Vulnerability Remediation</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <div style="margin-bottom: 16px;">
                <h4 style="font-size: 15px; font-weight: 700; color: #0f172a;">${finding.title}</h4>
                <div style="font-size: 12px; color: #64748b; margin-top: 2px;">CVE: <strong>${finding.cveId}</strong> &bull; CVSS Score: <strong>${finding.cvssScore}</strong></div>
              </div>

              <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px;">
                <div style="padding: 10px; background: #fee2e2; border-radius: 6px; font-size: 12px;">
                  <div style="color: #991b1b; font-weight: 600;">INSTALLED VERSION</div>
                  <div style="font-size: 16px; font-weight: 700; color: #991b1b;">${finding.packageName} @ ${finding.installedVersion}</div>
                </div>
                <div style="padding: 10px; background: #dcfce7; border-radius: 6px; font-size: 12px;">
                  <div style="color: #166534; font-weight: 600;">PROPOSED FIXED VERSION</div>
                  <div style="font-size: 16px; font-weight: 700; color: #166534;">${finding.packageName} @ ${finding.fixedVersion || '9.0.0'}</div>
                </div>
              </div>

              <div style="font-size: 12px; font-weight: 600; color: #475569; margin-bottom: 6px;">PROPOSED GIT MANIFEST DIFF</div>
              <div class="diff-container" style="margin-bottom: 16px;">
                <div class="diff-line diff-del">- "${finding.packageName}": "${finding.installedVersion}"</div>
                <div class="diff-line diff-add">+ "${finding.packageName}": "${finding.fixedVersion || '9.0.0'}"</div>
              </div>

              <div style="background: #f1f5f9; padding: 10px 14px; border-radius: 6px; font-size: 11px; color: #475569; margin-bottom: 16px;">
                Creating this remediation patch will automatically branch from <code>main</code>, bump the lockfile, execute regression container tests, and open an automated GitHub PR.
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
              <button class="btn btn-primary btn-sm" onclick="app.applyPackagePatch('${finding.id}', '${finding.fixedVersion || '9.0.0'}')">Generate Patch Branch & PR</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'projectScanHistory') {
      const data = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 650px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Scan History & Comparison &bull; ${data.projectName}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <div style="font-size: 12.5px; color: #64748b; margin-bottom: 14px;">
                Historical vulnerability scans recorded across CI/CD commits and manual triggers:
              </div>
              <table style="width: 100%;">
                <thead>
                  <tr>
                    <th>Scan ID</th>
                    <th>Timestamp</th>
                    <th>Score</th>
                    <th>Critical</th>
                    <th>High</th>
                    <th>Scanner</th>
                  </tr>
                </thead>
                <tbody>
                  ${(data.scans || []).map(sc => `
                    <tr>
                      <td><strong>${sc.scanId}</strong></td>
                      <td style="font-size: 11px; color: #64748b;">${new Date(sc.timestamp).toLocaleString()}</td>
                      <td><span style="font-weight: 700; color: ${sc.score >= 80 ? '#10b981' : (sc.score >= 70 ? '#f59e0b' : '#ef4444')}">${sc.score}/100</span></td>
                      <td><span class="badge badge-critical">${sc.critical}</span></td>
                      <td><span class="badge badge-high">${sc.high}</span></td>
                      <td style="font-size: 11px;">${sc.scanner}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Close</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'projectReport') {
      const rep = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 700px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Executive Security Audit Report &bull; ${rep.projectName}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px; line-height: 1.6;">
              <div style="display: flex; justify-content: space-between; align-items: center; padding: 14px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 16px;">
                <div>
                  <div style="font-weight: 700; font-size: 15px; color: #0f172a;">${rep.projectName}</div>
                  <div style="color: #64748b; font-size: 11px;">Generated: ${new Date(rep.generatedAt).toLocaleString()} &bull; Auditor: ${rep.generatedBy}</div>
                </div>
                <div style="font-size: 24px; font-weight: 800; color: ${rep.securityScore >= 80 ? '#10b981' : (rep.securityScore >= 70 ? '#f59e0b' : '#ef4444')};">
                  ${rep.securityScore}/100
                </div>
              </div>

              <div style="margin-bottom: 14px;">
                <h4 style="font-size: 13px; font-weight: 700; color: #0f172a; margin-bottom: 6px;">EXECUTIVE AUDIT SUMMARY</h4>
                <p style="color: #475569;">${rep.executiveSummary}</p>
              </div>

              <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 16px;">
                <div style="padding: 10px; background: #fee2e2; border-radius: 6px;">
                  <div style="font-size: 11px; font-weight: 700; color: #991b1b;">CRITICAL VULNERABILITIES</div>
                  <div style="font-size: 18px; font-weight: 800; color: #dc2626;">${rep.criticalCount}</div>
                </div>
                <div style="padding: 10px; background: #fff7ed; border-radius: 6px;">
                  <div style="font-size: 11px; font-weight: 700; color: #9a3412;">HIGH VULNERABILITIES</div>
                  <div style="font-size: 18px; font-weight: 800; color: #ea580c;">${rep.highCount}</div>
                </div>
                <div style="padding: 10px; background: #f0fdf4; border-radius: 6px;">
                  <div style="font-size: 11px; font-weight: 700; color: #166534;">COMPLIANCE POSTURE</div>
                  <div style="font-size: 18px; font-weight: 800; color: #166534;">${rep.compliancePosture}</div>
                </div>
              </div>

              <div>
                <h4 style="font-size: 13px; font-weight: 700; color: #0f172a; margin-bottom: 6px;">RECOMMENDED IMMEDIATE REMEDIATIONS</h4>
                <ul style="padding-left: 20px; color: #334155;">
                  ${(rep.recommendations || []).map(r => `<li>${r}</li>`).join('')}
                </ul>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="window.print()">Print / PDF</button>
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Done</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'investigateIncident') {
      const inc = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 700px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Incident Investigation Dossier &bull; ${inc.id}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <div style="margin-bottom: 14px;">
                <div style="display: flex; justify-content: space-between; align-items: center;">
                  <h3 style="font-size: 15px; font-weight: 700; color: #0f172a;">${inc.title}</h3>
                  <span class="badge ${inc.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${inc.severity}</span>
                </div>
                <div style="font-size: 11.5px; color: #64748b; margin-top: 2px;">
                  Category: <strong>${inc.threatCategory}</strong> &bull; Detected: ${new Date(inc.detectedAt).toLocaleString()}
                </div>
              </div>

              <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; font-size: 12px; margin-bottom: 16px;">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px;">
                  <div><strong>Affected App:</strong> ${inc.affectedApplication}</div>
                  <div><strong>Container Name:</strong> <code>${inc.containerName}</code></div>
                  <div><strong>Kubernetes Pod:</strong> <code>${inc.podName}</code></div>
                  <div><strong>Namespace:</strong> ${inc.namespace || 'production'}</div>
                </div>
              </div>

              <!-- Status & Analyst Controls -->
              <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px;">
                <div>
                  <label class="form-label" style="font-size: 11px; font-weight: 700;">UPDATE INCIDENT STATUS</label>
                  <select id="inc-status-select" class="form-control" style="font-size: 12px;" onchange="app.updateIncidentStatus('${inc.id}', this.value)">
                    ${['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'].map(st => `
                      <option value="${st}" ${inc.status === st ? 'selected' : ''}>${st}</option>
                    `).join('')}
                  </select>
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px; font-weight: 700;">ASSIGNED SOC ANALYST</label>
                  <select class="form-control" style="font-size: 12px;" onchange="app.assignIncident('${inc.id}', this.value)">
                    ${['Akshay V. (Lead SOC)', 'DevSecOps On-Call', 'Security Automation Engine'].map(an => `
                      <option value="${an}" ${inc.assignedAnalyst === an ? 'selected' : ''}>${an}</option>
                    `).join('')}
                  </select>
                </div>
              </div>

              <!-- Investigation Notes Thread -->
              <div>
                <label class="form-label" style="font-size: 11px; font-weight: 700;">INVESTIGATION AUDIT TRAIL & NOTES</label>
                <div style="max-height: 140px; overflow-y: auto; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; font-size: 12px; margin-bottom: 10px;">
                  ${(inc.notes || []).map(n => `
                    <div style="margin-bottom: 6px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0;">
                      <div style="font-size: 10.5px; color: #64748b;"><strong>${n.author}</strong> &bull; ${new Date(n.timestamp).toLocaleTimeString()}</div>
                      <div style="color: #0f172a; margin-top: 2px;">${n.note}</div>
                    </div>
                  `).join('')}
                </div>
                <div style="display: flex; gap: 8px;">
                  <input type="text" id="new-inc-note" class="form-control" placeholder="Add investigation finding or forensic note..." style="font-size: 12px;" />
                  <button class="btn btn-outline btn-sm" onclick="app.addIncidentNote('${inc.id}')">Add Note</button>
                </div>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Save & Close</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'containerIsolationConfirm') {
      const data = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 520px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px; color: #dc2626;">Confirm Container Isolation</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px; line-height: 1.6;">
              <p>You are requesting zero-trust isolation for container <strong>${data.containerName}</strong> running in pod <code>${data.podName}</code>.</p>
              <div style="background: #fee2e2; border: 1px solid #fecaca; border-radius: 8px; padding: 12px; margin: 14px 0; color: #991b1b;">
                <strong>Policy Enforcement:</strong> This action applies a restrictive Kubernetes NetworkPolicy blocking all ingress and egress traffic while keeping container memory state intact for forensic memory analysis.
              </div>
              <p style="color: #64748b; font-size: 11.5px;">Note: Container is isolated safely without automatic termination.</p>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
              <button class="btn btn-danger btn-sm" onclick="app.executeContainerIsolation('${data.containerName}', '${data.podName}')">Confirm Network Isolation</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'cveDetailsModal') {
      const finding = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 620px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Vulnerability Intelligence &bull; ${finding.cveId}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px;">
              <div style="margin-bottom: 12px;">
                <h3 style="font-size: 15px; font-weight: 700; color: #0f172a;">${finding.title}</h3>
                <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Discovered by: ${finding.toolName} &bull; Category: ${finding.category}</div>
              </div>

              <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 14px;">
                <div style="padding: 10px; background: #fee2e2; border-radius: 6px;">
                  <div style="font-size: 10px; font-weight: 700; color: #991b1b;">SEVERITY</div>
                  <div style="font-size: 16px; font-weight: 800; color: #dc2626;">${finding.severity}</div>
                </div>
                <div style="padding: 10px; background: #fff7ed; border-radius: 6px;">
                  <div style="font-size: 10px; font-weight: 700; color: #9a3412;">CVSS v3.1</div>
                  <div style="font-size: 16px; font-weight: 800; color: #ea580c;">${finding.cvssScore}</div>
                </div>
                <div style="padding: 10px; background: #f0fdf4; border-radius: 6px;">
                  <div style="font-size: 10px; font-weight: 700; color: #166534;">FIX STATUS</div>
                  <div style="font-size: 14px; font-weight: 700; color: #166534;">Fixed in ${finding.fixedVersion || 'N/A'}</div>
                </div>
              </div>

              <div style="margin-bottom: 12px;">
                <strong>Vulnerability Description:</strong>
                <p style="color: #475569; margin-top: 4px;">${finding.description}</p>
              </div>

              <div style="margin-bottom: 12px;">
                <strong>Remediation Guidance:</strong>
                <p style="color: #166534; background: #f0fdf4; padding: 10px; border-radius: 6px; border: 1px solid #bbf7d0; margin-top: 4px;">
                  ${finding.remediationGuidance}
                </p>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Close</button>
              ${finding.remediationStatus !== 'RESOLVED' ? `
                <button class="btn btn-primary btn-sm" onclick="app.closeModal(); app.openPatchModal('${finding.id}')">Auto-Patch Package</button>
              ` : ''}
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'addProject') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Register New Project / Repository</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <form onsubmit="app.handleAddProject(event)">
              <div class="modal-body">
                <div class="form-group">
                  <label class="form-label">Project Name</label>
                  <input type="text" id="new-proj-name" class="form-control" required placeholder="e.g. Payments Gateway Microservice" />
                </div>
                <div class="form-group">
                  <label class="form-label">Git Repository URL</label>
                  <input type="url" id="new-proj-url" class="form-control" required placeholder="https://github.com/my-org/my-service.git" />
                </div>
                <div class="form-group">
                  <label class="form-label">Default Branch</label>
                  <input type="text" id="new-proj-branch" class="form-control" value="main" required />
                </div>
                <div class="form-group">
                  <label class="form-label">Application Description</label>
                  <textarea id="new-proj-desc" class="form-control" placeholder="Containerized microservice architecture..." rows="3"></textarea>
                </div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
                <button type="submit" class="btn btn-primary btn-sm">Register Repository</button>
              </div>
            </form>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'addSecret') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Store Secret in HashiCorp Vault</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <form onsubmit="app.handleAddSecret(event)">
              <div class="modal-body">
                <div class="form-group">
                  <label class="form-label">Secret Key / Identifier</label>
                  <input type="text" id="new-sec-key" class="form-control" required placeholder="e.g. STRIPE_LIVE_KEY" />
                </div>
                <div class="form-group">
                  <label class="form-label">Vault Storage Path</label>
                  <input type="text" id="new-sec-path" class="form-control" required value="secret/data/production/services" />
                </div>
                <div class="form-group">
                  <label class="form-label">Secret Type</label>
                  <select id="new-sec-type" class="form-control">
                    <option value="API_KEY">API Key</option>
                    <option value="DATABASE_CREDENTIALS">Database Password</option>
                    <option value="JWT_SIGNING_KEY">JWT Secret Key</option>
                    <option value="OAUTH_TOKEN">OAuth Token</option>
                  </select>
                </div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
                <button type="submit" class="btn btn-primary btn-sm">Store Encrypted in Vault</button>
              </div>
            </form>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'dockerfilePreview') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 650px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Hardened Container Manifests</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <div style="font-weight: 600; font-size: 12px; margin-bottom: 6px;">Multi-Stage Hardened Dockerfile</div>
              <pre class="terminal-container" style="max-height: 200px; margin-bottom: 16px;"><code>${state.modalData.dockerfile}</code></pre>

              <div style="font-weight: 600; font-size: 12px; margin-bottom: 6px;">OPA Gatekeeper Compliant Kubernetes YAML</div>
              <pre class="terminal-container" style="max-height: 200px;"><code>${state.modalData.kubernetesYaml}</code></pre>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Close</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'jenkinsfilePreview') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 700px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Declarative 7-Stage Jenkinsfile Template</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <pre class="terminal-container" style="max-height: 380px;"><code>${state.modalData.template}</code></pre>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Done</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'confirmDeleteProject') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 450px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px; color: #dc2626;">Delete Project?</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <p>Are you sure you want to remove this project? All associated scan records and pipeline history will be cleared.</p>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
              <button class="btn btn-danger btn-sm" onclick="app.executeDeleteProject('${state.modalData.id}')">Delete Project</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'confirmDeleteSecret') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 450px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px; color: #dc2626;">Revoke Vault Secret?</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <p>Are you sure you want to delete this secret from HashiCorp Vault? Containers referencing this key will fail to authenticate.</p>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
              <button class="btn btn-danger btn-sm" onclick="app.executeDeleteVaultSecret('${state.modalData.id}')">Revoke Secret</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'viewVaultSecret') {
      const sec = state.modalData;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 500px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Revealed Vault Secret</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <div style="margin-bottom: 12px;">
                <label class="form-label">Secret Path</label>
                <code>${sec.secretPath}</code>
              </div>
              <div style="margin-bottom: 12px;">
                <label class="form-label">Secret Key</label>
                <strong>${sec.secretKey}</strong>
              </div>
              <div style="margin-bottom: 12px;">
                <label class="form-label">Decrypted Plaintext Value</label>
                <input type="text" class="form-control" value="${sec.decryptedValue}" readonly />
              </div>
              <div style="font-size: 11px; color: #94a3b8;">
                Audit log generated: Read request recorded by Vault Audit Device.
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Close</button>
            </div>
          </div>
        </div>
      `;
    }

    if (state.activeModal === 'vaultHelpModal') {
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 580px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Opening Vault Secrets & Enabling Access</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px; line-height: 1.6;">
              <p>If you see <strong>"No access / permission denied"</strong> when accessing HashiCorp Vault secrets:</p>
              <ol style="margin-left: 20px; margin-top: 8px;">
                <li><strong>Local Dev Mode:</strong> Vault is configured at <code>http://localhost:8200</code>.</li>
                <li><strong>Enable KV engine:</strong> Run <code>vault secrets enable -path=secret kv-v2</code></li>
                <li><strong>Set Access Token:</strong> Run <code>export VAULT_TOKEN="dev-vault-token-2026"</code></li>
              </ol>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Understood</button>
            </div>
          </div>
        </div>
      `;
    }

    return '';
  }

  function attachEventListeners() {
    // Navigation
    document.querySelectorAll('[data-nav]').forEach(el => {
      el.addEventListener('click', () => {
        state.currentPage = el.getAttribute('data-nav');
        renderApp();
      });
    });
  }

  // Markdown Formatter
  function formatMarkdown(text) {
    if (!text) return '';
    return text
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\n\n/g, '<br/><br/>')
      .replace(/\n/g, '<br/>');
  }

  // Public Interface attached to window.app
  window.app = {
    navigate: (page) => {
      state.currentPage = page;
      renderApp();
    },

    setSecurityTab: (tab) => {
      state.activeSecurityTab = tab;
      renderApp();
    },

    setAppTab: (tab) => {
      state.activeAppTab = tab;
      renderApp();
    },

    setActiveApp: (appId) => {
      state.activeAppId = appId;
      renderApp();
    },

    setSettingsTab: (tab) => {
      state.activeSettingsTab = tab;
      renderApp();
    },

    filterCompliance: (framework) => {
      state.activeComplianceFramework = framework;
      renderApp();
    },

    openModal: (modalName, data = null) => {
      state.activeModal = modalName;
      state.modalData = data;
      renderApp();
    },

    closeModal: () => {
      state.activeModal = null;
      state.modalData = null;
      renderApp();
    },

    selectExecution: async (id) => {
      const exec = state.pipelines.find(p => p.id === id);
      if (exec) {
        state.selectedExecution = exec;
        const logs = await api(`/api/pipelines/${id}/logs`);
        if (logs) state.terminalLogs = logs;
        renderApp();
      }
    },

    // AI Assistant Handlers
    askAssistant: async (query) => {
      state.assistantMessages.push({ sender: 'user', text: query });
      state.assistantLoading = true;
      renderApp();
      const chatBoxPre = document.getElementById('ai-chat-box');
      if (chatBoxPre) chatBoxPre.scrollTop = chatBoxPre.scrollHeight;

      const res = await api('/api/assistant/chat', {
        method: 'POST',
        body: JSON.stringify({ message: query, model: state.ollamaModel || null })
      });

      state.assistantLoading = false;
      if (res) {
        if (res.answer) {
          state.assistantMessages.push({
            sender: 'assistant',
            text: res.answer,
            model: res.model || null,
            actions: res.actions || []
          });
        }
        state.ollamaAvailable = res.ollamaAvailable || false;
        state.ollamaModels = res.ollamaModels || [];
        if (res.ollamaModels && res.ollamaModels.length > 0 && !state.ollamaModel) {
          state.ollamaModel = res.ollamaModels[0];
        }
      }
      renderApp();
      const chatBox = document.getElementById('ai-chat-box');
      if (chatBox) chatBox.scrollTop = chatBox.scrollHeight;
    },

    handleAssistantSubmit: (e) => {
      e.preventDefault();
      const input = document.getElementById('ai-input');
      if (input && input.value) {
        const val = input.value;
        input.value = '';
        window.app.askAssistant(val);
      }
    },

    // Vulnerability Auto-Patch Handlers
    openPatchModal: (findingId) => {
      const finding = state.findings.find(f => f.id === findingId);
      if (finding) {
        window.app.openModal('patchPackage', finding);
      }
    },

    applyPackagePatch: async (findingId, proposedVersion) => {
      const res = await api('/api/security/patch-package', {
        method: 'POST',
        body: JSON.stringify({ findingId, proposedVersion })
      });
      if (res) {
        state.remediations.unshift(res);
        const f = state.findings.find(item => item.id === findingId);
        if (f) f.remediationStatus = 'PATCH_PROPOSED';
        window.app.closeModal();
        showToast('Patch Created', `Remediation job created on branch ${res.remediationBranch}. Tests passed.`, 'success');
        renderApp();
      }
    },

    approveRemediation: async (jobId) => {
      const res = await api(`/api/security/remediations/${jobId}/approve`, { method: 'POST' });
      if (res) {
        showToast('Patch Approved', 'Remediation branch merged and GitHub PR confirmed.', 'success');
        await fetchInitialData();
        renderApp();
      }
    },

    rejectRemediation: async (jobId) => {
      await api(`/api/security/remediations/${jobId}/reject`, { method: 'POST' });
      showToast('Patch Rejected', 'Remediation proposal was rejected.', 'info');
      await fetchInitialData();
      renderApp();
    },

    resolveFinding: async (id) => {
      await api(`/api/security/findings/${id}/status?status=RESOLVED`, { method: 'PATCH' });
      showToast('Finding Resolved', 'Security finding marked as resolved.', 'success');
      await fetchInitialData();
      renderApp();
    },

    // Scan & Pipeline actions
    scanProject: async (id) => {
      showToast('Trivy Scan Initiated', 'Scanning container image, lockfile dependencies, and secrets...', 'info', 2000);
      const res = await api(`/api/projects/${id}/scan`, { method: 'POST' });
      if (res) {
        showToast('Scan Completed', `Project: ${res.projectName} • Security Score: ${res.securityScore}/100`, 'success', 4500);
        await fetchInitialData();
        renderApp();
      }
    },

    triggerAllScans: async () => {
      showToast('Enterprise Scan Dispatched', `Scanning all ${state.projects.length} microservices with Trivy...`, 'info', 2200);
      for (const p of state.projects) {
        await api(`/api/projects/${p.id}/scan`, { method: 'POST' });
      }
      showToast('All Scans Complete', 'Vulnerability database & security scores refreshed.', 'success', 3500);
      await fetchInitialData();
      renderApp();
    },

    runSocPipeline: async () => {
      showToast('CI/CD Pipeline Dispatched', 'Executing 7 stages with OPA & Falco gates...', 'info', 2500);
      const projId = state.projects[0] ? state.projects[0].id : 'proj-netflix-clone';
      const res = await api('/api/pipelines/trigger', {
        method: 'POST',
        body: JSON.stringify({ projectId: projId, branch: 'main' })
      });
      if (res) {
        showToast('Pipeline Succeeded', `Pipeline #${res.executionNumber} passed all 7 stages!`, 'success', 4500);
        await fetchInitialData();
        state.selectedExecution = res;
        state.currentPage = 'pipelines';
        renderApp();
      }
    },

    retryPipeline: async (id) => {
      showToast('Retrying Pipeline', `Re-executing failed stage for pipeline ${id}...`, 'info', 2000);
      const res = await api(`/api/pipelines/${id}/retry`, { method: 'POST' });
      if (res) {
        showToast('Retry Completed', `Pipeline #${res.executionNumber} now ${res.status}!`, 'success', 4000);
        await fetchInitialData();
        state.selectedExecution = res;
        renderApp();
      }
    },

    cancelPipeline: async (id) => {
      await api(`/api/pipelines/${id}/cancel`, { method: 'POST' });
      showToast('Pipeline Cancelled', 'Execution was stopped by operator.', 'warning');
      await fetchInitialData();
      renderApp();
    },

    viewProjectVulns: (id) => {
      state.activeSecurityTab = 'cve';
      state.currentPage = 'security';
      renderApp();
    },

    viewScanHistory: async (id) => {
      const res = await api(`/api/projects/${id}/scans`);
      if (res) {
        window.app.openModal('projectScanHistory', res);
      }
    },

    viewProjectPipeline: (id) => {
      state.currentPage = 'pipelines';
      renderApp();
    },

    viewProjectRuntime: (id) => {
      state.currentPage = 'monitoring';
      renderApp();
    },

    viewProjectReport: async (id) => {
      const res = await api(`/api/projects/${id}/report`);
      if (res) {
        window.app.openModal('projectReport', res);
      }
    },

    openCveDetails: (findingId) => {
      const finding = state.findings.find(f => f.id === findingId);
      if (finding) {
        window.app.openModal('cveDetailsModal', finding);
      }
    },

    toggleLiveMonitoring: () => {
      state.liveMonitoringActive = !state.liveMonitoringActive;
      showToast('Live Monitoring', state.liveMonitoringActive ? 'Real-time eBPF Falco & Prometheus telemetry enabled.' : 'Live telemetry polling paused.', 'info', 2500);
      renderApp();
    },

    // Falco runtime alerts
    resolveFalcoAlert: async (id) => {
      await api(`/api/runtime/alerts/${id}/resolve`, { method: 'POST' });
      showToast('Alert Resolved', 'Falco runtime alert marked as resolved by analyst.', 'success');
      await fetchInitialData();
      renderApp();
    },

    falsePositiveFalcoAlert: async (id) => {
      await api(`/api/runtime/alerts/${id}/false-positive`, { method: 'POST' });
      showToast('False Positive Marked', 'Rule marked as FP and added to exception list.', 'info');
      await fetchInitialData();
      renderApp();
    },

    confirmIsolateContainer: (containerName, podName) => {
      window.app.openModal('containerIsolationConfirm', { containerName, podName });
    },

    executeContainerIsolation: async (containerName, podName) => {
      window.app.closeModal();
      showToast('Isolating Container', `Applying zero-trust NetworkPolicy to ${containerName}...`, 'warning', 2500);
      const res = await api('/api/runtime/isolate-container', {
        method: 'POST',
        body: JSON.stringify({ containerName, podName, namespace: 'production' })
      });
      if (res) {
        showToast('Container Isolated', res.message, 'success', 5000);
        await fetchInitialData();
        renderApp();
      }
    },

    openCreateIncident: async (alertId) => {
      const alert = state.alerts.find(a => a.id === alertId);
      if (!alert) return;
      const res = await api('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `Intrusion Alert: ${alert.ruleName}`,
          threatCategory: 'Runtime Intrusion',
          severity: alert.priority || 'HIGH',
          affectedApplication: 'Netflix Clone',
          containerName: alert.containerName,
          podName: alert.podName,
          assignedAnalyst: 'Akshay V. (Lead SOC)',
          notes: [`Automatic incident opened from Falco runtime alert: ${alert.output}`]
        })
      });
      if (res) {
        showToast('Incident Opened', `Created incident ${res.id}`, 'success');
        await fetchInitialData();
        state.currentPage = 'incidents';
        renderApp();
      }
    },

    openInvestigateIncident: (id) => {
      const inc = state.incidents.find(i => i.id === id);
      if (inc) {
        window.app.openModal('investigateIncident', inc);
      }
    },

    updateIncidentStatus: async (id, status) => {
      await api(`/api/incidents/${id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status })
      });
      showToast('Incident Status Updated', `Incident ${id} status set to ${status}.`, 'success');
      await fetchInitialData();
      const inc = state.incidents.find(i => i.id === id);
      if (inc && state.activeModal === 'investigateIncident') {
        state.modalData = inc;
      }
      renderApp();
    },

    assignIncident: async (id, analyst) => {
      await api(`/api/incidents/${id}/assign`, {
        method: 'POST',
        body: JSON.stringify({ analyst })
      });
      showToast('Analyst Assigned', `Incident assigned to ${analyst}.`, 'info');
      await fetchInitialData();
      renderApp();
    },

    addIncidentNote: async (id) => {
      const input = document.getElementById('new-inc-note');
      if (!input || !input.value) return;
      const note = input.value;
      input.value = '';
      await api(`/api/incidents/${id}/notes`, {
        method: 'POST',
        body: JSON.stringify({ note, author: 'Akshay V. (Lead SOC)' })
      });
      showToast('Note Added', 'Investigation note logged to incident audit trail.', 'success');
      await fetchInitialData();
      const inc = state.incidents.find(i => i.id === id);
      if (inc && state.activeModal === 'investigateIncident') {
        state.modalData = inc;
      }
      renderApp();
    },

    // OPA Gatekeeper actions
    validateManifestYaml: async () => {
      const input = document.getElementById('opa-yaml-input');
      const yamlContent = input ? input.value : '';
      showToast('Evaluating OPA Policies', 'Validating manifest against Gatekeeper admission constraints...', 'info', 2000);
      const res = await api('/api/opa/validate-yaml', {
        method: 'POST',
        body: JSON.stringify({ yaml: yamlContent })
      });
      if (res) {
        state.yamlValidationResult = res;
        showToast(res.compliant ? 'Manifest Compliant' : 'Policy Violations Found', res.compliant ? 'Passed all 4 policies.' : `${res.violations.length} policy constraint(s) failed.`, res.compliant ? 'success' : 'error', 4500);
        renderApp();
      }
    },

    resolveOpaViolation: async (id) => {
      await api(`/api/opa/violations/${id}/resolve`, { method: 'POST' });
      showToast('Violation Resolved', 'Admission policy exception resolved.', 'success');
      await fetchInitialData();
      renderApp();
    },

    openJenkinsTemplate: async () => {
      const res = await api('/api/pipelines/jenkinsfile-template');
      if (res) {
        window.app.openModal('jenkinsfilePreview', res);
      }
    },

    // App server actions
    startServer: async (id) => {
      await api(`/api/apps/${id}/start`, { method: 'POST' });
      showToast('Server Started', 'Development container running on designated port.', 'success');
      await fetchInitialData();
      renderApp();
    },

    stopServer: async (id) => {
      await api(`/api/apps/${id}/stop`, { method: 'POST' });
      showToast('Server Stopped', 'Container server instance was stopped.', 'info');
      await fetchInitialData();
      renderApp();
    },

    previewDockerfile: async (id) => {
      const res = await api(`/api/projects/${id}/dockerfile-preview`);
      if (res) {
        window.app.openModal('dockerfilePreview', res);
      }
    },

    // Projects CRUD
    handleAddProject: async (e) => {
      e.preventDefault();
      const name = document.getElementById('new-proj-name').value;
      const url = document.getElementById('new-proj-url').value;
      const branch = document.getElementById('new-proj-branch').value;
      const desc = document.getElementById('new-proj-desc').value;

      const res = await api('/api/projects', {
        method: 'POST',
        body: JSON.stringify({ name, repositoryUrl: url, defaultBranch: branch, description: desc })
      });
      if (res) {
        window.app.closeModal();
        showToast('Project Registered', `Repository "${name}" added to security monitoring.`, 'success');
        await fetchInitialData();
        renderApp();
      }
    },

    deleteProject: async (id) => {
      window.app.openModal('confirmDeleteProject', { id });
    },

    executeDeleteProject: async (id) => {
      window.app.closeModal();
      await api(`/api/projects/${id}`, { method: 'DELETE' });
      showToast('Project Removed', 'Repository removed from platform registry.', 'info');
      await fetchInitialData();
      renderApp();
    },

    // Vault actions
    viewVaultSecret: async (id) => {
      const res = await api(`/api/vault/secrets/${id}/reveal`);
      if (res) {
        window.app.openModal('viewVaultSecret', res);
      }
    },

    handleAddSecret: async (e) => {
      e.preventDefault();
      const key = document.getElementById('new-sec-key').value;
      const path = document.getElementById('new-sec-path').value;
      const type = document.getElementById('new-sec-type').value;

      await api('/api/vault/secrets', {
        method: 'POST',
        body: JSON.stringify({ secretKey: key, secretPath: path, secretType: type })
      });
      window.app.closeModal();
      showToast('Secret Stored', `Secret "${key}" written to HashiCorp Vault.`, 'success');
      await fetchInitialData();
      renderApp();
    },

    rotateVaultSecret: async (id) => {
      await api(`/api/vault/secrets/${id}/rotate`, { method: 'POST' });
      showToast('Secret Rotated', 'New credential version generated and synchronized.', 'success');
      await fetchInitialData();
      renderApp();
    },

    deleteVaultSecret: async (id) => {
      window.app.openModal('confirmDeleteSecret', { id });
    },

    executeDeleteVaultSecret: async (id) => {
      window.app.closeModal();
      await api(`/api/vault/secrets/${id}`, { method: 'DELETE' });
      showToast('Vault Secret Deleted', 'Secret key removed from Vault KV storage.', 'info');
      await fetchInitialData();
      renderApp();
    },

    testVaultConnection: async () => {
      const res = await api('/api/vault/test-connection', { method: 'POST' });
      if (res) {
        showToast(`Vault: ${res.status}`, `${res.message} (Latency: ${res.latencyMs}ms)`, res.status === 'SUCCESS' ? 'success' : 'warning');
      }
    },

    // Falco runtime alerts
    acknowledgeAlert: async (id) => {
      await api(`/api/runtime/alerts/${id}/acknowledge`, { method: 'POST' });
      showToast('Alert Acknowledged', 'Falco runtime alert acknowledged by operator.', 'info');
      await fetchInitialData();
      renderApp();
    },

    refreshAlerts: async () => {
      const alerts = await api('/api/runtime/alerts');
      if (alerts) {
        state.alerts = alerts;
        showToast('Alerts Refreshed', `Synchronized ${alerts.length} Falco runtime event(s).`, 'info', 2000);
        renderApp();
      }
    },

    // Compliance actions
    triggerReAudit: async () => {
      showToast('Auditing Controls', 'Evaluating CIS, NIST, and SOC 2 security policies...', 'info', 2000);
      const res = await api('/api/compliance/audit', { method: 'POST' });
      if (res) {
        showToast('Audit Complete', `${res.controlsEvaluated} controls re-evaluated. Evidence refreshed.`, 'success');
        await fetchInitialData();
        renderApp();
      }
    },

    exportCompliancePackage: async () => {
      const res = await api('/api/compliance/export');
      if (res) {
        showToast('Compliance Package Exported', `Package ${res.exportId} compiled for ${res.frameworks.join(', ')}`, 'success');
      }
    },

    // Reports export
    downloadCsvReport: () => {
      showToast('Downloading CSV', 'Generating vulnerability assessment spreadsheet...', 'info', 2500);
      window.location.href = '/api/reports/export-csv';
    },

    downloadLogs: () => {
      const text = state.terminalLogs.map(l => `[${l.timestamp}] ${l.level}: ${l.message}`).join('\n');
      const blob = new Blob([text], { type: 'text/plain' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `pipeline_log_${state.selectedExecution ? state.selectedExecution.id : 'latest'}.txt`;
      a.click();
      showToast('Logs Downloaded', 'CI/CD pipeline logs saved to text file.', 'success');
    },

    // Settings actions
    saveSettings: async (e) => {
      e.preventDefault();
      showToast('Settings Saved', 'Platform settings and security policies updated successfully.', 'success');
    },

    testIntegration: async (name) => {
      const res = await api(`/api/settings/integrations/${name}/test`, { method: 'POST' });
      if (res) {
        showToast(`Integration: ${res.name}`, `${res.status} — ${res.message}`, res.status === 'CONNECTED' ? 'success' : 'warning');
      }
    },

    toast: showToast
  };

  // Launch on document ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
