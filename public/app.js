// DevSecOps Platform Unified Single Page Application - Enterprise SOC Upgrade
(function() {
  'use strict';

  // Global Application State (Enterprise SOC)
  const state = {
    currentPage: 'dashboard',
    initialLoading: true,
    apiError: null,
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
    lastMonitoringSyncAt: null,
    monitoringConnectionState: 'ACTIVE',
    // Phase 1 Executive Dashboard State
    currentRole: 'SECOPS_LEAD',
    integrationHealth: {
      checkedAt: null,
      summary: { connected: 0, disconnected: 0, degraded: 0, unknown: 0 },
      integrations: []
    },
    integrationCheckLoading: false,
    dashboardFilters: {
      dateRange: 'ALL',
      severity: 'ALL',
      projectId: '',
      pipelineStatus: 'ALL',
      alertStatus: 'ALL'
    },
    globalSearchQuery: '',
    searchResults: null,
    searchLoading: false,
    scoreTrendRange: 'days30',
    timelineCategory: 'All Events',
    timelinePage: 1,
    timelineLimit: 8,
    timelineData: {
      items: [],
      total: 0,
      page: 1,
      limit: 8,
      totalPages: 1,
      countsByCategory: {}
    },
    // Drill-down filters for target modules
    activeSecuritySeverityFilter: 'ALL',
    activeSecurityProjectFilter: '',
    activePipelineStatusFilter: 'ALL',
    activePipelineProjectFilter: '',
    activeMonitoringAlertFilter: 'ALL',
    activeMonitoringProjectFilter: '',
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

  let livePollTimer = null;
  let livePollInFlight = false;
  let visibilityListenerBound = false;

  // HTML Escape Helper (XSS Prevention for all dynamic/untrusted data)
  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDateTime(ts) {
    if (!ts) return 'Never';
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return 'Invalid date';
    return d.toLocaleString();
  }

  function formatTimeShort(ts) {
    if (!ts) return 'N/A';
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return 'N/A';
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function hasSecOpsAccess() {
    return state.currentRole === 'ADMIN' || state.currentRole === 'SECOPS_LEAD';
  }

  function renderSkeletonCards(count = 4) {
    return Array.from({ length: count }).map(() => `
      <div class="metric-card">
        <div class="skeleton-box" style="height: 12px; width: 65%; margin-bottom: 10px;"></div>
        <div class="skeleton-box" style="height: 26px; width: 40%; margin-bottom: 8px;"></div>
        <div class="skeleton-box" style="height: 10px; width: 80%;"></div>
      </div>
    `).join('');
  }

  function renderEmptyState(title, subtitle = '') {
    return `
      <div class="soc-empty-state">
        <div style="font-weight: 700; color: #334155; margin-bottom: 4px;">${escapeHtml(title)}</div>
        ${subtitle ? `<div style="font-size: 11.5px; color: #64748b;">${escapeHtml(subtitle)}</div>` : ''}
      </div>
    `;
  }

  function renderErrorBanner(message) {
    return `
      <div class="soc-error-banner">
        <div><strong>Telemetry Warning:</strong> ${escapeHtml(message)}</div>
        <button class="app-action-btn" onclick="app.refreshDashboard()">Retry</button>
      </div>
    `;
  }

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
        <div class="toast-title">${escapeHtml(title)}</div>
        ${message ? `<div class="toast-message">${escapeHtml(message)}</div>` : ''}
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

  // API helper with RBAC header and structured error handling
  async function api(path, options = {}) {
    try {
      const mergedHeaders = {
        'Content-Type': 'application/json',
        'X-DevSecOps-Role': state.currentRole || 'SECOPS_LEAD',
        ...(options.headers || {})
      };
      const res = await fetch(path, {
        ...options,
        headers: mergedHeaders
      });
      if (!res.ok) {
        let errMessage = `HTTP ${res.status}`;
        try {
          const errPayload = await res.json();
          errMessage = errPayload.error || errPayload.message || errMessage;
        } catch (_e) {}
        if (res.status === 403 && !options.silentError) {
          showToast('Access Denied (RBAC)', errMessage, 'warning', 4500);
        } else if (res.status >= 400 && !options.silentError) {
          showToast('Request Failed', errMessage, 'error', 4000);
        }
        throw new Error(errMessage);
      }
      return await res.json();
    } catch (err) {
      console.warn(`API call failed for ${path}:`, err);
      return null;
    }
  }

  function buildDashboardQuery() {
    const f = state.dashboardFilters;
    const params = new URLSearchParams();
    if (f.projectId) params.set('projectId', f.projectId);
    if (f.severity && f.severity !== 'ALL') params.set('severity', f.severity);
    if (f.dateRange && f.dateRange !== 'ALL') params.set('dateRange', f.dateRange);
    if (f.pipelineStatus && f.pipelineStatus !== 'ALL') params.set('pipelineStatus', f.pipelineStatus);
    if (f.alertStatus && f.alertStatus !== 'ALL') params.set('alertStatus', f.alertStatus);
    return params.toString();
  }

  function buildTimelineQuery() {
    const f = state.dashboardFilters;
    const params = new URLSearchParams();
    params.set('paginated', '1');
    params.set('category', state.timelineCategory || 'All Events');
    params.set('page', String(state.timelinePage || 1));
    params.set('limit', String(state.timelineLimit || 8));
    if (f.severity && f.severity !== 'ALL') params.set('severity', f.severity);
    if (f.projectId) params.set('projectId', f.projectId);
    if (f.dateRange && f.dateRange !== 'ALL') params.set('dateRange', f.dateRange);
    if (state.globalSearchQuery && state.globalSearchQuery.trim()) {
      params.set('q', state.globalSearchQuery.trim());
    }
    return params.toString();
  }

  // Initial Load
  async function init() {
    await fetchInitialData();
    if (!visibilityListenerBound) {
      visibilityListenerBound = true;
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden && state.liveMonitoringActive) {
          pollLiveTelemetry();
        }
      });
    }
    if (state.liveMonitoringActive) {
      startLiveMonitoringPolling();
    }
    renderApp();
  }

  async function fetchInitialData() {
    const summaryQs = buildDashboardQuery();
    const timelineQs = buildTimelineQuery();

    const [
      summary, projs, findings, pipes, vaults, alerts, pods,
      compSummary, compControls, ints, settings, timelineResp,
      incidents, opaPols, opaViols, socMetrics, intHealth, authCtx, remediations
    ] = await Promise.all([
      api(`/api/dashboard/summary${summaryQs ? `?${summaryQs}` : ''}`, { silentError: true }),
      api('/api/projects', { silentError: true }),
      api('/api/security/findings', { silentError: true }),
      api('/api/pipelines', { silentError: true }),
      api('/api/vault/secrets', { silentError: true }),
      api('/api/runtime/alerts', { silentError: true }),
      api('/api/runtime/pods', { silentError: true }),
      api('/api/compliance/summary', { silentError: true }),
      api('/api/compliance/controls', { silentError: true }),
      api('/api/settings/integrations', { silentError: true }),
      api('/api/settings', { silentError: true }),
      api(`/api/timeline?${timelineQs}`, { silentError: true }),
      api('/api/incidents', { silentError: true }),
      api('/api/opa/policies', { silentError: true }),
      api('/api/opa/violations', { silentError: true }),
      api('/api/metrics/soc', { silentError: true }),
      api('/api/integrations/health', { silentError: true }),
      api('/api/auth/context', { silentError: true }),
      api('/api/security/remediations', { silentError: true })
    ]);

    state.initialLoading = false;
    state.apiError = summary ? null : 'Unable to reach /api/dashboard/summary — displaying cached or partial state.';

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
    if (timelineResp) {
      if (Array.isArray(timelineResp)) {
        state.activityTimeline = timelineResp;
        state.timelineData = {
          items: timelineResp.slice(0, state.timelineLimit),
          total: timelineResp.length,
          page: 1,
          limit: state.timelineLimit,
          totalPages: Math.max(1, Math.ceil(timelineResp.length / state.timelineLimit)),
          countsByCategory: {}
        };
      } else {
        state.timelineData = timelineResp;
        state.activityTimeline = timelineResp.items || [];
      }
    }
    if (incidents) state.incidents = incidents;
    if (opaPols) state.opaPolicies = opaPols;
    if (opaViols) state.opaViolations = opaViols;
    if (socMetrics) state.socMetrics = socMetrics;
    if (intHealth) state.integrationHealth = intHealth;
    if (authCtx && (authCtx.activeRole || authCtx.role)) {
      state.currentRole = authCtx.activeRole || authCtx.role;
    } else if (settings && settings.activeRole) {
      state.currentRole = settings.activeRole;
    }
    if (remediations) state.remediations = remediations;

    state.lastMonitoringSyncAt = new Date().toISOString();
    state.monitoringConnectionState = summary
      ? (state.liveMonitoringActive ? 'ACTIVE' : 'PAUSED')
      : 'ERROR';

    // Load initial pipeline logs
    if (state.selectedExecution) {
      const logs = await api(`/api/pipelines/${state.selectedExecution.id}/logs`, { silentError: true });
      if (logs) state.terminalLogs = logs;
    }
  }

  function startLiveMonitoringPolling() {
    if (livePollTimer) {
      clearInterval(livePollTimer);
      livePollTimer = null;
    }
    livePollTimer = setInterval(() => {
      pollLiveTelemetry();
    }, 15000);
  }

  function stopLiveMonitoringPolling() {
    if (livePollTimer) {
      clearInterval(livePollTimer);
      livePollTimer = null;
    }
  }

  async function pollLiveTelemetry() {
    if (!state.liveMonitoringActive || document.hidden || livePollInFlight) return;
    livePollInFlight = true;
    try {
      const summaryQs = buildDashboardQuery();
      const timelineQs = buildTimelineQuery();
      const [summary, alerts, pipes, timelineResp, intHealth] = await Promise.all([
        api(`/api/dashboard/summary${summaryQs ? `?${summaryQs}` : ''}`, { silentError: true }),
        api('/api/runtime/alerts', { silentError: true }),
        api('/api/pipelines', { silentError: true }),
        api(`/api/timeline?${timelineQs}`, { silentError: true }),
        api('/api/integrations/health', { silentError: true })
      ]);

      if (summary) {
        state.summary = summary;
        state.apiError = null;
      }
      if (alerts) state.alerts = alerts;
      if (pipes) state.pipelines = pipes;
      if (timelineResp) {
        if (Array.isArray(timelineResp)) {
          state.activityTimeline = timelineResp;
        } else {
          state.timelineData = timelineResp;
          state.activityTimeline = timelineResp.items || [];
        }
      }
      if (intHealth) state.integrationHealth = intHealth;

      state.lastMonitoringSyncAt = new Date().toISOString();
      state.monitoringConnectionState = summary ? 'ACTIVE' : 'DEGRADED';

      // Preserve active text input focus & scroll position during background refresh
      const activeEl = document.activeElement;
      const activeId = activeEl && (activeEl.id === 'dashboard-global-search' || activeEl.id === 'ai-input') ? activeEl.id : null;
      const activeVal = activeId ? activeEl.value : null;
      const selStart = activeId && typeof activeEl.selectionStart === 'number' ? activeEl.selectionStart : null;
      const selEnd = activeId && typeof activeEl.selectionEnd === 'number' ? activeEl.selectionEnd : null;
      const workspace = document.getElementById('workspace');
      const scrollTop = workspace ? workspace.scrollTop : 0;

      renderApp();

      const newWorkspace = document.getElementById('workspace');
      if (newWorkspace) newWorkspace.scrollTop = scrollTop;
      if (activeId) {
        const restored = document.getElementById(activeId);
        if (restored) {
          restored.focus();
          if (activeVal !== null) restored.value = activeVal;
          if (selStart !== null && selEnd !== null) {
            try { restored.setSelectionRange(selStart, selEnd); } catch (_e) {}
          }
        }
      }
    } finally {
      livePollInFlight = false;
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
  let lastRenderedPage = null;

  function renderApp() {
    const root = document.getElementById('app');
    if (!root) return;

    const prevWorkspace = document.getElementById('workspace');
    const prevScrollTop = prevWorkspace ? prevWorkspace.scrollTop : 0;
    const samePage = lastRenderedPage === state.currentPage;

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

    const newWorkspace = document.getElementById('workspace');
    if (newWorkspace) {
      newWorkspace.scrollTop = samePage ? prevScrollTop : 0;
    }
    lastRenderedPage = state.currentPage;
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

    const syncState = state.monitoringConnectionState || (state.liveMonitoringActive ? 'ACTIVE' : 'PAUSED');
    const dotColor = !state.liveMonitoringActive
      ? '#94a3b8'
      : (syncState === 'ERROR' || syncState === 'DEGRADED' ? '#f59e0b' : '#10b981');
    const syncLabel = !state.liveMonitoringActive
      ? 'Telemetry Paused'
      : (syncState === 'ERROR' ? 'Telemetry Degraded' : 'Live SOC Telemetry Active');
    const lastSyncText = state.lastMonitoringSyncAt ? formatTimeShort(state.lastMonitoringSyncAt) : 'Syncing...';

    return `
      <header class="top-header">
        <div class="page-title">
          <span>${escapeHtml(titles[state.currentPage] || 'DevSecOps Platform 2.0')}</span>
        </div>

        <div class="header-actions">
          <div class="rbac-pill-wrap" title="Switch active RBAC role. Destructive & privileged security actions require ADMIN or SECOPS_LEAD.">
            <span style="color:#64748b;">RBAC:</span>
            <select id="rbac-role-select" class="rbac-select" onchange="app.changeRole(this.value)">
              ${['ADMIN', 'SECOPS_LEAD', 'DEVELOPER', 'AUDITOR'].map(r => `
                <option value="${r}" ${state.currentRole === r ? 'selected' : ''}>${r}</option>
              `).join('')}
            </select>
          </div>

          <div class="demo-badge" style="cursor: pointer;" onclick="app.toggleLiveMonitoring()" title="Click to toggle 15s controlled live telemetry polling (pauses automatically when tab is hidden)">
            <span class="demo-badge-dot" style="background:${dotColor}; ${state.liveMonitoringActive ? 'animation: pulse 1.5s infinite;' : ''}"></span>
            <span>${syncLabel}</span>
            <span class="telemetry-sync-meta">&bull; ${escapeHtml(lastSyncText)}</span>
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

  // Helper: Resolve numeric metric cleanly without falsy || nonZero fallbacks
  function resolveMetricData(key, fallbackValue = 0) {
    const s = state.summary || {};
    const meta = (s.metricsMeta && s.metricsMeta[key]) ? s.metricsMeta[key] : null;
    const rawVal = meta && meta.value !== undefined ? meta.value : s[key];
    const value = (typeof rawVal === 'number' && !Number.isNaN(rawVal))
      ? rawVal
      : (rawVal === null ? null : fallbackValue);
    return {
      value,
      source: (meta && meta.source) ? meta.source : 'Platform DB',
      updatedAt: meta && meta.updatedAt ? meta.updatedAt : null,
      available: meta ? meta.available !== false : true,
      connectionStatus: (meta && meta.connectionStatus) ? meta.connectionStatus : 'CONNECTED',
      note: (meta && meta.note) ? meta.note : '',
      trendDelta: (meta && meta.trendDelta !== undefined) ? meta.trendDelta : null,
      trendLabel: (meta && meta.trendLabel) ? meta.trendLabel : ''
    };
  }

  function renderDashboardSearchAndFilters() {
    const f = state.dashboardFilters;
    const hasActiveFilters = f.dateRange !== 'ALL' || f.severity !== 'ALL' || Boolean(f.projectId) || f.pipelineStatus !== 'ALL' || f.alertStatus !== 'ALL' || Boolean(state.globalSearchQuery);

    return `
      <div class="soc-search-filter-bar">
        <form class="soc-search-row" onsubmit="app.handleGlobalSearchSubmit(event)">
          <div class="soc-search-input-wrap">
            <span class="soc-search-icon">${icons.search}</span>
            <input
              type="text"
              id="dashboard-global-search"
              class="soc-search-input"
              value="${escapeHtml(state.globalSearchQuery)}"
              oninput="app.setGlobalSearchDraft(this.value)"
              placeholder="Global SOC Search: apps, CVE IDs, pipelines (#...), containers, pods, Falco rules, incident IDs..."
            />
          </div>
          <button type="submit" class="btn btn-primary btn-sm" ${state.searchLoading ? 'disabled' : ''}>
            ${state.searchLoading ? 'Searching...' : 'Search'}
          </button>
          ${(state.globalSearchQuery || state.searchResults) ? `
            <button type="button" class="btn btn-outline btn-sm" onclick="app.clearGlobalSearch()">Clear</button>
          ` : ''}
        </form>

        <div class="soc-filter-row">
          <div class="soc-filter-group">
            <label for="filter-date-range">Date Range:</label>
            <select id="filter-date-range" class="soc-filter-select" onchange="app.updateDashboardFilter('dateRange', this.value)">
              ${[
                { v: 'ALL', l: 'All Time' },
                { v: '24h', l: 'Last 24h' },
                { v: '7d', l: 'Last 7d' },
                { v: '30d', l: 'Last 30d' },
                { v: '90d', l: 'Last 90d' }
              ].map(o => `<option value="${o.v}" ${f.dateRange === o.v ? 'selected' : ''}>${o.l}</option>`).join('')}
            </select>
          </div>

          <div class="soc-filter-group">
            <label for="filter-severity">Severity:</label>
            <select id="filter-severity" class="soc-filter-select" onchange="app.updateDashboardFilter('severity', this.value)">
              ${['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => `
                <option value="${sev}" ${f.severity === sev ? 'selected' : ''}>${sev}</option>
              `).join('')}
            </select>
          </div>

          <div class="soc-filter-group">
            <label for="filter-project">Application:</label>
            <select id="filter-project" class="soc-filter-select" onchange="app.updateDashboardFilter('projectId', this.value)">
              <option value="">All Applications</option>
              ${state.projects.map(p => `
                <option value="${escapeHtml(p.id)}" ${f.projectId === p.id ? 'selected' : ''}>${escapeHtml(p.name)}</option>
              `).join('')}
            </select>
          </div>

          <div class="soc-filter-group">
            <label for="filter-pipeline-status">Pipeline:</label>
            <select id="filter-pipeline-status" class="soc-filter-select" onchange="app.updateDashboardFilter('pipelineStatus', this.value)">
              ${['ALL', 'PASSED', 'FAILED', 'RUNNING', 'CANCELLED'].map(st => `
                <option value="${st}" ${f.pipelineStatus === st ? 'selected' : ''}>${st}</option>
              `).join('')}
            </select>
          </div>

          <div class="soc-filter-group">
            <label for="filter-alert-status">Runtime Alert:</label>
            <select id="filter-alert-status" class="soc-filter-select" onchange="app.updateDashboardFilter('alertStatus', this.value)">
              ${[
                { v: 'ALL', l: 'ALL' },
                { v: 'UNRESOLVED', l: 'Unresolved' },
                { v: 'RESOLVED', l: 'Resolved' },
                { v: 'FALSE_POSITIVE', l: 'False Positive' }
              ].map(o => `<option value="${o.v}" ${f.alertStatus === o.v ? 'selected' : ''}>${o.l}</option>`).join('')}
            </select>
          </div>

          ${hasActiveFilters ? `
            <button type="button" class="app-action-btn" style="margin-left: auto; color: #2563eb; border-color: #bfdbfe;" onclick="app.resetDashboardFilters()">
              ↺ Reset Filters
            </button>
          ` : ''}
        </div>
      </div>
    `;
  }

  function renderGlobalSearchResults() {
    const res = state.searchResults;
    if (!res) return '';

    const projects = res.projects || [];
    const vulns = res.vulnerabilities || [];
    const pipelines = res.pipelines || [];
    const pods = res.containersAndPods || [];
    const alerts = res.falcoAlerts || [];
    const incidents = res.incidents || [];

    return `
      <div class="soc-search-results">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <div style="font-weight: 700; font-size: 13.5px; color: #0f172a;">
            Search Results for <code>${escapeHtml(res.query || state.globalSearchQuery)}</code>
            <span class="badge badge-low" style="margin-left: 8px;">${Number(res.totalMatches || 0)} Matches</span>
          </div>
          <button class="app-action-btn" onclick="app.clearGlobalSearch()">Close Results ✕</button>
        </div>

        ${Number(res.totalMatches || 0) === 0 ? `
          <div style="margin-top: 12px;">
            ${renderEmptyState('No matching records found', 'Try searching by project name, CVE-2024-..., pipeline number, pod name, Falco rule, or INC- ID.')}
          </div>
        ` : `
          <div class="soc-search-groups">
            ${projects.length > 0 ? `
              <div class="soc-search-group-card">
                <div style="font-size: 11px; font-weight: 700; color: #475569;">APPLICATIONS (${projects.length})</div>
                ${projects.map(p => `
                  <div class="soc-search-hit" onclick="app.navigate('projects')">
                    <span><strong>${escapeHtml(p.name)}</strong> (${escapeHtml(p.language)})</span>
                    <span class="badge badge-low">${Number(p.securityScore || 0)}%</span>
                  </div>
                `).join('')}
              </div>
            ` : ''}

            ${vulns.length > 0 ? `
              <div class="soc-search-group-card">
                <div style="font-size: 11px; font-weight: 700; color: #475569;">VULNERABILITIES (${vulns.length})</div>
                ${vulns.map(v => `
                  <div class="soc-search-hit" onclick="app.navigate('security', { securityTab: 'cve', severity: '${escapeHtml(v.severity || 'ALL')}' })">
                    <span><strong>${escapeHtml(v.cveId || v.title)}</strong></span>
                    <span class="badge ${v.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${escapeHtml(v.severity)}</span>
                  </div>
                `).join('')}
              </div>
            ` : ''}

            ${pipelines.length > 0 ? `
              <div class="soc-search-group-card">
                <div style="font-size: 11px; font-weight: 700; color: #475569;">PIPELINES (${pipelines.length})</div>
                ${pipelines.map(pl => `
                  <div class="soc-search-hit" onclick="app.selectExecution('${escapeHtml(pl.id)}'); app.navigate('pipelines');">
                    <span><strong>#${escapeHtml(pl.executionNumber)}</strong> (${escapeHtml(pl.branch)})</span>
                    <span class="badge ${pl.status === 'PASSED' ? 'badge-pass' : 'badge-fail'}">${escapeHtml(pl.status)}</span>
                  </div>
                `).join('')}
              </div>
            ` : ''}

            ${pods.length > 0 ? `
              <div class="soc-search-group-card">
                <div style="font-size: 11px; font-weight: 700; color: #475569;">CONTAINERS & PODS (${pods.length})</div>
                ${pods.map(pd => `
                  <div class="soc-search-hit" onclick="app.navigate('monitoring')">
                    <span><code>${escapeHtml(pd.podName || pd.containerName)}</code></span>
                    <span class="badge ${pd.status === 'Running' ? 'badge-pass' : 'badge-warn'}">${escapeHtml(pd.status)}</span>
                  </div>
                `).join('')}
              </div>
            ` : ''}

            ${alerts.length > 0 ? `
              <div class="soc-search-group-card">
                <div style="font-size: 11px; font-weight: 700; color: #475569;">FALCO ALERTS (${alerts.length})</div>
                ${alerts.map(al => `
                  <div class="soc-search-hit" onclick="app.navigate('monitoring')">
                    <span><strong>${escapeHtml(al.ruleName)}</strong></span>
                    <span class="badge ${(al.severity || al.priority) === 'CRITICAL' ? 'badge-critical' : 'badge-warn'}">${escapeHtml(al.severity || al.priority)}</span>
                  </div>
                `).join('')}
              </div>
            ` : ''}

            ${incidents.length > 0 ? `
              <div class="soc-search-group-card">
                <div style="font-size: 11px; font-weight: 700; color: #475569;">INCIDENTS (${incidents.length})</div>
                ${incidents.map(inc => `
                  <div class="soc-search-hit" onclick="app.navigate('incidents')">
                    <span><strong>${escapeHtml(inc.id)}</strong> ${escapeHtml(inc.title)}</span>
                    <span class="badge badge-warn">${escapeHtml(inc.status)}</span>
                  </div>
                `).join('')}
              </div>
            ` : ''}
          </div>
        `}
      </div>
    `;
  }

  function renderDashboardMetrics() {
    if (state.initialLoading && (!state.summary || state.summary.totalProjects === undefined)) {
      return `<div class="soc-metrics-grid">${renderSkeletonCards(11)}</div>`;
    }

    const projs = state.projects;
    const scoreMeta = resolveMetricData('overallSecurityScore', 0);
    const avgScore = scoreMeta.value !== null ? scoreMeta.value : 0;
    const scoreColor = avgScore >= 80 ? '#10b981' : (avgScore >= 70 ? '#f59e0b' : '#ef4444');
    const scoreStatus = avgScore >= 80 ? 'Good' : (avgScore >= 70 ? 'Moderate' : 'Critical Action Required');

    const totalProjsMeta = resolveMetricData('totalProjects', projs.length);
    const pipeMeta = resolveMetricData('pipelineExecutions', state.pipelines.length);
    const openVulnMeta = resolveMetricData('openVulnerabilities', 0);
    const critMeta = resolveMetricData('criticalFindings', 0);
    const highMeta = resolveMetricData('highFindings', 0);
    const activeThreatsMeta = resolveMetricData('activeThreats', 0);
    const complianceMeta = resolveMetricData('complianceScore', 0);
    const containersMeta = resolveMetricData('runningContainers', 0);
    const podsMeta = resolveMetricData('runningPods', 0);
    const failedPipeMeta = resolveMetricData('failedPipelineExecutions', 0);

    const cards = [
      {
        label: 'Overall Security Score',
        meta: scoreMeta,
        displayVal: `${scoreMeta.value !== null ? scoreMeta.value : '—'}<span style="font-size: 14px; color: #64748b;">/100</span>`,
        valColor: scoreColor,
        borderTop: scoreColor,
        statusPill: `<span style="color: ${scoreColor}; font-weight: 700; font-size: 11px;">● ${scoreStatus}</span>`,
        sub: `Across ${projs.length} monitored apps`,
        tooltip: 'Weighted mean of microservice security scores derived from Trivy CVEs, secrets, and runtime posture.',
        onclick: `app.focusAnalyticsSection()`,
        positiveIsGood: true
      },
      {
        label: 'Total Projects',
        meta: totalProjsMeta,
        displayVal: totalProjsMeta.value !== null ? totalProjsMeta.value : '—',
        valColor: '#0f172a',
        sub: `${projs.filter(p => p.serverStatus === 'RUNNING').length} running dev servers`,
        tooltip: 'Total registered microservice repositories monitored by DevSecOps Platform 2.0.',
        onclick: `app.navigate('projects')`,
        positiveIsGood: true
      },
      {
        label: 'Pipeline Executions',
        meta: pipeMeta,
        displayVal: pipeMeta.value !== null ? pipeMeta.value : '—',
        valColor: '#0f172a',
        sub: '7 CI/CD security stages',
        tooltip: 'Total recorded 7-stage CI/CD pipeline runs across monitored repositories.',
        onclick: `app.navigate('pipelines', { pipelineStatus: 'ALL' })`,
        positiveIsGood: true
      },
      {
        label: 'Open Vulnerabilities',
        meta: openVulnMeta,
        displayVal: openVulnMeta.value !== null ? openVulnMeta.value : '—',
        valColor: (openVulnMeta.value || 0) > 0 ? '#dc2626' : '#10b981',
        sub: `${critMeta.value ?? 0} Crit • ${highMeta.value ?? 0} High`,
        tooltip: 'Unresolved CVEs, hardcoded secrets, Dockerfile, and SAST findings.',
        onclick: `app.navigate('security', { securityTab: 'cve', severity: 'ALL' })`,
        positiveIsGood: false
      },
      {
        label: 'Critical Vulnerabilities',
        meta: critMeta,
        displayVal: critMeta.value !== null ? critMeta.value : '—',
        valColor: (critMeta.value || 0) > 0 ? '#ef4444' : '#10b981',
        sub: 'CVSS ≥ 9.0 • Deploy gate',
        tooltip: 'Open CRITICAL severity findings blocking production promotion.',
        onclick: `app.navigate('security', { securityTab: 'cve', severity: 'CRITICAL' })`,
        positiveIsGood: false
      },
      {
        label: 'High Vulnerabilities',
        meta: highMeta,
        displayVal: highMeta.value !== null ? highMeta.value : '—',
        valColor: (highMeta.value || 0) > 0 ? '#f97316' : '#10b981',
        sub: 'CVSS 7.0 – 8.9',
        tooltip: 'Open HIGH severity vulnerabilities detected by Trivy / SAST.',
        onclick: `app.navigate('security', { securityTab: 'cve', severity: 'HIGH' })`,
        positiveIsGood: false
      },
      {
        label: 'Active Threats (Falco)',
        meta: activeThreatsMeta,
        displayVal: activeThreatsMeta.value !== null ? activeThreatsMeta.value : '—',
        valColor: (activeThreatsMeta.value || 0) > 0 ? '#d97706' : '#10b981',
        sub: 'Unresolved runtime alerts',
        tooltip: 'Unacknowledged eBPF runtime alerts. Shows cached status if live Falco daemon is disconnected.',
        onclick: `app.navigate('monitoring', { alertStatus: 'UNRESOLVED' })`,
        positiveIsGood: false
      },
      {
        label: 'Compliance Score',
        meta: complianceMeta,
        displayVal: `${complianceMeta.value !== null ? complianceMeta.value : '—'}%`,
        valColor: '#059669',
        sub: 'SOC 2 • ISO 27001 • CIS K8s',
        tooltip: 'Percentage of passing automated technical compliance controls.',
        onclick: `app.navigate('compliance')`,
        positiveIsGood: true
      },
      {
        label: 'Running Containers',
        meta: containersMeta,
        displayVal: containersMeta.value !== null ? containersMeta.value : '—',
        valColor: '#2563eb',
        sub: 'Docker daemon workloads',
        tooltip: 'Active containers reported by Docker Engine (or cached state when daemon is offline).',
        onclick: `app.navigate('monitoring')`,
        positiveIsGood: true
      },
      {
        label: 'Kubernetes Pods',
        meta: podsMeta,
        displayVal: podsMeta.value !== null ? podsMeta.value : '—',
        valColor: '#0284c7',
        sub: 'Cluster workload pods',
        tooltip: 'Running Kubernetes pods across production and falco namespaces.',
        onclick: `app.navigate('monitoring')`,
        positiveIsGood: true
      },
      {
        label: 'Failed Pipelines',
        meta: failedPipeMeta,
        displayVal: failedPipeMeta.value !== null ? failedPipeMeta.value : '—',
        valColor: (failedPipeMeta.value || 0) > 0 ? '#dc2626' : '#10b981',
        sub: 'Policy / CVE gate blocks',
        tooltip: 'CI/CD executions blocked by Trivy or OPA Gatekeeper policy gates.',
        onclick: `app.navigate('pipelines', { pipelineStatus: 'FAILED' })`,
        positiveIsGood: false
      }
    ];

    return `
      <div class="soc-metrics-grid">
        ${cards.map(c => {
          const m = c.meta;
          const isDisconnected = !m.available || (m.connectionStatus && m.connectionStatus.toUpperCase().includes('DISCONNECTED'));
          let trendHtml = '';
          if (m.trendDelta !== null && m.trendDelta !== undefined) {
            const deltaNum = Number(m.trendDelta);
            const isUp = deltaNum > 0;
            const isDown = deltaNum < 0;
            const goodTrend = (c.positiveIsGood && isUp) || (!c.positiveIsGood && isDown);
            const trendCls = deltaNum === 0 ? 'metric-trend-flat' : (goodTrend ? 'metric-trend-up' : 'metric-trend-down');
            const arrow = isUp ? '▲' : (isDown ? '▼' : '●');
            const signed = isUp ? `+${deltaNum}` : `${deltaNum}`;
            trendHtml = `<span class="metric-trend-pill ${trendCls}" title="${escapeHtml(m.trendLabel || '')}">${arrow} ${escapeHtml(signed)}</span>`;
          } else if (m.trendLabel) {
            trendHtml = `<span class="metric-trend-pill metric-trend-flat" title="${escapeHtml(m.trendLabel)}">${escapeHtml(m.trendLabel)}</span>`;
          }

          return `
            <div
              class="metric-card metric-card-clickable"
              style="${c.borderTop ? `border-top: 3px solid ${c.borderTop};` : ''}"
              onclick="${c.onclick}"
              title="${escapeHtml(c.tooltip + (m.note ? ' — ' + m.note : ''))}"
            >
              <div class="metric-card-top-meta">
                <span class="metric-source-pill">${escapeHtml(m.source)}</span>
                <div style="display: flex; align-items: center; gap: 4px;">
                  ${isDisconnected ? `<span class="metric-status-disconnected" title="${escapeHtml(m.note || 'Live engine disconnected; showing cached DB state')}">${escapeHtml(m.connectionStatus || 'DISCONNECTED')}</span>` : ''}
                  <span class="metric-info-icon" title="${escapeHtml(c.tooltip)}">i</span>
                </div>
              </div>

              <div class="metric-label">
                <span>${escapeHtml(c.label)}</span>
                ${c.statusPill || ''}
              </div>

              <div style="display: flex; align-items: baseline; justify-content: space-between; gap: 8px;">
                <div class="metric-value" style="color: ${c.valColor};">${c.displayVal}</div>
                ${trendHtml}
              </div>

              <div class="metric-footer" style="justify-content: space-between;">
                <span>${escapeHtml(c.sub)}</span>
                <span style="font-size: 10px; color: #94a3b8;">${m.updatedAt ? escapeHtml(formatTimeShort(m.updatedAt)) : 'Live'}</span>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `;
  }

  function renderPostureAnalytics() {
    const pa = (state.summary && state.summary.postureAnalytics) ? state.summary.postureAnalytics : {};
    const scoreTrend = pa.scoreTrend || {};
    const activeRangeKey = state.scoreTrendRange || 'days30';
    const trendPoints = Array.isArray(scoreTrend[activeRangeKey]) ? scoreTrend[activeRangeKey] : [];
    const comparisons = Array.isArray(scoreTrend.projectComparisons) ? scoreTrend.projectComparisons : [];

    const vulnDist = pa.vulnerabilityDistribution || {
      critical: resolveMetricData('criticalFindings', 0).value || 0,
      high: resolveMetricData('highFindings', 0).value || 0,
      medium: typeof state.summary.mediumFindings === 'number' ? state.summary.mediumFindings : 0,
      low: typeof state.summary.lowFindings === 'number' ? state.summary.lowFindings : 0
    };
    const totalVulns = typeof vulnDist.total === 'number'
      ? vulnDist.total
      : (vulnDist.critical + vulnDist.high + vulnDist.medium + vulnDist.low);

    const rt = pa.runtimeThreatAnalytics || {
      alertsOverTime: [],
      priorityDistribution: {},
      topAffectedContainers: [],
      topTriggeredRules: [],
      resolvedCount: state.alerts.filter(a => a.acknowledged || a.status === 'RESOLVED').length,
      unresolvedCount: state.alerts.filter(a => !a.acknowledged && a.status !== 'RESOLVED').length,
      total: state.alerts.length
    };

    const pl = pa.pipelineAnalytics || {
      successful: state.pipelines.filter(p => p.status === 'PASSED').length,
      failed: state.pipelines.filter(p => p.status === 'FAILED').length,
      cancelled: state.pipelines.filter(p => p.status === 'CANCELLED').length,
      total: state.pipelines.length,
      successRate: state.pipelines.length > 0
        ? Math.round((state.pipelines.filter(p => p.status === 'PASSED').length / state.pipelines.length) * 100)
        : 0,
      avgDurationSeconds: 0,
      mostFrequentlyFailingStage: 'None',
      stageFailureBreakdown: [],
      recentExecutions: state.pipelines.slice(0, 4)
    };

    const complianceTrends = Array.isArray(pa.complianceTrends) ? pa.complianceTrends : [];

    const pct = (n) => totalVulns > 0 ? Math.round((n / totalVulns) * 100) : 0;

    return `
      <div id="soc-posture-analytics" class="soc-analytics-grid">
        <!-- Panel A: Security Score Trend (7D | 30D | 90D + Project Comparisons) -->
        <div class="soc-card soc-analytics-card-wide">
          <div class="soc-card-header">
            <div class="soc-card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2.5"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              <span>A. Security Score Trend &amp; Microservice Trajectory</span>
            </div>
            <div class="seg-toggle">
              ${[
                { k: 'days7', l: '7D' },
                { k: 'days30', l: '30D' },
                { k: 'days90', l: '90D' }
              ].map(t => `
                <button class="seg-toggle-btn ${activeRangeKey === t.k ? 'active' : ''}" onclick="app.setScoreTrendRange('${t.k}')">${t.l}</button>
              `).join('')}
            </div>
          </div>

          <div style="display: grid; grid-template-columns: 1.5fr 1fr; gap: 18px;">
            <div>
              ${trendPoints.length === 0 ? renderEmptyState('No stored scan history points in selected timeframe', 'Trigger a Trivy scan to record timestamped posture snapshots.') : `
                <div style="display: flex; justify-content: space-between; align-items: flex-end; height: 120px; padding: 10px 8px 0 8px; border-bottom: 1px solid #e2e8f0; gap: 6px;">
                  ${trendPoints.map(pt => {
                    const sc = Number(pt.score ?? pt.avgScore ?? 0);
                    const lbl = pt.label || pt.date || (pt.timestamp ? formatTimeShort(pt.timestamp) : '');
                    const barColor = sc >= 80 ? '#10b981' : (sc >= 70 ? '#3b82f6' : '#f59e0b');
                    return `
                      <div style="display: flex; flex-direction: column; align-items: center; gap: 5px; flex: 1; min-width: 24px;">
                        <span style="font-size: 10.5px; font-weight: 700; color: #334155;">${sc}%</span>
                        <div style="width: 100%; max-width: 28px; height: ${Math.max(8, Math.round(sc * 0.82))}px; background: ${barColor}; border-radius: 4px 4px 0 0;" title="${escapeHtml(lbl)}: ${sc}%"></div>
                        <span style="font-size: 9.5px; color: #94a3b8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 58px;">${escapeHtml(lbl)}</span>
                      </div>
                    `;
                  }).join('')}
                </div>
                ${trendPoints.length === 1 ? `<div style="font-size: 11px; color: #64748b; margin-top: 6px;">Single stored baseline point — run additional scans to build multi-point trend.</div>` : ''}
              `}
            </div>

            <div>
              <div style="font-size: 11px; font-weight: 700; color: #475569; margin-bottom: 8px;">PROJECT COMPARISON (CURRENT VS PREVIOUS SCAN)</div>
              ${comparisons.length === 0 ? renderEmptyState('No project comparisons available') : `
                <div style="display: flex; flex-direction: column; gap: 6px;">
                  ${comparisons.map(c => {
                    const dir = c.direction || 'INSUFFICIENT_DATA';
                    const badgeCls = dir === 'IMPROVING' ? 'badge-pass' : (dir === 'DECLINING' ? 'badge-fail' : 'badge-unknown');
                    const deltaTxt = c.delta !== null && c.delta !== undefined
                      ? `${c.delta > 0 ? '+' : ''}${c.delta} pts`
                      : 'Baseline';
                    return `
                      <div style="display: flex; justify-content: space-between; align-items: center; padding: 7px 10px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 11.5px;">
                        <div>
                          <strong style="color: #0f172a;">${escapeHtml(c.name)}</strong>
                          <div style="font-size: 10.5px; color: #64748b;">
                            Current: <strong>${Number(c.currentScore ?? 0)}%</strong>
                            ${c.previousScore !== null && c.previousScore !== undefined ? `&bull; Prev: ${Number(c.previousScore)}%` : ''}
                          </div>
                        </div>
                        <span class="badge ${badgeCls}" style="font-size: 9.5px;">${escapeHtml(dir)} (${escapeHtml(deltaTxt)})</span>
                      </div>
                    `;
                  }).join('')}
                </div>
              `}
            </div>
          </div>
        </div>

        <!-- Panel B: Vulnerability Distribution (Clickable Severity Bars & Tiles) -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              ${icons.security}
              <span>B. Vulnerability Distribution (${totalVulns} Open)</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('security', { securityTab: 'cve', severity: 'ALL' })">View All</button>
          </div>

          <div style="display: flex; gap: 3px; margin-bottom: 14px; height: 18px; border-radius: 6px; overflow: hidden; background: #e2e8f0;">
            ${totalVulns === 0 ? `<div style="width: 100%; background: #10b981;" title="0 Open Vulnerabilities"></div>` : `
              ${vulnDist.critical > 0 ? `<div style="width: ${pct(vulnDist.critical)}%; background: #ef4444; cursor: pointer;" title="Critical: ${vulnDist.critical}" onclick="app.navigate('security', { securityTab: 'cve', severity: 'CRITICAL' })"></div>` : ''}
              ${vulnDist.high > 0 ? `<div style="width: ${pct(vulnDist.high)}%; background: #f97316; cursor: pointer;" title="High: ${vulnDist.high}" onclick="app.navigate('security', { securityTab: 'cve', severity: 'HIGH' })"></div>` : ''}
              ${vulnDist.medium > 0 ? `<div style="width: ${pct(vulnDist.medium)}%; background: #f59e0b; cursor: pointer;" title="Medium: ${vulnDist.medium}" onclick="app.navigate('security', { securityTab: 'cve', severity: 'MEDIUM' })"></div>` : ''}
              ${vulnDist.low > 0 ? `<div style="width: ${pct(vulnDist.low)}%; background: #3b82f6; cursor: pointer;" title="Low: ${vulnDist.low}" onclick="app.navigate('security', { securityTab: 'cve', severity: 'LOW' })"></div>` : ''}
            `}
          </div>

          <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; text-align: center;">
            <div class="sev-box-clickable" onclick="app.navigate('security', { securityTab: 'cve', severity: 'CRITICAL' })" style="background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 10px 6px;">
              <div style="font-size: 10px; font-weight: 700; color: #991b1b;">CRITICAL</div>
              <div style="font-size: 20px; font-weight: 800; color: #dc2626;">${Number(vulnDist.critical || 0)}</div>
              <div style="font-size: 10px; color: #991b1b;">${pct(vulnDist.critical)}%</div>
            </div>
            <div class="sev-box-clickable" onclick="app.navigate('security', { securityTab: 'cve', severity: 'HIGH' })" style="background: #fff7ed; border: 1px solid #fed7aa; border-radius: 8px; padding: 10px 6px;">
              <div style="font-size: 10px; font-weight: 700; color: #9a3412;">HIGH</div>
              <div style="font-size: 20px; font-weight: 800; color: #ea580c;">${Number(vulnDist.high || 0)}</div>
              <div style="font-size: 10px; color: #9a3412;">${pct(vulnDist.high)}%</div>
            </div>
            <div class="sev-box-clickable" onclick="app.navigate('security', { securityTab: 'cve', severity: 'MEDIUM' })" style="background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px; padding: 10px 6px;">
              <div style="font-size: 10px; font-weight: 700; color: #92400e;">MEDIUM</div>
              <div style="font-size: 20px; font-weight: 800; color: #d97706;">${Number(vulnDist.medium || 0)}</div>
              <div style="font-size: 10px; color: #92400e;">${pct(vulnDist.medium)}%</div>
            </div>
            <div class="sev-box-clickable" onclick="app.navigate('security', { securityTab: 'cve', severity: 'LOW' })" style="background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 8px; padding: 10px 6px;">
              <div style="font-size: 10px; font-weight: 700; color: #1e40af;">LOW</div>
              <div style="font-size: 20px; font-weight: 800; color: #2563eb;">${Number(vulnDist.low || 0)}</div>
              <div style="font-size: 10px; color: #1e40af;">${pct(vulnDist.low)}%</div>
            </div>
          </div>
          <div style="font-size: 11px; color: #64748b; margin-top: 10px; text-align: center;">
            Click any severity tile to drill down into Security Center findings
          </div>
        </div>

        <!-- Panel C: Runtime Threat Analytics -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#d97706" stroke-width="2.5"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              <span>C. Runtime Threat Analytics (Falco eBPF)</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('monitoring')">Alerts (${Number(rt.total ?? state.alerts.length)})</button>
          </div>

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 12px;">
            <div style="background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 8px 12px;">
              <div style="font-size: 10px; font-weight: 700; color: #991b1b;">UNRESOLVED</div>
              <div style="font-size: 18px; font-weight: 800; color: #dc2626;">${Number(rt.unresolvedCount ?? 0)}</div>
            </div>
            <div style="background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; padding: 8px 12px;">
              <div style="font-size: 10px; font-weight: 700; color: #166534;">RESOLVED / FP</div>
              <div style="font-size: 18px; font-weight: 800; color: #15803d;">${Number(rt.resolvedCount ?? 0)}</div>
            </div>
          </div>

          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 10px;">
            ${Object.entries(rt.priorityDistribution || {}).filter(([, count]) => count > 0).map(([prio, count]) => `
              <span class="badge ${prio === 'CRITICAL' ? 'badge-critical' : (prio === 'HIGH' ? 'badge-high' : 'badge-warn')}" style="font-size: 10px;">
                ${escapeHtml(prio)}: ${Number(count)}
              </span>
            `).join('') || '<span style="font-size: 11px; color: #64748b;">No runtime alerts in filter scope</span>'}
          </div>

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; font-size: 11px; margin-bottom: 10px;">
            <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px;">
              <div style="font-weight: 700; color: #475569; margin-bottom: 4px;">TOP AFFECTED CONTAINERS</div>
              ${(rt.topAffectedContainers || []).slice(0, 3).map(ct => `
                <div style="display: flex; justify-content: space-between; margin-top: 2px;">
                  <code>${escapeHtml(ct.name || ct.containerName)}</code>
                  <strong>${Number(ct.count || 0)}</strong>
                </div>
              `).join('') || '<div style="color:#94a3b8;">None</div>'}
            </div>
            <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px;">
              <div style="font-weight: 700; color: #475569; margin-bottom: 4px;">TOP TRIGGERED RULES</div>
              ${(rt.topTriggeredRules || []).slice(0, 3).map(rl => `
                <div style="display: flex; justify-content: space-between; gap: 4px; margin-top: 2px;">
                  <span style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(rl.ruleName || rl.name)}</span>
                  <strong>${Number(rl.count || 0)}</strong>
                </div>
              `).join('') || '<div style="color:#94a3b8;">None</div>'}
            </div>
          </div>

          ${(rt.alertsOverTime || []).length > 0 ? `
            <div style="font-size: 10.5px; color: #64748b; display: flex; gap: 8px; flex-wrap: wrap;">
              ${rt.alertsOverTime.slice(-5).map(b => `
                <span>${escapeHtml(b.date || b.label)}: <strong>${Number(b.count || 0)}</strong></span>
              `).join(' &bull; ')}
            </div>
          ` : ''}
        </div>

        <!-- Panel D: Pipeline Analytics -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              ${icons.pipelines}
              <span>D. Pipeline Analytics (7 Security Gates)</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('pipelines')">Pipeline Center</button>
          </div>

          <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 12px; text-align: center;">
            <div style="background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; padding: 8px 4px;">
              <div style="font-size: 9.5px; font-weight: 700; color: #166534;">SUCCESS RATE</div>
              <div style="font-size: 17px; font-weight: 800; color: #15803d;">${Number(pl.successRate ?? 0)}%</div>
            </div>
            <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 4px;">
              <div style="font-size: 9.5px; font-weight: 700; color: #475569;">PASSED / FAILED</div>
              <div style="font-size: 15px; font-weight: 800;">
                <span style="color:#10b981;">${Number(pl.successful ?? 0)}</span> / <span style="color:#ef4444;">${Number(pl.failed ?? 0)}</span>
              </div>
            </div>
            <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 4px;">
              <div style="font-size: 9.5px; font-weight: 700; color: #475569;">AVG DURATION</div>
              <div style="font-size: 17px; font-weight: 800; color: #2563eb;">${Number(pl.avgDurationSeconds ?? 0)}s</div>
            </div>
            <div style="background: #fff7ed; border: 1px solid #fed7aa; border-radius: 8px; padding: 8px 4px;">
              <div style="font-size: 9.5px; font-weight: 700; color: #9a3412;">TOP BLOCKER</div>
              <div style="font-size: 11px; font-weight: 700; color: #c2410c; margin-top: 3px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(pl.mostFrequentlyFailingStage || 'None')}">
                ${escapeHtml(pl.mostFrequentlyFailingStage || 'None')}
              </div>
            </div>
          </div>

          <div style="display: flex; flex-direction: column; gap: 6px;">
            ${(pl.recentExecutions || state.pipelines || []).slice(0, 3).map(p => `
              <div style="display: flex; align-items: center; justify-content: space-between; padding: 7px 10px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 11.5px;">
                <div>
                  <div style="display: flex; align-items: center; gap: 6px;">
                    <strong style="color: #0f172a;">#${escapeHtml(p.executionNumber)}</strong>
                    <span class="badge ${p.status === 'PASSED' ? 'badge-pass' : (p.status === 'FAILED' ? 'badge-fail' : 'badge-low')}" style="font-size: 9.5px;">${escapeHtml(p.status)}</span>
                    <code>${escapeHtml(p.branch)}</code>
                  </div>
                  <div style="color: #64748b; font-size: 10px; margin-top: 2px;">
                    ${(p.stages || []).map(st => {
                      const ok = st.status === 'PASSED' || st.status === 'SUCCESS';
                      const fail = st.status === 'FAILED';
                      return `<span style="color:${ok ? '#10b981' : (fail ? '#ef4444' : '#94a3b8')}; margin-right: 4px;">●</span>`;
                    }).join('')}
                    <span>${Number(p.durationSeconds || 0)}s</span>
                  </div>
                </div>
                <button class="app-action-btn" onclick="app.selectExecution('${escapeHtml(p.id)}'); app.navigate('pipelines');">Inspect</button>
              </div>
            `).join('') || renderEmptyState('No pipeline runs match active filters')}
          </div>
        </div>

        <!-- Panel E: Compliance Trends (Real Stored Evaluations Only) -->
        <div class="soc-card">
          <div class="soc-card-header">
            <div class="soc-card-title">
              ${icons.compliance}
              <span>E. Compliance Posture Trends</span>
            </div>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('compliance')">Compliance Center</button>
          </div>

          ${complianceTrends.length === 0 ? renderEmptyState('No compliance audit snapshots recorded yet', 'Trigger a Re-Audit in Compliance & Audit Center to record a baseline.') : `
            ${complianceTrends.length === 1 ? `
              <div style="padding: 12px; background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 8px; margin-bottom: 12px; font-size: 12px; color: #1e40af;">
                <strong>Stored Baseline Evaluation Recorded:</strong> Only 1 real audit evaluation exists in storage. Run <em>Trigger Re-Audit</em> in Compliance Center to build multi-point historical compliance trends.
              </div>
            ` : ''}
            <div style="display: flex; flex-direction: column; gap: 8px;">
              ${complianceTrends.slice(-5).map(ev => {
                const passedCnt = ev.passed ?? ev.passedControls;
                const totalCnt = ev.total ?? ev.totalControls;
                return `
                  <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 12px;">
                    <div>
                      <div style="font-weight: 700; color: #0f172a;">${escapeHtml(ev.label || ev.source || 'Audit Evaluation')}</div>
                      <div style="font-size: 10.5px; color: #64748b;">
                        ${escapeHtml(formatDateTime(ev.timestamp || ev.evaluatedAt))}
                        ${typeof passedCnt === 'number' && typeof totalCnt === 'number' ? ` &bull; ${passedCnt}/${totalCnt} controls passed` : ''}
                      </div>
                    </div>
                    <span class="badge ${Number(ev.overallScore || ev.score || 0) >= 80 ? 'badge-pass' : 'badge-warn'}" style="font-size: 12px;">
                      ${Number(ev.overallScore ?? ev.score ?? 0)}%
                    </span>
                  </div>
                `;
              }).join('')}
            </div>
          `}
        </div>
      </div>
    `;
  }

  function renderTopSecurityRisks() {
    const risks = (state.summary && Array.isArray(state.summary.topSecurityRisks))
      ? state.summary.topSecurityRisks
      : [];

    return `
      <div class="card" style="margin-bottom: 0;">
        <div class="card-header">
          <div class="card-title">
            ${icons.incidents}
            <span>Top Security Risks (${risks.length})</span>
          </div>
          <span class="badge badge-critical" style="font-size: 10px;">Prioritized Action Queue</span>
        </div>
        <div class="card-body" style="padding: 14px; display: flex; flex-direction: column; gap: 10px; max-height: 440px; overflow-y: auto;">
          ${risks.length === 0 ? renderEmptyState('No active risks matching current filters', 'All open risks are resolved or outside the selected filter scope.') : risks.map((risk, idx) => {
            const sev = (risk.severity || 'MEDIUM').toUpperCase();
            const sevCls = sev === 'CRITICAL' ? 'sev-critical' : (sev === 'HIGH' ? 'sev-high' : 'sev-medium');
            const badgeCls = sev === 'CRITICAL' ? 'badge-critical' : (sev === 'HIGH' ? 'badge-high' : 'badge-warn');
            const encodedRiskId = escapeHtml(risk.id || `risk-${idx}`);
            return `
              <div class="risk-item-card ${sevCls}">
                <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px;">
                  <div style="display: flex; align-items: center; gap: 6px; min-width: 0;">
                    <span class="badge badge-low" style="font-size: 10px;">#${idx + 1}</span>
                    <strong style="font-size: 12.5px; color: #0f172a; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(risk.title)}</strong>
                  </div>
                  <div style="display: flex; align-items: center; gap: 6px; flex-shrink: 0;">
                    <span class="badge ${badgeCls}" style="font-size: 9.5px;">${escapeHtml(sev)}</span>
                    <span style="font-size: 11px; font-weight: 700; color: #475569;">${Number(risk.riskScore || 0)} pts</span>
                  </div>
                </div>
                <div style="font-size: 11.5px; color: #475569;">${escapeHtml(risk.description)}</div>
                <div style="font-size: 11px; color: #64748b; display: flex; flex-wrap: wrap; gap: 10px;">
                  <span>App: <strong>${escapeHtml(risk.application || 'Platform')}</strong></span>
                  <span>Source: <code>${escapeHtml(risk.detectionSource || 'SOC')}</code></span>
                </div>
                <div style="font-size: 11px; color: #1e40af; background: #eff6ff; padding: 5px 8px; border-radius: 6px;">
                  <strong>Next Action:</strong> ${escapeHtml(risk.recommendedAction || 'Review and remediate finding')}
                </div>
                <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-top: 2px;">
                  <button class="app-action-btn" onclick="app.investigateTopRisk('${encodedRiskId}')">Investigate</button>
                  <button class="app-action-btn" onclick="app.viewTopRiskDetails('${encodedRiskId}')">View Details</button>
                  <button class="app-action-btn" style="color: #2563eb; border-color: #bfdbfe;" onclick="app.openTopRiskModule('${encodedRiskId}')">Open Related Module →</button>
                </div>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;
  }

  function renderIntegrationHealthWidget() {
    const ih = state.integrationHealth || {};
    const items = Array.isArray(ih.integrations) ? ih.integrations : [];
    const sum = ih.summary || { connected: 0, disconnected: 0, degraded: 0, unknown: 0 };

    return `
      <div class="card" style="margin-bottom: 0;">
        <div class="card-header">
          <div>
            <div class="card-title">
              ${icons.opa}
              <span>Live Integration Health (9 Tools)</span>
            </div>
            <div style="font-size: 10.5px; color: #64748b; margin-top: 2px;">
              Checked: ${ih.checkedAt ? escapeHtml(formatTimeShort(ih.checkedAt)) : 'Not probed yet'}
              &bull; <span style="color:#15803d; font-weight:600;">${Number(sum.connected || 0)} Connected</span>
              &bull; <span style="color:#b91c1c; font-weight:600;">${Number(sum.disconnected || 0)} Disconnected</span>
              ${Number(sum.degraded || 0) > 0 ? `&bull; <span style="color:#b45309; font-weight:600;">${Number(sum.degraded)} Degraded</span>` : ''}
            </div>
          </div>
          <button class="btn btn-outline btn-sm" onclick="app.checkIntegrationHealth()" ${state.integrationCheckLoading ? 'disabled' : ''}>
            ${state.integrationCheckLoading ? 'Probing...' : 'Check Health'}
          </button>
        </div>
        <div class="card-body" style="padding: 14px;">
          ${items.length === 0 ? renderEmptyState('Integration health telemetry unavailable', 'Click Check Health to probe host CLIs and service endpoints.') : `
            <div class="integration-health-grid">
              ${items.map(tool => {
                const st = (tool.status || 'UNKNOWN').toUpperCase();
                const tileCls = st === 'CONNECTED' ? 'status-connected' : (st === 'DEGRADED' ? 'status-degraded' : (st === 'DISCONNECTED' ? 'status-disconnected' : ''));
                const badgeCls = st === 'CONNECTED' ? 'badge-pass' : (st === 'DEGRADED' ? 'badge-warn' : (st === 'DISCONNECTED' ? 'badge-disconnected' : 'badge-unknown'));
                return `
                  <div class="integration-health-tile ${tileCls}" title="${escapeHtml(tool.details || tool.endpoint || '')}">
                    <div style="display: flex; justify-content: space-between; align-items: center; gap: 4px;">
                      <strong style="font-size: 12px; color: #0f172a;">${escapeHtml(tool.displayName || tool.name)}</strong>
                      <span class="badge ${badgeCls}" style="font-size: 9px; padding: 1px 5px;">${escapeHtml(st)}</span>
                    </div>
                    <div style="font-size: 10.5px; color: #475569; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                      ${escapeHtml(tool.details || tool.category || 'Host probe')}
                    </div>
                    <div style="font-size: 9.5px; color: #94a3b8; display: flex; justify-content: space-between;">
                      <span>${escapeHtml(tool.category || '')}</span>
                      <span>${tool.lastSuccessfulCheck ? escapeHtml(formatTimeShort(tool.lastSuccessfulCheck)) : 'Never ok'}</span>
                    </div>
                  </div>
                `;
              }).join('')}
            </div>
          `}
        </div>
      </div>
    `;
  }

  function renderAppRiskIntelligenceTable() {
    const rawList = (state.summary && Array.isArray(state.summary.appRiskIntelligence) && state.summary.appRiskIntelligence.length > 0)
      ? state.summary.appRiskIntelligence
      : state.projects;

    const filterProj = state.dashboardFilters.projectId;
    const rows = filterProj ? rawList.filter(p => p.id === filterProj) : rawList;

    return `
      <div class="card" style="margin-bottom: 22px;">
        <div class="card-header">
          <div class="card-title">
            ${icons.projects}
            <span>Application Risk Intelligence</span>
            <button class="app-action-btn" style="margin-left: 6px; font-size: 10.5px;" onclick="app.viewRiskMethodology()" title="Inspect Risk Classification formula vs Security Score">
              ⓘ Risk Logic
            </button>
          </div>
          <div style="display: flex; gap: 8px;">
            <button class="btn btn-primary btn-sm" onclick="app.openModal('addProject')" ${!hasSecOpsAccess() ? 'title="Requires ADMIN or SECOPS_LEAD"' : ''}>+ Add Application</button>
            <button class="btn btn-outline btn-sm" onclick="app.navigate('projects')">View All</button>
          </div>
        </div>
        <div class="card-body" style="padding: 0; overflow-x: auto;">
          ${rows.length === 0 ? `<div style="padding: 16px;">${renderEmptyState('No applications match the active filter')}</div>` : `
            <table style="width: 100%; border-collapse: collapse;">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Repo / Branch</th>
                  <th>Tech Stack</th>
                  <th>Security Score</th>
                  <th>Crit / High / Med / Low</th>
                  <th>Last Scan</th>
                  <th>Pipeline</th>
                  <th>K8s Deployment</th>
                  <th>Runtime Status</th>
                  <th title="Derived from vulnerability severity, runtime alerts, OPA violations & compliance gaps — distinct from Security Score">Risk Classification ⓘ</th>
                  <th style="text-align: right;">Actions</th>
                </tr>
              </thead>
              <tbody>
                ${rows.map(p => {
                  const score = Number(p.securityScore ?? 0);
                  const scoreCol = score >= 80 ? '#10b981' : (score >= 70 ? '#f59e0b' : '#ef4444');
                  const lastScan = p.lastScannedAt || p.lastScanTimestamp;
                  const rtStatus = String(p.runtimeSecurityStatus || 'UNKNOWN').toUpperCase();
                  const rtAlert = rtStatus.includes('ALERT') || rtStatus.includes('CRITICAL');
                  const rtWarn = rtStatus.includes('WARNING');
                  const rtContained = rtStatus.includes('CONTAINED');
                  const rtStyle = rtAlert
                    ? 'background:#fef2f2;color:#991b1b;border:1px solid #fecaca;'
                    : (rtWarn
                      ? 'background:#fffbeb;color:#b45309;border:1px solid #fde68a;'
                      : (rtContained
                        ? 'background:#f3e8ff;color:#7e22ce;border:1px solid #d8b4fe;'
                        : 'background:#f0fdf4;color:#166534;border:1px solid #bbf7d0;'));

                  const riskClass = p.riskClassification || (score < 70 ? 'High Risk' : (score < 85 ? 'Medium Risk' : 'Low Risk'));
                  const riskLower = riskClass.toLowerCase();
                  const riskCls = riskLower.includes('critical') ? 'risk-tier-critical' : (riskLower.includes('high') ? 'risk-tier-high' : (riskLower.includes('medium') ? 'risk-tier-medium' : 'risk-tier-low'));
                  const riskTooltip = [
                    p.riskFormula ? `Formula: ${p.riskFormula}` : '',
                    Array.isArray(p.riskFactors) && p.riskFactors.length > 0 ? `Factors: ${p.riskFactors.join('; ')}` : ''
                  ].filter(Boolean).join(' | ');

                  return `
                    <tr>
                      <td>
                        <div style="font-weight: 700; color: #0f172a;">${escapeHtml(p.name)}</div>
                        <div style="font-size: 10.5px; color: #64748b;">${escapeHtml(p.description || 'Microservice')}</div>
                      </td>
                      <td>
                        <div style="font-size: 11.5px; color: #2563eb; font-weight: 600;">${escapeHtml(p.repositoryUrl ? p.repositoryUrl.replace(/^https?:\/\/(www\.)?/, '').slice(0, 28) : p.name)}</div>
                        <div style="font-size: 10.5px; color: #64748b;"><code>${escapeHtml(p.defaultBranch || 'main')}</code></div>
                      </td>
                      <td>
                        <span class="badge badge-low" style="font-size: 10px;">${escapeHtml(p.language || 'Unknown')}</span>
                        <div style="font-size: 10px; color: #64748b; margin-top: 2px;">${escapeHtml(p.framework || '')}</div>
                      </td>
                      <td>
                        <div style="display: flex; align-items: center; gap: 6px;">
                          <div style="width: 56px; height: 7px; background: #e2e8f0; border-radius: 4px; overflow: hidden;">
                            <div style="width: ${Math.min(100, Math.max(0, score))}%; height: 100%; background: ${scoreCol};"></div>
                          </div>
                          <span style="font-weight: 700; font-size: 12px; color: ${scoreCol};">${score}%</span>
                        </div>
                      </td>
                      <td>
                        <div style="display: flex; gap: 3px; flex-wrap: wrap;">
                          <span class="badge badge-critical" style="font-size: 9.5px; padding: 1px 4px;">${Number(p.criticalCount ?? 0)}C</span>
                          <span class="badge badge-high" style="font-size: 9.5px; padding: 1px 4px;">${Number(p.highCount ?? 0)}H</span>
                          <span class="badge badge-warn" style="font-size: 9.5px; padding: 1px 4px;">${Number(p.mediumCount ?? 0)}M</span>
                          <span class="badge badge-low" style="font-size: 9.5px; padding: 1px 4px;">${Number(p.lowCount ?? 0)}L</span>
                        </div>
                      </td>
                      <td style="font-size: 11px; color: #64748b; white-space: nowrap;">
                        ${lastScan ? escapeHtml(formatDateTime(lastScan)) : 'Never scanned'}
                      </td>
                      <td>
                        <span class="badge ${p.pipelineStatus === 'PASSED' ? 'badge-pass' : (p.pipelineStatus === 'FAILED' ? 'badge-fail' : 'badge-low')}" style="font-size: 10px;">${escapeHtml(p.pipelineStatus || 'UNKNOWN')}</span>
                      </td>
                      <td>
                        <span class="badge" style="font-size: 10px; background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0;">${escapeHtml(p.deploymentStatus || 'UNKNOWN')}</span>
                      </td>
                      <td>
                        <span class="badge" style="font-size: 10px; ${rtStyle}">
                          ${escapeHtml(p.runtimeSecurityStatus || 'UNKNOWN')}
                        </span>
                      </td>
                      <td>
                        <span class="risk-tier-pill ${riskCls}" title="${escapeHtml(riskTooltip || 'Click Risk Logic for classification formula')}">
                          ${escapeHtml(riskClass)}
                          ${typeof p.riskScore === 'number' ? `<span style="opacity: 0.75;">(${p.riskScore})</span>` : ''}
                        </span>
                      </td>
                      <td style="text-align: right; white-space: nowrap;">
                        <div style="display: inline-flex; gap: 4px;">
                          <button class="app-action-btn" title="Scan Application with Trivy" onclick="app.scanProject('${escapeHtml(p.id)}')">${icons.play} Scan</button>
                          <button class="app-action-btn" title="View Vulnerabilities" onclick="app.viewProjectVulns('${escapeHtml(p.id)}')">${icons.search} Vulns</button>
                          <button class="app-action-btn" title="View Scan History" onclick="app.viewScanHistory('${escapeHtml(p.id)}')">${icons.history} History</button>
                          <button class="app-action-btn" title="View Pipeline" onclick="app.viewProjectPipeline('${escapeHtml(p.id)}')">⚙️ Pipeline</button>
                          <button class="app-action-btn" title="View Runtime Threats" onclick="app.viewProjectRuntime('${escapeHtml(p.id)}')">🛡️ Runtime</button>
                          <button class="app-action-btn" title="Generate Security Report" onclick="app.viewProjectReport('${escapeHtml(p.id)}')">${icons.fileText} Report</button>
                        </div>
                      </td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          `}
        </div>
      </div>
    `;
  }

  function renderSecurityEventsTimeline() {
    const categories = ['All Events', 'Vulnerabilities', 'Pipelines', 'Runtime Threats', 'Kubernetes', 'Compliance', 'Incidents'];
    const td = state.timelineData || {};
    const items = Array.isArray(td.items) ? td.items : (state.activityTimeline || []);
    const total = typeof td.total === 'number' ? td.total : items.length;
    const page = Number(td.page || state.timelinePage || 1);
    const totalPages = Math.max(1, Number(td.totalPages || 1));
    const counts = td.countsByCategory || {};

    return `
      <div class="card">
        <div class="card-header">
          <div class="card-title">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
            <span>Security Events Timeline (Audit &amp; Telemetry Stream)</span>
          </div>
          <span class="badge badge-low">${total} Total Events</span>
        </div>

        <div class="timeline-filter-bar">
          ${categories.map(cat => {
            const cnt = counts[cat];
            const active = state.timelineCategory === cat;
            return `
              <button class="timeline-filter-pill ${active ? 'active' : ''}" onclick="app.setTimelineCategory('${escapeHtml(cat)}')">
                ${escapeHtml(cat)}${typeof cnt === 'number' ? ` (${cnt})` : ''}
              </button>
            `;
          }).join('')}
        </div>

        <div class="card-body" style="padding: 16px;">
          ${items.length === 0 ? renderEmptyState('No security events in this category or filter', 'Try selecting All Events or clearing dashboard filters.') : `
            <div class="soc-timeline">
              ${items.map(event => {
                const sev = String(event.severity || 'INFO').toUpperCase();
                const dotCls = sev === 'CRITICAL' ? 'critical' : (sev === 'HIGH' ? 'high' : (sev === 'WARNING' || sev === 'MEDIUM' ? 'warning' : 'info'));
                const badgeCls = sev === 'CRITICAL' ? 'badge-critical' : (sev === 'HIGH' ? 'badge-high' : (sev === 'WARNING' || sev === 'MEDIUM' ? 'badge-warn' : 'badge-low'));
                const title = event.eventType || event.title || 'Security Event';
                const src = event.sourceTechnology || event.source || 'SOC Engine';
                const cat = event.category || event.type || 'General';
                return `
                  <div class="soc-timeline-item">
                    <div class="soc-timeline-dot ${dotCls}"></div>
                    <div class="soc-timeline-content">
                      <div style="display: flex; justify-content: space-between; align-items: baseline; gap: 8px;">
                        <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
                          <strong style="color: #0f172a; font-size: 12.5px;">${escapeHtml(title)}</strong>
                          <span class="badge ${badgeCls}" style="font-size: 9px; padding: 1px 5px;">${escapeHtml(sev)}</span>
                          <span class="badge badge-unknown" style="font-size: 9px; padding: 1px 5px;">${escapeHtml(cat)}</span>
                        </div>
                        <span style="font-size: 10.5px; color: #94a3b8; white-space: nowrap;">${escapeHtml(formatDateTime(event.timestamp))}</span>
                      </div>
                      <div style="color: #475569; font-size: 12px; margin-top: 3px;">${escapeHtml(event.description)}</div>
                      <div class="soc-timeline-time" style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 6px; margin-top: 4px;">
                        <span>
                          app: <strong>${escapeHtml(event.application || 'Platform')}</strong>
                          &bull; source: <code>${escapeHtml(src)}</code>
                          ${event.relatedRecordId ? `&bull; ref: <code>${escapeHtml(event.relatedRecordId)}</code>` : ''}
                        </span>
                      </div>
                    </div>
                  </div>
                `;
              }).join('')}
            </div>
          `}
        </div>

        <div class="timeline-pagination-bar">
          <span>Page <strong>${page}</strong> of <strong>${totalPages}</strong> (${total} events)</span>
          <div style="display: flex; gap: 6px;">
            <button class="app-action-btn" onclick="app.setTimelinePage(${page - 1})" ${page <= 1 ? 'disabled' : ''}>← Prev</button>
            <button class="app-action-btn" onclick="app.setTimelinePage(${page + 1})" ${page >= totalPages ? 'disabled' : ''}>Next →</button>
          </div>
        </div>
      </div>
    `;
  }

  function renderAiAssistantPanel() {
    const suggestedQueries = [
      { icon: '🔍', label: 'Show all critical vulnerabilities', q: 'Show all critical vulnerabilities' },
      { icon: '📉', label: 'Lowest security score app', q: 'Which application has the lowest security score?' },
      { icon: '🚨', label: 'Explain the latest Falco alert', q: 'Explain the latest Falco alert' },
      { icon: '⚙️', label: 'Why did the latest pipeline fail?', q: 'Why did the latest pipeline fail?' },
      { icon: '🛡️', label: 'Kubernetes policy violations', q: 'Which Kubernetes policies have violations?' },
      { icon: '🔥', label: 'Top five security risks', q: 'Show the top five security risks' },
      { icon: '🔌', label: 'Which integrations are disconnected?', q: 'Which integrations are disconnected?' },
      { icon: '📊', label: 'Summarize the security posture', q: 'Summarize the security posture' },
      { icon: '⚠️', label: 'Show unresolved incidents', q: 'Show unresolved incidents' },
      { icon: '⚖️', label: 'Compare application security scores', q: 'Compare security scores between applications' }
    ];

    return `
      <div class="card ai-panel" style="position: sticky; top: 16px;">
        <div class="card-header" style="border-bottom: 1px solid #f3e8ff; background: transparent; padding: 12px 14px;">
          <div class="card-title" style="color: #6b21a8;">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#7e22ce" stroke-width="2.5"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm1 14.5h-2v-2h2zm0-4.5h-2V7h2z"/></svg>
            <span>DevSecOps AI Assistant</span>
          </div>
          <div style="display: flex; align-items: center; gap: 6px;">
            ${state.ollamaAvailable
              ? `<span class="badge" style="background: #dcfce7; color: #166534; border: 1px solid #86efac; font-size: 9.5px;">🟢 Ollama — ${escapeHtml(state.ollamaModel || 'Connected')}</span>`
              : `<span class="badge" style="background: #fef9c3; color: #854d0e; border: 1px solid #fde047; font-size: 9.5px;" title="Deterministic SOC intelligence using live DB & integration health">⚡ Live SOC Engine</span>`
            }
            <button class="app-action-btn" style="font-size: 10px; padding: 2px 6px;" onclick="app.clearAssistantChat()" title="Clear conversation">Clear</button>
          </div>
        </div>

        <div class="card-body" style="padding: 14px;">
          <div id="ai-chat-box" style="height: 360px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; margin-bottom: 14px; padding-right: 4px;">
            ${state.assistantMessages.map(m => `
              <div style="align-self: ${m.sender === 'user' ? 'flex-end' : 'flex-start'}; max-width: 94%; display: flex; flex-direction: column; gap: 4px;">
                <div style="background: ${m.sender === 'user' ? '#2563eb' : '#ffffff'}; color: ${m.sender === 'user' ? '#ffffff' : '#0f172a'}; padding: 10px 13px; border-radius: 10px; font-size: 12px; border: ${m.sender === 'user' ? 'none' : '1px solid #e2e8f0'}; box-shadow: 0 1px 2px rgba(0,0,0,0.04); line-height: 1.55;">
                  ${formatMarkdown(m.text)}
                </div>
                ${m.model ? `<span style="font-size: 9.5px; color: #94a3b8; padding: 0 4px;">via ${escapeHtml(m.model)}</span>` : ''}
                ${(m.actions && m.actions.length > 0) ? `
                  <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                    ${m.actions.map(a => `
                      <button onclick='app.navigate(${JSON.stringify(a.route || "dashboard")}, ${JSON.stringify(a.params || null)})' style="font-size: 10.5px; padding: 3px 10px; border-radius: 6px; border: 1px solid #c084fc; background: #f3e8ff; color: #7e22ce; cursor: pointer;">
                        → ${escapeHtml(a.label)}
                      </button>
                    `).join('')}
                  </div>
                ` : ''}
              </div>
            `).join('')}
            ${state.assistantLoading ? `
              <div style="align-self: flex-start; background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px 14px; border-radius: 10px; font-size: 12px; color: #64748b; display: flex; align-items: center; gap: 8px;">
                <span style="display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #7e22ce; animation: pulse 1s infinite;"></span>
                <span>${state.ollamaAvailable ? 'Querying Ollama LLM...' : 'Analyzing live SOC telemetry...'}</span>
              </div>
            ` : ''}
          </div>

          <!-- All 10 Suggested SOC Queries -->
          <div style="margin-bottom: 10px;">
            <div style="font-size: 10.5px; font-weight: 700; color: #7e22ce; margin-bottom: 6px;">QUICK SOC INTELLIGENCE QUERIES (10)</div>
            <div style="display: flex; flex-wrap: wrap; gap: 4px; max-height: 145px; overflow-y: auto;">
              ${suggestedQueries.map(sq => `
                <button type="button" class="ai-chip" style="font-size: 10.5px; padding: 4px 8px; margin: 0;" onclick='app.askAssistant(${JSON.stringify(sq.q)})'>
                  ${sq.icon} ${escapeHtml(sq.label)}
                </button>
              `).join('')}
            </div>
          </div>

          <form id="ai-form" onsubmit="app.handleAssistantSubmit(event)" style="display: flex; gap: 8px;">
            <input type="text" id="ai-input" class="form-control" placeholder="Ask AI about CVEs, Falco, OPA, risks..." style="font-size: 12px;" required ${state.assistantLoading ? 'disabled' : ''} />
            <button type="submit" class="btn btn-primary btn-sm" style="background: #7e22ce;" ${state.assistantLoading ? 'disabled' : ''}>Send</button>
          </form>
        </div>
      </div>
    `;
  }

  // 1. Executive Security Dashboard Page (Enterprise SOC)
  function renderDashboardPage() {
    return `
      ${state.apiError ? renderErrorBanner(state.apiError) : ''}

      <!-- 0. Global Dashboard Search & Compact Filter Bar -->
      ${renderDashboardSearchAndFilters()}
      ${renderGlobalSearchResults()}

      <!-- 1. Top 11 Clickable Live Security Metrics Cards -->
      ${renderDashboardMetrics()}

      <!-- 2. Five Security Posture Analytics Panels (A-E) -->
      ${renderPostureAnalytics()}

      <!-- 3. Top Security Risks & Live Integration Health (9 Tools) -->
      <div class="soc-ops-grid">
        ${renderTopSecurityRisks()}
        ${renderIntegrationHealthWidget()}
      </div>

      <!-- 4. Main Layout: Application Risk Intelligence + Security Events Timeline + AI Assistant -->
      <div class="soc-main-split">
        <div>
          ${renderAppRiskIntelligenceTable()}
          ${renderSecurityEventsTimeline()}
        </div>
        <div>
          ${renderAiAssistantPanel()}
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
    const statusFilter = state.activePipelineStatusFilter || 'ALL';
    const projFilter = state.activePipelineProjectFilter || '';
    const filteredPipelines = state.pipelines.filter(p => {
      if (statusFilter !== 'ALL' && p.status !== statusFilter) return false;
      if (projFilter && p.projectId !== projFilter) return false;
      return true;
    });
    const exec = (state.selectedExecution && (!projFilter || state.selectedExecution.projectId === projFilter) && (statusFilter === 'ALL' || state.selectedExecution.status === statusFilter))
      ? state.selectedExecution
      : (filteredPipelines[0] || state.selectedExecution || state.pipelines[0]);

    const filterLabelParts = [];
    if (statusFilter !== 'ALL') filterLabelParts.push(`Status: ${statusFilter}`);
    if (projFilter) {
      const projObj = state.projects.find(pr => pr.id === projFilter);
      filterLabelParts.push(`Project: ${projObj ? projObj.name : projFilter}`);
    }

    return `
      ${filterLabelParts.length > 0 ? `
        <div class="soc-active-filter-pill">
          <span>Filtered by: ${escapeHtml(filterLabelParts.join(' • '))}</span>
          <button class="app-action-btn" onclick="app.clearPipelineFilters()">Clear ✕</button>
        </div>
      ` : ''}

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
                <span style="font-size: 17px; font-weight: 700;">Execution #${escapeHtml(exec.executionNumber)}</span>
                <span class="badge ${exec.status === 'PASSED' ? 'badge-pass' : (exec.status === 'FAILED' ? 'badge-fail' : 'badge-low')}">${escapeHtml(exec.status)}</span>
                <span style="font-size: 12px; color: #64748b;">branch: <code>${escapeHtml(exec.branch)}</code> (${escapeHtml(exec.commitHash)})</span>
              </div>
              <div style="font-size: 12px; color: #64748b; margin-top: 4px;">
                Triggered by: <strong>${escapeHtml(exec.triggeredBy)}</strong> &bull; Total Duration: <strong>${Number(exec.durationSeconds || 0)}s</strong> &bull; Current Stage: <strong>${escapeHtml(exec.currentStage || 'Completed')}</strong>
              </div>
            </div>

            <div style="display: flex; gap: 8px;">
              ${exec.status === 'FAILED' ? `
                <button class="btn btn-primary btn-sm" onclick="app.retryPipeline('${escapeHtml(exec.id)}')">🔄 Retry Failed Stage</button>
              ` : ''}
              ${exec.status === 'RUNNING' ? `
                <button class="btn btn-danger btn-sm" onclick="app.cancelPipeline('${escapeHtml(exec.id)}')">Cancel Execution</button>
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
              ${(exec.stages || []).map((s, idx) => {
                const isOk = s.status === 'PASSED' || s.status === 'SUCCESS';
                const isFail = s.status === 'FAILED';
                return `
                  <div class="stage-pill ${isOk ? 'passed' : (isFail ? 'failed' : 'skipped')}" style="padding: 10px; border-radius: 8px; border: 1px solid ${isOk ? '#bbf7d0' : (isFail ? '#fecaca' : '#e2e8f0')}; background: ${isOk ? '#f0fdf4' : (isFail ? '#fef2f2' : '#ffffff')};">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                      <span style="font-weight: 700; font-size: 11px; color: #475569;">#${idx + 1}</span>
                      <span class="badge ${isOk ? 'badge-pass' : (isFail ? 'badge-fail' : 'badge-low')}" style="font-size: 9px; padding: 1px 4px;">
                        ${escapeHtml(s.status)}
                      </span>
                    </div>
                    <div style="font-weight: 600; font-size: 11.5px; color: #0f172a; line-height: 1.3; min-height: 30px;">${escapeHtml(s.name)}</div>
                    <div style="font-size: 10px; color: #64748b; margin-top: 4px;">${Number(s.duration || s.durationSeconds || 0)}s</div>
                  </div>
                `;
              }).join('')}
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
                  <span style="color: #64748b;">[${escapeHtml(log.timestamp ? (log.timestamp.split('T')[1] || '').split('.')[0] : '12:00:00')}]</span>
                  <span style="color: ${log.level === 'ERROR' ? '#ef4444' : (log.level === 'WARN' ? '#f59e0b' : (log.level === 'STAGE' ? '#38bdf8' : '#a7f3d0'))}; font-weight: ${log.level === 'STAGE' ? '700' : 'normal'};">
                    ${escapeHtml(log.message)}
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
          <div class="card-title">Pipeline History & Execution Records (${filteredPipelines.length})</div>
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
              ${filteredPipelines.map(p => `
                <tr class="${exec && exec.id === p.id ? 'active-row' : ''}">
                  <td><strong>#${escapeHtml(p.executionNumber)}</strong></td>
                  <td>${escapeHtml(p.projectId ? p.projectId.replace('proj-', '') : 'app')}</td>
                  <td><code>${escapeHtml(p.branch)}</code> &bull; ${escapeHtml(p.commitHash)}</td>
                  <td><span class="badge ${p.status === 'PASSED' ? 'badge-pass' : (p.status === 'FAILED' ? 'badge-fail' : 'badge-low')}">${escapeHtml(p.status)}</span></td>
                  <td>${escapeHtml(p.triggeredBy)}</td>
                  <td>${Number(p.durationSeconds || 0)}s</td>
                  <td style="font-size: 11px; color: #64748b;">${escapeHtml(formatDateTime(p.startedAt))}</td>
                  <td>
                    <button class="app-action-btn" onclick="app.selectExecution('${escapeHtml(p.id)}')">View Details</button>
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
    const sevFilter = state.activeSecuritySeverityFilter || 'ALL';
    const projFilter = state.activeSecurityProjectFilter || '';
    const findings = state.findings.filter(f => {
      if (sevFilter !== 'ALL' && String(f.severity || '').toUpperCase() !== sevFilter) return false;
      if (projFilter && f.projectId !== projFilter) return false;
      return true;
    });
    const cves = findings.filter(f => f.category === 'CVE');
    const secrets = findings.filter(f => f.category === 'SECRET');
    const docks = findings.filter(f => f.category === 'DOCKER' || f.category === 'IAC');
    const sast = findings.filter(f => f.category === 'SAST');

    const filterLabelParts = [];
    if (sevFilter !== 'ALL') filterLabelParts.push(`Severity: ${sevFilter}`);
    if (projFilter) {
      const projObj = state.projects.find(pr => pr.id === projFilter);
      filterLabelParts.push(`Project: ${projObj ? projObj.name : projFilter}`);
    }

    return `
      ${filterLabelParts.length > 0 ? `
        <div class="soc-active-filter-pill">
          <span>Filtered by: ${escapeHtml(filterLabelParts.join(' • '))}</span>
          <button class="app-action-btn" onclick="app.clearSecurityFilters()">Clear ✕</button>
        </div>
      ` : ''}

      <!-- Top Application Cards -->
      <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px;">
        ${state.projects.map(p => `
          <div class="card" style="margin-bottom: 0;">
            <div class="card-header">
              <div style="font-weight: 700; font-size: 15px;">${escapeHtml(p.name)}</div>
              <span class="badge ${p.securityScore >= 80 ? 'badge-pass' : (p.securityScore >= 70 ? 'badge-warn' : 'badge-fail')}">${Number(p.securityScore ?? 0)}/100</span>
            </div>
            <div class="card-body" style="padding: 14px 18px; font-size: 12.5px;">
              <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                <span style="color: #64748b;">Branch:</span>
                <code>${escapeHtml(p.defaultBranch)}</code>
              </div>
              <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                <span style="color: #64748b;">Critical Vulnerabilities:</span>
                <span style="font-weight: 700; color: #dc2626;">${Number(p.criticalCount ?? 0)}</span>
              </div>
              <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                <span style="color: #64748b;">Exposed Secrets:</span>
                <span style="font-weight: 700; color: #dc2626;">${Number(p.exposedSecretCount ?? 0)}</span>
              </div>
              <div style="display: flex; justify-content: space-between; margin-top: 10px;">
                <button class="app-action-btn" onclick="app.scanProject('${escapeHtml(p.id)}')">Rescan Now</button>
                <button class="app-action-btn" onclick="app.viewProjectReport('${escapeHtml(p.id)}')">Audit Report</button>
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
                ${cves.length === 0 ? `<tr><td colspan="7" style="text-align: center; padding: 24px; color: #64748b;">No CVE findings match current filter.</td></tr>` : cves.map(f => `
                  <tr>
                    <td>
                      <div style="font-weight: 700; color: #0f172a;">${escapeHtml(f.cveId || 'VULN')}</div>
                      <div style="font-size: 11px; color: #64748b;">${escapeHtml(f.title)}</div>
                    </td>
                    <td><code>${escapeHtml(f.packageName)} @ ${escapeHtml(f.installedVersion)}</code></td>
                    <td><strong style="color: #10b981;">${escapeHtml(f.fixedVersion || 'N/A')}</strong></td>
                    <td><strong>${escapeHtml(f.cvssScore)}</strong></td>
                    <td><span class="badge ${f.severity === 'CRITICAL' ? 'badge-critical' : (f.severity === 'HIGH' ? 'badge-high' : 'badge-warn')}">${escapeHtml(f.severity)}</span></td>
                    <td><span class="badge ${f.remediationStatus === 'RESOLVED' ? 'badge-pass' : 'badge-warn'}">${escapeHtml(f.remediationStatus)}</span></td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button class="app-action-btn" onclick="app.openCveDetails('${escapeHtml(f.id)}')">CVE Details</button>
                      ${f.remediationStatus !== 'RESOLVED' ? `
                        <button class="btn btn-primary btn-sm" onclick="app.openPatchModal('${escapeHtml(f.id)}')">Auto-Patch</button>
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
                    <td><strong>${escapeHtml(s.title)}</strong></td>
                    <td><code>AKIA••••••••••••4J29</code></td>
                    <td>${escapeHtml(s.filePath)}:${Number(s.lineNumber || 1)}</td>
                    <td><span class="badge badge-critical">${escapeHtml(s.severity)}</span></td>
                    <td style="font-size: 12px; color: #64748b;">${escapeHtml(s.remediationGuidance)}</td>
                    <td style="text-align: right;">
                      <button class="btn btn-outline btn-sm" onclick="app.resolveFinding('${escapeHtml(s.id)}')">Revoke &amp; Sync Vault</button>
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
                    <td><span class="badge badge-low">${escapeHtml(d.category)}</span></td>
                    <td>
                      <div style="font-weight: 700;">${escapeHtml(d.title)}</div>
                      <div style="font-size: 11px; color: #64748b;">${escapeHtml(d.description)}</div>
                    </td>
                    <td><code>${escapeHtml(d.filePath)}</code></td>
                    <td>${escapeHtml(d.toolName)}</td>
                    <td><span class="badge ${d.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${escapeHtml(d.severity)}</span></td>
                    <td style="font-size: 12px; color: #475569;">${escapeHtml(d.remediationGuidance)}</td>
                    <td style="text-align: right;">
                      <button class="btn btn-outline btn-sm" onclick="app.resolveFinding('${escapeHtml(d.id)}')">Apply Fix</button>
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
    const alertFilter = state.activeMonitoringAlertFilter || 'ALL';
    const projFilter = state.activeMonitoringProjectFilter || '';
    const projObj = projFilter ? state.projects.find(p => p.id === projFilter) : null;

    const filteredAlerts = state.alerts.filter(a => {
      if (alertFilter === 'UNRESOLVED' && (a.acknowledged || a.status === 'RESOLVED' || a.status === 'FALSE_POSITIVE')) return false;
      if (alertFilter === 'RESOLVED' && !(a.acknowledged || a.status === 'RESOLVED')) return false;
      if (projFilter && a.projectId && a.projectId !== projFilter) {
        if (!projObj || !(a.containerName || '').toLowerCase().includes((projObj.slug || '').toLowerCase())) {
          return false;
        }
      }
      return true;
    });

    const filterLabelParts = [];
    if (alertFilter !== 'ALL') filterLabelParts.push(`Alerts: ${alertFilter}`);
    if (projFilter) filterLabelParts.push(`Project: ${projObj ? projObj.name : projFilter}`);

    return `
      ${filterLabelParts.length > 0 ? `
        <div class="soc-active-filter-pill">
          <span>Filtered by: ${escapeHtml(filterLabelParts.join(' • '))}</span>
          <button class="app-action-btn" onclick="app.clearMonitoringFilters()">Clear ✕</button>
        </div>
      ` : ''}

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
            <span>Sysdig Falco eBPF Runtime Threat Detections (${filteredAlerts.length})</span>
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
              ${filteredAlerts.map(a => {
                const sev = a.severity || a.priority || 'WARNING';
                const desc = a.description || a.output || '';
                const cmd = (a.eventMetadata && a.eventMetadata.command) || a.command || '/bin/sh';
                const proc = (a.eventMetadata && a.eventMetadata.processName) || a.processName || 'sh';
                return `
                  <tr>
                    <td>
                      <span class="badge ${sev === 'CRITICAL' ? 'badge-critical' : 'badge-warn'}">${escapeHtml(sev)}</span>
                    </td>
                    <td>
                      <div style="font-weight: 700; color: #0f172a;">${escapeHtml(a.ruleName)}</div>
                      <div style="font-size: 10.5px; color: #64748b;">${escapeHtml(a.category || 'Unexpected Execution')}</div>
                    </td>
                    <td>
                      <div><code>${escapeHtml(a.containerName)}</code></div>
                      <div style="font-size: 11px; color: #64748b;">${escapeHtml(a.podName)} (${escapeHtml(a.namespace)})</div>
                    </td>
                    <td>
                      <code>${escapeHtml(proc)}</code>
                      <div style="font-size: 10.5px; color: #64748b;">cmd: ${escapeHtml(cmd)}</div>
                    </td>
                    <td style="font-size: 12px; color: #475569; max-width: 300px;">
                      ${escapeHtml(desc)}
                    </td>
                    <td style="font-size: 11px; color: #64748b;">${escapeHtml(formatDateTime(a.timestamp))}</td>
                    <td style="text-align: right; white-space: nowrap;">
                      <button class="app-action-btn" title="Create Incident Dossier" onclick="app.openCreateIncident('${escapeHtml(a.id)}')">Create Incident</button>
                      <button class="app-action-btn" style="color: #7e22ce;" title="${hasSecOpsAccess() ? 'Isolate Container' : 'Requires ADMIN or SECOPS_LEAD'}" onclick="app.confirmIsolateContainer('${escapeHtml(a.containerName)}', '${escapeHtml(a.podName)}')" ${!hasSecOpsAccess() ? 'disabled' : ''}>Isolate</button>
                      <button class="app-action-btn" style="color: #10b981;" title="Mark Resolved" onclick="app.resolveFalcoAlert('${escapeHtml(a.id)}')">Resolve</button>
                      <button class="app-action-btn" title="Mark False Positive" onclick="app.falsePositiveFalcoAlert('${escapeHtml(a.id)}')">FP</button>
                    </td>
                  </tr>
                `;
              }).join('')}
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
    const canEdit = hasSecOpsAccess();
    return `
      <!-- Settings Tabs -->
      <div class="tabs-header">
        <button class="tab-btn ${state.activeSettingsTab === 'general' ? 'active' : ''}" onclick="app.setSettingsTab('general')">General</button>
        <button class="tab-btn ${state.activeSettingsTab === 'policies' ? 'active' : ''}" onclick="app.setSettingsTab('policies')">Security Policies</button>
        <button class="tab-btn ${state.activeSettingsTab === 'notifications' ? 'active' : ''}" onclick="app.setSettingsTab('notifications')">Notifications</button>
        <button class="tab-btn ${state.activeSettingsTab === 'integrations' ? 'active' : ''}" onclick="app.setSettingsTab('integrations')">Integrations (${state.integrations.length})</button>
      </div>

      <div class="card">
        <div class="card-body">
          ${state.activeSettingsTab === 'general' ? `
            <form onsubmit="app.saveSettings(event)">
              <div class="form-group">
                <label class="form-label">Platform Name</label>
                <input type="text" id="setting-platform-name" class="form-control" value="${escapeHtml(state.settings.platformName || 'DevSecOps Enterprise Security & Monitoring Platform')}" />
              </div>
              <div class="form-group">
                <label class="form-label">Default Analysis Branch</label>
                <input type="text" id="setting-default-branch" class="form-control" value="${escapeHtml(state.settings.defaultBranch || 'main')}" />
              </div>
              <div class="form-group">
                <label style="display: flex; align-items: center; gap: 8px; font-size: 13.5px; font-weight: 600;">
                  <input type="checkbox" id="setting-auto-k8s" ${state.settings.autoGenerateK8s !== false ? 'checked' : ''} />
                  <span>Automatically generate Kubernetes YAML manifests for registered projects</span>
                </label>
              </div>
              <button type="submit" class="btn btn-primary" ${!canEdit ? 'disabled title="Requires ADMIN or SECOPS_LEAD role"' : ''}>Save Changes</button>
            </form>
          ` : ''}

          ${state.activeSettingsTab === 'policies' ? `
            <form onsubmit="app.saveSettings(event)">
              <div style="display: flex; flex-direction: column; gap: 14px; margin-bottom: 20px;">
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-crit" ${state.settings.blockDeploymentOnCritical !== false ? 'checked' : ''} />
                  <span>Block CI/CD deployment on Critical CVE vulnerabilities (MANDATORY GATE)</span>
                </label>
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-secrets" ${state.settings.blockDeploymentOnSecrets !== false ? 'checked' : ''} />
                  <span>Block CI/CD deployment on exposed plaintext credentials & secrets</span>
                </label>
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-signing" ${state.settings.requireImageSigning !== false ? 'checked' : ''} />
                  <span>Require Cosign container image signatures before production rollout</span>
                </label>
                <label style="display: flex; align-items: center; gap: 8px; font-weight: 600;">
                  <input type="checkbox" id="pol-nonroot" ${state.settings.requireNonRoot !== false ? 'checked' : ''} />
                  <span>Require non-root USER instruction in Dockerfile (CIS Benchmark 4.1)</span>
                </label>
              </div>
              <button type="submit" class="btn btn-primary" ${!canEdit ? 'disabled title="Requires ADMIN or SECOPS_LEAD role"' : ''}>Save Policies</button>
            </form>
          ` : ''}

          ${state.activeSettingsTab === 'notifications' ? `
            <form onsubmit="app.saveSettings(event)">
              <div class="form-group">
                <label class="form-label">Email Recipients</label>
                <input type="text" id="setting-email-recipients" class="form-control" value="${escapeHtml(state.settings.emailRecipients || 'secops-team@enterprise.internal')}" />
              </div>
              <div class="form-group">
                <label class="form-label">Slack Webhook URL</label>
                <input type="text" id="setting-slack-webhook" class="form-control" value="${escapeHtml(state.settings.slackWebhookUrl || '')}" placeholder="https://example.com/webhook" />
              </div>
              <button type="submit" class="btn btn-primary" ${!canEdit ? 'disabled title="Requires ADMIN or SECOPS_LEAD role"' : ''}>Save Notifications</button>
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
                    <td><strong>${escapeHtml(i.displayName)}</strong></td>
                    <td><span class="badge badge-low">${escapeHtml(i.category)}</span></td>
                    <td><code>${escapeHtml(i.endpointUrl)}</code></td>
                    <td><span class="badge ${i.status === 'CONNECTED' ? 'badge-pass' : (i.status === 'DEGRADED' ? 'badge-warn' : 'badge-disconnected')}">${escapeHtml(i.status)}</span></td>
                    <td style="font-size: 12px; color: #64748b;">${i.lastCheckedAt ? escapeHtml(formatTimeShort(i.lastCheckedAt)) : 'Not probed'}</td>
                    <td>
                      <button class="btn btn-outline btn-sm" onclick="app.testIntegration('${escapeHtml(i.name)}')">Test Connection</button>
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
              <div style="font-weight: 700; font-size: 16px;">Incident Investigation Dossier &bull; ${escapeHtml(inc.id)}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body">
              <div style="margin-bottom: 14px;">
                <div style="display: flex; justify-content: space-between; align-items: center;">
                  <h3 style="font-size: 15px; font-weight: 700; color: #0f172a;">${escapeHtml(inc.title)}</h3>
                  <span class="badge ${inc.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${escapeHtml(inc.severity)}</span>
                </div>
                <div style="font-size: 11.5px; color: #64748b; margin-top: 2px;">
                  Category: <strong>${escapeHtml(inc.threatCategory)}</strong> &bull; Detected: ${escapeHtml(formatDateTime(inc.detectedAt))}
                </div>
              </div>

              <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; font-size: 12px; margin-bottom: 16px;">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px;">
                  <div><strong>Affected App:</strong> ${escapeHtml(inc.affectedApplication)}</div>
                  <div><strong>Container Name:</strong> <code>${escapeHtml(inc.containerName)}</code></div>
                  <div><strong>Kubernetes Pod:</strong> <code>${escapeHtml(inc.podName)}</code></div>
                  <div><strong>Namespace:</strong> ${escapeHtml(inc.namespace || 'production')}</div>
                </div>
              </div>

              <!-- Status & Analyst Controls -->
              <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px;">
                <div>
                  <label class="form-label" style="font-size: 11px; font-weight: 700;">UPDATE INCIDENT STATUS</label>
                  <select id="inc-status-select" class="form-control" style="font-size: 12px;" onchange="app.updateIncidentStatus('${escapeHtml(inc.id)}', this.value)">
                    ${['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'].map(st => `
                      <option value="${st}" ${inc.status === st ? 'selected' : ''}>${st}</option>
                    `).join('')}
                  </select>
                </div>
                <div>
                  <label class="form-label" style="font-size: 11px; font-weight: 700;">ASSIGNED SOC ANALYST</label>
                  <select class="form-control" style="font-size: 12px;" onchange="app.assignIncident('${escapeHtml(inc.id)}', this.value)">
                    ${['Akshay V. (Lead SOC)', 'DevSecOps On-Call', 'Security Automation Engine'].map(an => `
                      <option value="${an}" ${inc.assignedAnalyst === an ? 'selected' : ''}>${an}</option>
                    `).join('')}
                  </select>
                </div>
              </div>

              <!-- Investigation Notes Thread -->
              <div>
                <label class="form-label" style="font-size: 11px; font-weight: 700;">INVESTIGATION AUDIT TRAIL &amp; NOTES</label>
                <div style="max-height: 140px; overflow-y: auto; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; font-size: 12px; margin-bottom: 10px;">
                  ${(inc.notes || inc.investigationNotes || []).map(n => `
                    <div style="margin-bottom: 6px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0;">
                      <div style="font-size: 10.5px; color: #64748b;"><strong>${escapeHtml(n.author || 'Analyst')}</strong> &bull; ${escapeHtml(formatTimeShort(n.timestamp))}</div>
                      <div style="color: #0f172a; margin-top: 2px;">${escapeHtml(typeof n === 'string' ? n : n.note)}</div>
                    </div>
                  `).join('')}
                </div>
                <div style="display: flex; gap: 8px;">
                  <input type="text" id="new-inc-note" class="form-control" placeholder="Add investigation finding or forensic note..." style="font-size: 12px;" />
                  <button class="btn btn-outline btn-sm" onclick="app.addIncidentNote('${escapeHtml(inc.id)}')">Add Note</button>
                </div>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-primary btn-sm" onclick="app.closeModal()">Save &amp; Close</button>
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
              <p>You are requesting zero-trust isolation for container <strong>${escapeHtml(data.containerName)}</strong> running in pod <code>${escapeHtml(data.podName)}</code>.</p>
              <div style="background: #fee2e2; border: 1px solid #fecaca; border-radius: 8px; padding: 12px; margin: 14px 0; color: #991b1b;">
                <strong>Policy Enforcement:</strong> This action applies a restrictive Kubernetes NetworkPolicy blocking all ingress and egress traffic while keeping container memory state intact for forensic memory analysis.
              </div>
              <p style="color: #64748b; font-size: 11.5px;">Note: Container is isolated safely without automatic termination.</p>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
              <button class="btn btn-danger btn-sm" onclick="app.executeContainerIsolation('${escapeHtml(data.containerName)}', '${escapeHtml(data.podName)}')">Confirm Network Isolation</button>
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
              <div style="font-weight: 700; font-size: 16px;">Vulnerability Intelligence &bull; ${escapeHtml(finding.cveId || finding.id)}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px;">
              <div style="margin-bottom: 12px;">
                <h3 style="font-size: 15px; font-weight: 700; color: #0f172a;">${escapeHtml(finding.title)}</h3>
                <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Discovered by: ${escapeHtml(finding.toolName)} &bull; Category: ${escapeHtml(finding.category)}</div>
              </div>

              <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 14px;">
                <div style="padding: 10px; background: #fee2e2; border-radius: 6px;">
                  <div style="font-size: 10px; font-weight: 700; color: #991b1b;">SEVERITY</div>
                  <div style="font-size: 16px; font-weight: 800; color: #dc2626;">${escapeHtml(finding.severity)}</div>
                </div>
                <div style="padding: 10px; background: #fff7ed; border-radius: 6px;">
                  <div style="font-size: 10px; font-weight: 700; color: #9a3412;">CVSS v3.1</div>
                  <div style="font-size: 16px; font-weight: 800; color: #ea580c;">${escapeHtml(finding.cvssScore)}</div>
                </div>
                <div style="padding: 10px; background: #f0fdf4; border-radius: 6px;">
                  <div style="font-size: 10px; font-weight: 700; color: #166534;">FIX STATUS</div>
                  <div style="font-size: 14px; font-weight: 700; color: #166534;">Fixed in ${escapeHtml(finding.fixedVersion || 'N/A')}</div>
                </div>
              </div>

              <div style="margin-bottom: 12px;">
                <strong>Vulnerability Description:</strong>
                <p style="color: #475569; margin-top: 4px;">${escapeHtml(finding.description)}</p>
              </div>

              <div style="margin-bottom: 12px;">
                <strong>Remediation Guidance:</strong>
                <p style="color: #166534; background: #f0fdf4; padding: 10px; border-radius: 6px; border: 1px solid #bbf7d0; margin-top: 4px;">
                  ${escapeHtml(finding.remediationGuidance)}
                </p>
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Close</button>
              ${finding.remediationStatus !== 'RESOLVED' ? `
                <button class="btn btn-primary btn-sm" onclick="app.closeModal(); app.openPatchModal('${escapeHtml(finding.id)}')">Auto-Patch Package</button>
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
                <div id="add-proj-status" style="display:none; padding: 9px 12px; border-radius: 6px; font-size: 12px; margin-top: 8px;"></div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-outline btn-sm" onclick="app.closeModal()">Cancel</button>
                <button type="submit" id="new-proj-submit-btn" class="btn btn-primary btn-sm">Register Repository</button>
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
              <div style="font-weight: 700; font-size: 16px;">Opening Vault Secrets &amp; Enabling Access</div>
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

    if (state.activeModal === 'riskMethodologyModal') {
      const sampleProj = (state.summary && Array.isArray(state.summary.appRiskIntelligence) && state.summary.appRiskIntelligence[0]) || null;
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 640px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Application Risk Classification Methodology</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px; line-height: 1.6;">
              <div style="padding: 12px; background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 8px; margin-bottom: 14px;">
                <strong>Distinct from Security Score (0–100):</strong><br/>
                <em>Security Score</em> measures overall hardening posture (higher = better). <em>Risk Classification</em> quantifies active operational blast-radius and exploitability exposure (higher risk points = worse).
              </div>
              <div style="margin-bottom: 12px;">
                <strong>Risk Score Formula:</strong><br/>
                <code>${escapeHtml((sampleProj && sampleProj.riskFormula) || 'riskScore = (critical * 30) + (high * 15) + (medium * 5) + (openAlerts * 20) + (opaViolations * 18) + (complianceGaps * 10) + (pipelineFailed ? 15 : 0)')}</code>
              </div>
              <table style="width: 100%; font-size: 12px; margin-bottom: 12px;">
                <thead>
                  <tr>
                    <th>Classification</th>
                    <th>Criteria / Threshold</th>
                    <th>Operational Meaning</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><span class="risk-tier-pill risk-tier-critical">Critical Risk</span></td>
                    <td>Critical CVEs &gt; 0 or Risk Score &ge; 60</td>
                    <td>Immediate deployment gate block &amp; urgent remediation required</td>
                  </tr>
                  <tr>
                    <td><span class="risk-tier-pill risk-tier-high">High Risk</span></td>
                    <td>Risk Score 35–59 or Unresolved Falco/OPA alerts</td>
                    <td>Elevated exploitability; prioritize in current sprint</td>
                  </tr>
                  <tr>
                    <td><span class="risk-tier-pill risk-tier-medium">Medium Risk</span></td>
                    <td>Risk Score 15–34</td>
                    <td>Moderate exposure; schedule dependency or policy hardening</td>
                  </tr>
                  <tr>
                    <td><span class="risk-tier-pill risk-tier-low">Low Risk</span></td>
                    <td>Risk Score &lt; 15</td>
                    <td>Within acceptable enterprise SOC baseline</td>
                  </tr>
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

    if (state.activeModal === 'riskDetailsModal') {
      const r = state.modalData || {};
      const sev = String(r.severity || 'MEDIUM').toUpperCase();
      return `
        <div class="modal-backdrop" onclick="if(event.target === this) app.closeModal()">
          <div class="modal-dialog" style="max-width: 600px;">
            <div class="modal-header">
              <div style="font-weight: 700; font-size: 16px;">Security Risk Details &bull; ${escapeHtml(r.title || 'Risk')}</div>
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">✕</button>
            </div>
            <div class="modal-body" style="font-size: 12.5px; line-height: 1.6;">
              <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 12px;">
                <span class="badge ${sev === 'CRITICAL' ? 'badge-critical' : (sev === 'HIGH' ? 'badge-high' : 'badge-warn')}">${escapeHtml(sev)}</span>
                <span class="badge badge-low">Risk Score: ${Number(r.riskScore || 0)} pts</span>
                <span class="badge badge-unknown">${escapeHtml(r.detectionSource || 'SOC')}</span>
              </div>
              <div style="margin-bottom: 10px;"><strong>Affected Application:</strong> ${escapeHtml(r.application || 'Platform')}</div>
              <div style="margin-bottom: 10px;"><strong>Related Record ID:</strong> <code>${escapeHtml(r.relatedId || r.id || 'N/A')}</code></div>
              <div style="margin-bottom: 12px;">
                <strong>Description:</strong>
                <p style="color: #475569; margin-top: 4px;">${escapeHtml(r.description || '')}</p>
              </div>
              <div style="background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 8px; padding: 10px; color: #1e40af;">
                <strong>Recommended Next Action:</strong><br/>
                ${escapeHtml(r.recommendedAction || 'Inspect and remediate in related security module.')}
              </div>
            </div>
            <div class="modal-footer">
              <button class="btn btn-outline btn-sm" onclick="app.closeModal()">Close</button>
              <button class="btn btn-primary btn-sm" onclick="app.closeModal(); app.openTopRiskModule('${escapeHtml(r.id || '')}')">Open Related Module →</button>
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

  // Markdown Formatter (Escapes HTML BEFORE applying safe markdown tags)
  function formatMarkdown(text) {
    if (!text) return '';
    return escapeHtml(text)
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\n\n/g, '<br/><br/>')
      .replace(/\n/g, '<br/>');
  }

  // Public Interface attached to window.app
  window.app = {
    navigate: (page, filterOpts = null) => {
      let normalized = String(page || 'dashboard').trim().replace(/^\/+/, '').toLowerCase();
      if (normalized === 'runtime') normalized = 'monitoring';
      if (!normalized) normalized = 'dashboard';

      if (filterOpts && typeof filterOpts === 'object') {
        if (normalized === 'security') {
          if (filterOpts.securityTab) state.activeSecurityTab = filterOpts.securityTab;
          if (filterOpts.severity !== undefined) state.activeSecuritySeverityFilter = String(filterOpts.severity).toUpperCase();
          if (filterOpts.projectId !== undefined) state.activeSecurityProjectFilter = filterOpts.projectId || '';
        } else if (normalized === 'pipelines') {
          if (filterOpts.pipelineStatus !== undefined) state.activePipelineStatusFilter = String(filterOpts.pipelineStatus).toUpperCase();
          if (filterOpts.projectId !== undefined) state.activePipelineProjectFilter = filterOpts.projectId || '';
        } else if (normalized === 'monitoring') {
          if (filterOpts.alertStatus !== undefined) state.activeMonitoringAlertFilter = String(filterOpts.alertStatus).toUpperCase();
          if (filterOpts.projectId !== undefined) state.activeMonitoringProjectFilter = filterOpts.projectId || '';
        } else if (normalized === 'incidents') {
          if (filterOpts.incidentFilter) state.activeIncidentFilter = String(filterOpts.incidentFilter).toUpperCase();
        }
      }

      state.currentPage = normalized;
      renderApp();
    },

    clearSecurityFilters: () => {
      state.activeSecuritySeverityFilter = 'ALL';
      state.activeSecurityProjectFilter = '';
      renderApp();
    },

    clearPipelineFilters: () => {
      state.activePipelineStatusFilter = 'ALL';
      state.activePipelineProjectFilter = '';
      renderApp();
    },

    clearMonitoringFilters: () => {
      state.activeMonitoringAlertFilter = 'ALL';
      state.activeMonitoringProjectFilter = '';
      renderApp();
    },

    focusAnalyticsSection: () => {
      const el = document.getElementById('soc-posture-analytics');
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    },

    refreshDashboard: async () => {
      const summaryQs = buildDashboardQuery();
      const timelineQs = buildTimelineQuery();
      const [summary, timelineResp, intHealth] = await Promise.all([
        api(`/api/dashboard/summary${summaryQs ? `?${summaryQs}` : ''}`, { silentError: true }),
        api(`/api/timeline?${timelineQs}`, { silentError: true }),
        api('/api/integrations/health', { silentError: true })
      ]);
      if (summary) {
        state.summary = summary;
        state.apiError = null;
      } else {
        state.apiError = 'Unable to reach /api/dashboard/summary.';
      }
      if (timelineResp) {
        if (Array.isArray(timelineResp)) {
          state.activityTimeline = timelineResp;
        } else {
          state.timelineData = timelineResp;
          state.activityTimeline = timelineResp.items || [];
        }
      }
      if (intHealth) state.integrationHealth = intHealth;
      state.lastMonitoringSyncAt = new Date().toISOString();
      renderApp();
    },

    changeRole: async (role) => {
      const res = await api('/api/auth/role', {
        method: 'POST',
        body: JSON.stringify({ role })
      });
      if (res) {
        state.currentRole = res.activeRole || res.role || role;
        showToast('RBAC Role Updated', `Active session role switched to ${state.currentRole}.`, 'info', 2500);
        renderApp();
      }
    },

    setGlobalSearchDraft: (val) => {
      state.globalSearchQuery = val;
    },

    handleGlobalSearchSubmit: async (e) => {
      e.preventDefault();
      const input = document.getElementById('dashboard-global-search');
      const q = (input ? input.value : state.globalSearchQuery || '').trim();
      state.globalSearchQuery = q;
      if (!q) {
        state.searchResults = null;
        await window.app.refreshDashboard();
        return;
      }
      state.searchLoading = true;
      renderApp();

      const f = state.dashboardFilters;
      const params = new URLSearchParams();
      params.set('q', q);
      if (f.severity && f.severity !== 'ALL') params.set('severity', f.severity);
      if (f.projectId) params.set('projectId', f.projectId);
      if (f.dateRange && f.dateRange !== 'ALL') params.set('dateRange', f.dateRange);
      if (f.pipelineStatus && f.pipelineStatus !== 'ALL') params.set('pipelineStatus', f.pipelineStatus);
      if (f.alertStatus && f.alertStatus !== 'ALL') params.set('alertStatus', f.alertStatus);

      const timelineQs = buildTimelineQuery();
      const [res, timelineResp] = await Promise.all([
        api(`/api/search?${params.toString()}`),
        api(`/api/timeline?${timelineQs}`, { silentError: true })
      ]);
      state.searchLoading = false;
      if (res) state.searchResults = res;
      if (timelineResp && !Array.isArray(timelineResp)) {
        state.timelineData = timelineResp;
        state.activityTimeline = timelineResp.items || [];
      }
      renderApp();
    },

    clearGlobalSearch: async () => {
      state.globalSearchQuery = '';
      state.searchResults = null;
      state.timelinePage = 1;
      await window.app.refreshDashboard();
    },

    updateDashboardFilter: async (key, value) => {
      state.dashboardFilters[key] = value;
      state.timelinePage = 1;
      await window.app.refreshDashboard();
      if (state.globalSearchQuery && state.globalSearchQuery.trim()) {
        const fakeEvt = { preventDefault: () => {} };
        await window.app.handleGlobalSearchSubmit(fakeEvt);
      }
    },

    resetDashboardFilters: async () => {
      state.dashboardFilters = {
        dateRange: 'ALL',
        severity: 'ALL',
        projectId: '',
        pipelineStatus: 'ALL',
        alertStatus: 'ALL'
      };
      state.globalSearchQuery = '';
      state.searchResults = null;
      state.timelinePage = 1;
      await window.app.refreshDashboard();
    },

    setScoreTrendRange: (rangeKey) => {
      state.scoreTrendRange = rangeKey;
      renderApp();
    },

    setTimelineCategory: async (category) => {
      state.timelineCategory = category;
      state.timelinePage = 1;
      const timelineResp = await api(`/api/timeline?${buildTimelineQuery()}`);
      if (timelineResp && !Array.isArray(timelineResp)) {
        state.timelineData = timelineResp;
        state.activityTimeline = timelineResp.items || [];
      }
      renderApp();
    },

    setTimelinePage: async (page) => {
      const totalPages = (state.timelineData && state.timelineData.totalPages) || 1;
      const target = Math.max(1, Math.min(totalPages, page));
      state.timelinePage = target;
      const timelineResp = await api(`/api/timeline?${buildTimelineQuery()}`);
      if (timelineResp && !Array.isArray(timelineResp)) {
        state.timelineData = timelineResp;
        state.activityTimeline = timelineResp.items || [];
      }
      renderApp();
    },

    checkIntegrationHealth: async () => {
      state.integrationCheckLoading = true;
      renderApp();
      const res = await api('/api/integrations/health/check', { method: 'POST' });
      state.integrationCheckLoading = false;
      if (res) {
        state.integrationHealth = res;
      }
      renderApp();
    },

    viewRiskMethodology: () => {
      window.app.openModal('riskMethodologyModal');
    },

    investigateTopRisk: (riskId) => {
      const risks = (state.summary && state.summary.topSecurityRisks) || [];
      const risk = risks.find(r => (r.id || '') === riskId) || risks[0];
      if (!risk) return;
      if (risk.targetPage === 'incidents' && risk.relatedId) {
        const inc = state.incidents.find(i => i.id === risk.relatedId);
        if (inc) {
          window.app.openModal('investigateIncident', inc);
          return;
        }
      }
      if (risk.relatedId) {
        const finding = state.findings.find(f => f.id === risk.relatedId || f.cveId === risk.relatedId);
        if (finding) {
          window.app.openModal('cveDetailsModal', finding);
          return;
        }
      }
      window.app.openModal('riskDetailsModal', risk);
    },

    viewTopRiskDetails: (riskId) => {
      const risks = (state.summary && state.summary.topSecurityRisks) || [];
      const risk = risks.find(r => (r.id || '') === riskId) || risks[0];
      if (risk) {
        window.app.openModal('riskDetailsModal', risk);
      }
    },

    openTopRiskModule: (riskId) => {
      const risks = (state.summary && state.summary.topSecurityRisks) || [];
      const risk = risks.find(r => (r.id || '') === riskId) || risks[0];
      if (!risk) return;
      const targetPage = risk.targetPage || 'security';
      const filterOpts = typeof risk.targetFilter === 'object' && risk.targetFilter !== null
        ? risk.targetFilter
        : (typeof risk.targetFilter === 'string' && targetPage === 'security' ? { severity: risk.targetFilter } : {});
      if (risk.projectId && !filterOpts.projectId) filterOpts.projectId = risk.projectId;
      window.app.navigate(targetPage, filterOpts);
    },

    clearAssistantChat: () => {
      state.assistantMessages = [
        {
          sender: 'assistant',
          text: 'Chat cleared. Ask any question about live CVEs, Falco runtime threats, OPA policies, integration health, or application risk classifications.'
        }
      ];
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
      const res = await api(`/api/security/remediations/${jobId}/reject`, { method: 'POST' });
      if (!res) return;
      showToast('Patch Rejected', 'Remediation proposal was rejected.', 'info');
      await fetchInitialData();
      renderApp();
    },

    resolveFinding: async (id) => {
      const res = await api(`/api/security/findings/${id}/status?status=RESOLVED`, { method: 'PATCH' });
      if (!res) return;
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
      const res = await api(`/api/pipelines/${id}/cancel`, { method: 'POST' });
      if (!res) return;
      showToast('Pipeline Cancelled', 'Execution was stopped by operator.', 'warning');
      await fetchInitialData();
      renderApp();
    },

    viewProjectVulns: (id) => {
      window.app.navigate('security', { securityTab: 'cve', severity: 'ALL', projectId: id });
    },

    viewScanHistory: async (id) => {
      const res = await api(`/api/projects/${id}/scans`);
      if (res) {
        window.app.openModal('projectScanHistory', res);
      }
    },

    viewProjectPipeline: (id) => {
      window.app.navigate('pipelines', { pipelineStatus: 'ALL', projectId: id });
    },

    viewProjectRuntime: (id) => {
      window.app.navigate('monitoring', { alertStatus: 'ALL', projectId: id });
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
      if (state.liveMonitoringActive) {
        state.monitoringConnectionState = 'ACTIVE';
        startLiveMonitoringPolling();
        pollLiveTelemetry();
        showToast('Live Monitoring Enabled', 'Controlled 15s live telemetry polling active (pauses when tab is hidden).', 'info', 2500);
      } else {
        state.monitoringConnectionState = 'PAUSED';
        stopLiveMonitoringPolling();
        showToast('Live Monitoring Paused', 'Telemetry background polling paused.', 'info', 2500);
      }
      renderApp();
    },

    // Falco runtime alerts
    resolveFalcoAlert: async (id) => {
      const res = await api(`/api/runtime/alerts/${id}/resolve`, { method: 'POST' });
      if (!res) return;
      showToast('Alert Resolved', 'Falco runtime alert marked as resolved by analyst.', 'success');
      await fetchInitialData();
      renderApp();
    },

    falsePositiveFalcoAlert: async (id) => {
      const res = await api(`/api/runtime/alerts/${id}/false-positive`, { method: 'POST' });
      if (!res) return;
      showToast('False Positive Marked', 'Rule marked as FP and added to exception list.', 'info');
      await fetchInitialData();
      renderApp();
    },

    confirmIsolateContainer: (containerName, podName) => {
      if (!hasSecOpsAccess()) {
        showToast('Access Denied (RBAC)', 'Container isolation requires ADMIN or SECOPS_LEAD role.', 'warning');
        return;
      }
      window.app.openModal('containerIsolationConfirm', { containerName, podName });
    },

    executeContainerIsolation: async (containerName, podName) => {
      window.app.closeModal();
      showToast('Isolating Container', `Applying zero-trust NetworkPolicy to ${containerName}...`, 'warning', 2500);
      const res = await api('/api/runtime/isolate-container', {
        method: 'POST',
        body: JSON.stringify({ containerName, podName, namespace: 'production', confirmed: true })
      });
      if (res) {
        showToast('Container Isolated', res.message || `Isolated ${containerName}.`, 'success', 5000);
        await fetchInitialData();
        renderApp();
      }
    },

    openCreateIncident: async (alertId) => {
      const alert = state.alerts.find(a => a.id === alertId);
      if (!alert) return;
      const sev = alert.severity || alert.priority || 'HIGH';
      const desc = alert.description || alert.output || '';
      const res = await api('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `Intrusion Alert: ${alert.ruleName}`,
          threatCategory: 'Runtime Intrusion',
          severity: sev,
          affectedApplication: alert.containerName || 'Microservice',
          containerName: alert.containerName,
          podName: alert.podName,
          assignedAnalyst: 'Akshay V. (Lead SOC)',
          notes: [`Automatic incident opened from Falco runtime alert: ${desc}`]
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
      const res = await api(`/api/incidents/${id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status })
      });
      if (!res) return;
      showToast('Incident Status Updated', `Incident ${id} status set to ${status}.`, 'success');
      await fetchInitialData();
      const inc = state.incidents.find(i => i.id === id);
      if (inc && state.activeModal === 'investigateIncident') {
        state.modalData = inc;
      }
      renderApp();
    },

    assignIncident: async (id, analyst) => {
      const res = await api(`/api/incidents/${id}/assign`, {
        method: 'POST',
        body: JSON.stringify({ analyst })
      });
      if (!res) return;
      showToast('Analyst Assigned', `Incident assigned to ${analyst}.`, 'info');
      await fetchInitialData();
      renderApp();
    },

    addIncidentNote: async (id) => {
      const input = document.getElementById('new-inc-note');
      if (!input || !input.value) return;
      const note = input.value;
      input.value = '';
      const res = await api(`/api/incidents/${id}/notes`, {
        method: 'POST',
        body: JSON.stringify({ note, author: 'Akshay V. (Lead SOC)' })
      });
      if (!res) return;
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
      const res = await api(`/api/opa/violations/${id}/resolve`, { method: 'POST' });
      if (!res) return;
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
      const res = await api(`/api/apps/${id}/start`, { method: 'POST' });
      if (!res) return;
      showToast('Server Started', 'Development container running on designated port.', 'success');
      await fetchInitialData();
      renderApp();
    },

    stopServer: async (id) => {
      const res = await api(`/api/apps/${id}/stop`, { method: 'POST' });
      if (!res) return;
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
      const statusBox = document.getElementById('add-proj-status');
      const submitBtn = document.getElementById('new-proj-submit-btn');

      if (statusBox) {
        statusBox.style.display = 'block';
        statusBox.style.background = '#eff6ff';
        statusBox.style.border = '1px solid #bfdbfe';
        statusBox.style.color = '#1d4ed8';
        statusBox.textContent = 'Verifying Git repository accessibility...';
      }
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = 'Checking Repo...';
      }

      try {
        const res = await fetch('/api/projects', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-DevSecOps-Role': state.currentRole || 'SECOPS_LEAD'
          },
          body: JSON.stringify({ name, repositoryUrl: url, defaultBranch: branch, description: desc })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          if (statusBox) {
            statusBox.style.background = '#fef2f2';
            statusBox.style.border = '1px solid #fca5a5';
            statusBox.style.color = '#b91c1c';
            statusBox.textContent = data.error || `Verification failed (HTTP ${res.status})`;
          }
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Register Repository';
          }
          return;
        }
        window.app.closeModal();
        await fetchInitialData();
        renderApp();
      } catch (err) {
        if (statusBox) {
          statusBox.style.background = '#fef2f2';
          statusBox.style.border = '1px solid #fca5a5';
          statusBox.style.color = '#b91c1c';
          statusBox.textContent = `Network error: ${err.message}`;
        }
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = 'Register Repository';
        }
      }
    },

    deleteProject: async (id) => {
      window.app.openModal('confirmDeleteProject', { id });
    },

    executeDeleteProject: async (id) => {
      window.app.closeModal();
      const res = await api(`/api/projects/${id}`, { method: 'DELETE' });
      if (!res) return;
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

      const res = await api('/api/vault/secrets', {
        method: 'POST',
        body: JSON.stringify({ secretKey: key, secretPath: path, secretType: type })
      });
      if (!res) return;
      window.app.closeModal();
      showToast('Secret Stored', `Secret "${key}" written to HashiCorp Vault.`, 'success');
      await fetchInitialData();
      renderApp();
    },

    rotateVaultSecret: async (id) => {
      const res = await api(`/api/vault/secrets/${id}/rotate`, { method: 'POST' });
      if (!res) return;
      showToast('Secret Rotated', 'New credential version generated and synchronized.', 'success');
      await fetchInitialData();
      renderApp();
    },

    deleteVaultSecret: async (id) => {
      window.app.openModal('confirmDeleteSecret', { id });
    },

    executeDeleteVaultSecret: async (id) => {
      window.app.closeModal();
      const res = await api(`/api/vault/secrets/${id}`, { method: 'DELETE' });
      if (!res) return;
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
      const res = await api(`/api/runtime/alerts/${id}/acknowledge`, { method: 'POST' });
      if (!res) return;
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

    // Settings actions (persists to PUT /api/settings)
    saveSettings: async (e) => {
      e.preventDefault();
      const payload = { ...state.settings };

      const platformNameEl = document.getElementById('setting-platform-name');
      const defaultBranchEl = document.getElementById('setting-default-branch');
      const autoK8sEl = document.getElementById('setting-auto-k8s');
      if (platformNameEl) payload.platformName = platformNameEl.value.trim();
      if (defaultBranchEl) payload.defaultBranch = defaultBranchEl.value.trim();
      if (autoK8sEl) payload.autoGenerateK8s = autoK8sEl.checked;

      const polCritEl = document.getElementById('pol-crit');
      const polSecretsEl = document.getElementById('pol-secrets');
      const polSigningEl = document.getElementById('pol-signing');
      const polNonRootEl = document.getElementById('pol-nonroot');
      if (polCritEl) payload.blockDeploymentOnCritical = polCritEl.checked;
      if (polSecretsEl) payload.blockDeploymentOnSecrets = polSecretsEl.checked;
      if (polSigningEl) payload.requireImageSigning = polSigningEl.checked;
      if (polNonRootEl) payload.requireNonRoot = polNonRootEl.checked;

      const emailEl = document.getElementById('setting-email-recipients');
      const slackEl = document.getElementById('setting-slack-webhook');
      if (emailEl) payload.emailRecipients = emailEl.value.trim();
      if (slackEl) payload.slackWebhookUrl = slackEl.value.trim();

      const res = await api('/api/settings', {
        method: 'PUT',
        body: JSON.stringify(payload)
      });
      if (!res) return;
      state.settings = res;
      showToast('Settings Saved', 'Platform settings and security policies persisted to server.', 'success');
      renderApp();
    },

    testIntegration: async (name) => {
      const res = await api(`/api/settings/integrations/${name}/test`, { method: 'POST' });
      if (res) {
        showToast(`Integration: ${res.name}`, `${res.status} — ${res.message || res.details || ''}`, res.status === 'CONNECTED' ? 'success' : 'warning');
        await fetchInitialData();
        renderApp();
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
