'use strict';

(() => {
  const ZONE_ORDER = [
    'internet',
    'dmz',
    'private_app',
    'data',
    'corporate',
    'management',
    'cloud_control_plane',
  ];

  const ZONE_LABELS = {
    internet: 'Internet',
    dmz: 'DMZ / Edge',
    private_app: 'Private App',
    data: 'Data Tier',
    corporate: 'Corporate',
    management: 'Management',
    cloud_control_plane: 'Cloud Control',
  };

  const TACTIC_ORDER = [
    'Reconnaissance',
    'Initial Access',
    'Execution',
    'Persistence',
    'Privilege Escalation',
    'Defense Evasion',
    'Credential Access',
    'Discovery',
    'Lateral Movement',
    'Collection',
    'Command and Control',
    'Exfiltration',
    'Impact',
  ];

  const EXT_BY_FORMAT = {
    json: '.json',
    ndjson: '.ndjson',
    ocsf: '.ocsf.ndjson',
    syslog: '.syslog.log',
    cef: '.cef.log',
    cloudtrail: '.cloudtrail.ndjson',
    okta: '.okta.ndjson',
    crowdstrike: '.falcon.ndjson',
    native: '.native.ndjson',
  };

  const state = {
    catalog: null,
    examples: [],
    selectedScenarios: new Set(),
    architecture: null,
    cohorts: [],
    summary: null,
    events: [],
    exportFormat: 'json',
    benchmark: null,
    selectedNodeId: null,
    selectedBucketIdx: null,
    selectedEventIdx: null,
    topoZoom: 1.0,
    timelineBuckets: [],
    filteredIndices: [],
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showError(msg) {
    $('error-message').textContent = msg;
    $('error-banner').classList.remove('hidden');
  }

  function clearError() {
    $('error-banner').classList.add('hidden');
    $('error-message').textContent = '';
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body && body.detail) {
          detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
        }
      } catch (_) {
        // Ignore parse failure on error body
      }
      throw new Error(detail);
    }
    return res.json();
  }

  function setBusy(busy) {
    ['btn-predict', 'btn-simulate', 'btn-benchmark', 'btn-download', 'btn-run-bench-tab'].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = busy;
    });
  }

  function buildScalePayload() {
    const rawTotal = $('total-actors').value.trim();
    const totalActors = rawTotal ? Math.max(1, parseInt(rawTotal, 10)) : null;
    const threatRatio = Number($('threat-ratio').value) / 100;
    const durationMin = Math.max(1, parseInt($('duration-min').value || '60', 10));
    const eventsPerActor = Math.max(1, parseFloat($('events-per-actor').value || '4'));
    const seed = parseInt($('seed-input').value || '42', 10);

    return {
      preset: $('scale-preset').value || 'small',
      total_actors: totalActors,
      threat_ratio: threatRatio,
      attack_scenarios: Array.from(state.selectedScenarios),
      duration_minutes: durationMin,
      events_per_actor: eventsPerActor,
      seed: Number.isFinite(seed) ? seed : 42,
    };
  }

  function extractEventMeta(item, exportFmt) {
    if (item && typeof item === 'object' && item.__rawLine !== undefined) {
      const raw = item.__rawLine;
      const isoMatch = raw.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?/);
      const tsStr = isoMatch ? isoMatch[0] : '';
      const tsMs = tsStr ? Date.parse(tsStr) : NaN;
      const isMal = item.__isMalicious === true;
      return {
        tsStr,
        tsMs,
        source: item.__source || exportFmt,
        severity: item.__severity || 'info',
        actor: item.__actor || '-',
        action: item.__action || raw.slice(0, 48),
        target: item.__target || '-',
        isMalicious: isMal,
        mitre: item.__mitre || '',
        tactic: item.__tactic || '',
        searchText: raw.toLowerCase(),
        rawDisplay: raw,
      };
    }

    const obj = item || {};
    let tsStr = '';
    let source = 'event';
    let severity = 'info';
    let actor = '-';
    let action = '-';
    let target = '-';
    let isMalicious = false;
    let mitre = '';
    let tactic = '';

    // Canonical SecurityEvent
    if (obj.event_id && obj.log_source) {
      tsStr = obj.timestamp || '';
      source = obj.log_source;
      severity = String(obj.severity || 'info').toLowerCase();
      actor = obj.username || obj.actor_id || '-';
      action = obj.action || obj.event_type || '-';
      target = obj.dst_component || '-';
      const gt = obj.labels || {};
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.class_uid !== undefined) {
      // OCSF v1.1
      tsStr = obj.time_dt || '';
      source = obj.metadata?.product?.feature?.name || obj.class_name || 'ocsf';
      severity = String(obj.severity || 'info').toLowerCase().replace('informational', 'info');
      actor = obj.actor?.user?.name || obj.actor?.user?.uid || '-';
      action = obj.type_name || obj.activity_name || '-';
      target = obj.dst_endpoint?.svc_name || obj.dst_endpoint?.hostname || '-';
      const gt = Array.isArray(obj.enrichments)
        ? (obj.enrichments.find((e) => e.name === 'archsim_ground_truth')?.data || {})
        : {};
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.eventVersion) {
      // CloudTrail
      tsStr = obj.eventTime || '';
      source = obj.eventSource || 'cloudtrail';
      severity = obj.errorCode ? 'high' : 'info';
      actor = obj.userIdentity?.userName || obj.userIdentity?.principalId || '-';
      action = obj.eventName || '-';
      target = obj.requestParameters?.bucketName || obj.requestParameters?.targetComponent || obj.awsRegion || '-';
      const gt = obj.archsim_ground_truth || {};
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.uuid && obj.eventType) {
      // Okta
      tsStr = obj.published || '';
      source = 'idp_auth';
      severity = String(obj.severity || 'INFO').toLowerCase().replace('warn', 'medium').replace('error', 'high');
      actor = obj.actor?.alternateId || obj.actor?.displayName || '-';
      action = obj.eventType || '-';
      target = obj.target?.[0]?.displayName || obj.target?.[0]?.id || '-';
      const gt = obj.archsim_ground_truth || {};
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.event_simpleName) {
      // CrowdStrike FDR
      const ms = Number(obj.timestamp);
      tsStr = Number.isFinite(ms) ? new Date(ms).toISOString() : '';
      source = obj.event_simpleName;
      severity = 'medium';
      actor = obj.UserName || '-';
      action = obj.ImageFileName || obj.DomainName || obj.TargetFileName || obj.event_simpleName;
      target = obj.ComputerName || '-';
      const gt = obj.archsim_ground_truth || {};
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    }

    const tsMs = tsStr ? Date.parse(tsStr) : NaN;
    return {
      tsStr,
      tsMs,
      source: String(source),
      severity,
      actor: String(actor),
      action: String(action),
      target: String(target),
      isMalicious,
      mitre: String(mitre),
      tactic: String(tactic),
      searchText: JSON.stringify(obj).toLowerCase(),
      rawDisplay: JSON.stringify(obj, null, 2),
    };
  }

  function normalizeEventsPayload(resp) {
    const fmt = resp.export_format || 'json';
    if (Array.isArray(resp.events)) {
      return resp.events.map((ev) => extractEventMeta(ev, fmt));
    }
    if (typeof resp.raw_output === 'string' && resp.raw_output.trim()) {
      const lines = resp.raw_output.split(/\r?\n/).filter((l) => l.trim().length > 0);
      return lines.map((line) => {
        if (fmt === 'ndjson') {
          try {
            return extractEventMeta(JSON.parse(line), fmt);
          } catch (_) {
            // fallback
          }
        }
        const isSyslogMal = /mitre=|MitreTechnique cs6=/.test(line);
        const mitreMatch = line.match(/(?:mitre="|MitreTechnique cs6=)(T\d{4}(?:\.\d{3})?)/);
        return extractEventMeta(
          {
            __rawLine: line,
            __isMalicious: isSyslogMal,
            __mitre: mitreMatch ? mitreMatch[1] : '',
            __source: fmt,
          },
          fmt
        );
      });
    }
    return [];
  }

  function updateKPIs() {
    const sum = state.summary;
    const arch = state.architecture;
    if (sum) {
      $('kpi-actors').textContent = String(sum.total_actors);
      $('kpi-actors-sub').textContent = `Threat: ${sum.threat_actors} | Baseline: ${sum.total_actors - sum.threat_actors}`;
      $('kpi-events').textContent = String(sum.total_events);
      $('kpi-events-sub').textContent = `Malicious: ${sum.malicious_events} | Benign: ${sum.benign_events}`;
      const srcCount = Object.keys(sum.events_by_log_source || {}).length;
      const techCount = Object.keys(sum.mitre_technique_counts || {}).length;
      $('kpi-sources').textContent = String(srcCount);
      $('kpi-mitre').textContent = String(techCount);
      $('kpi-mitre-sub').textContent = state.benchmark
        ? `Covered: ${state.benchmark.mitre_techniques_covered}/${state.benchmark.mitre_techniques_total}`
        : 'Observed in simulation';
    }
    if (arch) {
      const zones = new Set((arch.components || []).map((c) => c.network_zone));
      $('kpi-sources-sub').textContent = `Components: ${(arch.components || []).length} | Zones: ${zones.size}`;
    }
    if (state.benchmark) {
      $('kpi-f1').textContent = `F1 ${state.benchmark.f1_score.toFixed(2)}`;
      $('kpi-f1-sub').textContent = `P ${state.benchmark.precision.toFixed(2)} | R ${state.benchmark.recall.toFixed(2)}`;
    } else {
      $('kpi-f1').textContent = '—';
      $('kpi-f1-sub').textContent = 'Run Sigma Benchmark';
    }
  }

  function resetBenchmarkUI() {
    state.benchmark = null;
    ['bm-precision', 'bm-recall', 'bm-f1', 'bm-mttd', 'bm-campaigns', 'bm-kc'].forEach((id) => {
      $(id).textContent = '—';
    });
    $('benchmark-rules-tbody').innerHTML = '';
    $('benchmark-campaigns-tbody').innerHTML = '';
  }

  function renderTopology() {
    const svg = $('topology-svg');
    const arch = state.architecture;
    if (!arch || !Array.isArray(arch.components) || arch.components.length === 0) {
      svg.innerHTML = '<text x="480" y="210" fill="#93a6c2" text-anchor="middle" font-size="14">No topology components parsed yet.</text>';
      return;
    }

    const malHitsByComp = {};
    for (const ev of state.events) {
      if (ev.isMalicious && ev.target && ev.target !== '-') {
        malHitsByComp[ev.target] = (malHitsByComp[ev.target] || 0) + 1;
      }
    }

    const grouped = new Map();
    for (const z of ZONE_ORDER) grouped.set(z, []);
    for (const comp of arch.components) {
      const z = grouped.has(comp.network_zone) ? comp.network_zone : 'private_app';
      grouped.get(z).push(comp);
    }
    const activeZones = Array.from(grouped.entries()).filter(([, list]) => list.length > 0);
    const colCount = Math.max(1, activeZones.length);
    const maxRows = Math.max(1, ...activeZones.map(([, list]) => list.length));

    const colWidth = 205;
    const nodeW = 166;
    const nodeH = 66;
    const rowGap = 24;
    const padX = 28;
    const padY = 50;

    const totalW = Math.max(900, padX * 2 + colCount * colWidth);
    const totalH = Math.max(390, padY + maxRows * (nodeH + rowGap) + 30);
    const zoom = state.topoZoom;
    const viewW = totalW / zoom;
    const viewH = totalH / zoom;
    const viewX = (totalW - viewW) / 2;
    const viewY = (totalH - viewH) / 2;
    svg.setAttribute('viewBox', `${viewX.toFixed(1)} ${viewY.toFixed(1)} ${viewW.toFixed(1)} ${viewH.toFixed(1)}`);

    const posById = new Map();
    const parts = [
      '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#476690"/></marker></defs>',
    ];

    activeZones.forEach(([zone, comps], colIdx) => {
      const xCol = padX + colIdx * colWidth;
      parts.push(
        `<rect x="${xCol - 8}" y="14" width="${colWidth - 18}" height="${totalH - 28}" rx="8" fill="#0d1726" stroke="#1e2f47" stroke-dasharray="4 3"/>`
      );
      parts.push(
        `<text x="${xCol + (colWidth - 34) / 2}" y="33" fill="#7dd3fc" font-size="11" font-weight="700" text-anchor="middle">${escapeHtml(ZONE_LABELS[zone] || zone)}</text>`
      );

      comps.forEach((comp, rowIdx) => {
        const x = xCol + 4;
        const y = padY + rowIdx * (nodeH + rowGap);
        posById.set(comp.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, comp });
      });
    });

    // Draw edges before nodes
    for (const edge of arch.edges || []) {
      const src = posById.get(edge.source);
      const dst = posById.get(edge.target);
      if (!src || !dst) continue;
      const x1 = src.x + nodeW;
      const y1 = src.cy;
      const x2 = dst.x;
      const y2 = dst.cy;
      const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
      const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      parts.push(`<path d="${pathD}" fill="none" stroke="#3b577d" stroke-width="1.6" marker-end="url(#arrow)"/>`);
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2 - 4;
      if (edge.protocol) {
        parts.push(
          `<text x="${mx}" y="${my}" fill="#64748b" font-size="9.5" text-anchor="middle">${escapeHtml(edge.protocol)}</text>`
        );
      }
    }

    // Draw nodes
    for (const { x, y, comp } of posById.values()) {
      const hits = malHitsByComp[comp.id] || 0;
      const isSelected = state.selectedNodeId === comp.id;
      const cls = [
        'topo-node',
        comp.internet_exposed ? 'exposed' : '',
        hits > 0 ? 'threatened' : '',
        isSelected ? 'selected' : '',
      ]
        .filter(Boolean)
        .join(' ');
      const label = (comp.name || comp.id).slice(0, 21);
      const sub = `${comp.type} · ${comp.ip_address || '-'}`;
      parts.push(`<g class="${cls}" data-node-id="${escapeHtml(comp.id)}">`);
      parts.push(`<rect class="node-box" x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="7"/>`);
      parts.push(`<text x="${x + 10}" y="${y + 21}" fill="#e6edf7" font-size="11.5" font-weight="700">${escapeHtml(label)}</text>`);
      parts.push(`<text x="${x + 10}" y="${y + 38}" fill="#93a6c2" font-size="10">${escapeHtml(sub)}</text>`);
      if (comp.internet_exposed) {
        parts.push(`<rect x="${x + 10}" y="${y + 45}" width="48" height="14" rx="4" fill="#452707" stroke="#f59e0b"/>`);
        parts.push(`<text x="${x + 34}" y="${y + 55}" fill="#fcd34d" font-size="9" font-weight="700" text-anchor="middle">PUBLIC</text>`);
      }
      if (hits > 0) {
        parts.push(`<rect x="${x + nodeW - 56}" y="${y + 45}" width="48" height="14" rx="4" fill="#4c1122" stroke="#f43f5e"/>`);
        parts.push(`<text x="${x + nodeW - 32}" y="${y + 55}" fill="#fda4af" font-size="9" font-weight="700" text-anchor="middle">${hits} ATK</text>`);
      }
      parts.push('</g>');
    }

    svg.innerHTML = parts.join('');
    svg.querySelectorAll('.topo-node').forEach((el) => {
      el.addEventListener('click', () => {
        state.selectedNodeId = el.getAttribute('data-node-id');
        renderTopology();
        renderNodeInspector();
      });
    });
    renderNodeInspector();
  }

  function renderNodeInspector() {
    const pane = $('node-inspector');
    const arch = state.architecture;
    if (!arch || !state.selectedNodeId) {
      pane.innerHTML = '<p class="muted">Click any node in the topology graph to inspect IP, FQDN, vendor, log sources, and attack hits.</p>';
      return;
    }
    const comp = (arch.components || []).find((c) => c.id === state.selectedNodeId);
    if (!comp) return;
    const inbound = (arch.edges || []).filter((e) => e.target === comp.id).map((e) => `${e.source} (${e.protocol})`);
    const outbound = (arch.edges || []).filter((e) => e.source === comp.id).map((e) => `${e.target} (${e.protocol})`);
    const malCount = state.events.filter((ev) => ev.isMalicious && ev.target === comp.id).length;

    pane.innerHTML = `
      <div class="kv-row"><span class="kv-key">Component ID</span><strong class="mono">${escapeHtml(comp.id)}</strong></div>
      <div class="kv-row"><span class="kv-key">Asset Type</span><span>${escapeHtml(comp.type)}</span></div>
      <div class="kv-row"><span class="kv-key">Network Zone</span><span>${escapeHtml(comp.network_zone)}</span></div>
      <div class="kv-row"><span class="kv-key">IP / Subnet</span><span class="mono">${escapeHtml(comp.ip_address || '-')} (${escapeHtml(comp.subnet_cidr || '-')})</span></div>
      <div class="kv-row"><span class="kv-key">FQDN</span><span class="mono">${escapeHtml(comp.fqdn || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">Vendor</span><span>${escapeHtml(comp.vendor || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">Exposed</span><span>${comp.internet_exposed ? 'Yes (Internet)' : 'No (Internal)'}</span></div>
      <div class="kv-row"><span class="kv-key">Malicious Hits</span><strong class="mono">${malCount}</strong></div>
      <div><span class="kv-key">Log Sources</span><div class="muted mono">${escapeHtml((comp.log_sources || []).join(', ') || '-')}</div></div>
      <div><span class="kv-key">Inbound</span><div class="muted">${escapeHtml(inbound.join(', ') || 'None')}</div></div>
      <div><span class="kv-key">Outbound</span><div class="muted">${escapeHtml(outbound.join(', ') || 'None')}</div></div>
    `;
  }

  function renderCohortAndSourceBars() {
    const cohortsEl = $('actor-cohorts');
    const cohorts = state.cohorts || [];
    if (cohorts.length === 0) {
      cohortsEl.innerHTML = '<p class="muted">No actor cohort predictions yet.</p>';
    } else {
      const maxCount = Math.max(1, ...cohorts.map((c) => c.count));
      cohortsEl.innerHTML = cohorts
        .slice()
        .sort((a, b) => b.count - a.count)
        .map((c) => {
          const pct = Math.max(3, Math.round((c.count / maxCount) * 100));
          return `
            <div class="bar-row">
              <div class="bar-meta">
                <span>${escapeHtml(c.display_name)} <span class="muted">(${escapeHtml(c.nature)})</span></span>
                <strong class="mono">${c.count} (${Math.round(c.ratio * 100)}%)</strong>
              </div>
              <div class="bar-track"><div class="bar-fill nature-${escapeHtml(c.nature)}" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join('');
    }

    const lsEl = $('logsource-bars');
    const bySource = (state.summary && state.summary.events_by_log_source) || {};
    const entries = Object.entries(bySource).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) {
      lsEl.innerHTML = '<p class="muted">Run a simulation to inspect telemetry breakdown.</p>';
    } else {
      const maxLs = Math.max(1, ...entries.map(([, v]) => v));
      lsEl.innerHTML = entries
        .map(([src, cnt]) => {
          const pct = Math.max(3, Math.round((cnt / maxLs) * 100));
          return `
            <div class="bar-row">
              <div class="bar-meta">
                <span class="mono">${escapeHtml(src)}</span>
                <strong class="mono">${cnt}</strong>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join('');
    }
  }

  function renderTimeline() {
    const svg = $('timeline-svg');
    const dated = state.events.filter((e) => Number.isFinite(e.tsMs));
    if (dated.length === 0) {
      state.timelineBuckets = [];
      svg.innerHTML = '<text x="480" y="105" fill="#93a6c2" text-anchor="middle" font-size="13">No timestamped events in current view.</text>';
      return;
    }

    const minTs = Math.min(...dated.map((e) => e.tsMs));
    const maxTs = Math.max(...dated.map((e) => e.tsMs));
    const span = Math.max(60000, maxTs - minTs);
    const numBins = 18;
    const binWidthMs = span / numBins;

    const bins = Array.from({ length: numBins }, (_, idx) => ({
      idx,
      startMs: minTs + idx * binWidthMs,
      endMs: minTs + (idx + 1) * binWidthMs,
      benign: 0,
      malicious: 0,
    }));

    for (const ev of dated) {
      const bIdx = Math.min(numBins - 1, Math.max(0, Math.floor((ev.tsMs - minTs) / binWidthMs)));
      if (ev.isMalicious) bins[bIdx].malicious += 1;
      else bins[bIdx].benign += 1;
    }
    state.timelineBuckets = bins;

    const maxTotal = Math.max(1, ...bins.map((b) => b.benign + b.malicious));
    const chartW = 920;
    const chartH = 155;
    const leftPad = 34;
    const topPad = 14;
    const slotW = (chartW - leftPad) / numBins;
    const barW = Math.max(14, slotW - 8);

    const parts = [
      `<line x1="${leftPad}" y1="${topPad + chartH}" x2="${chartW}" y2="${topPad + chartH}" stroke="#24344d"/>`,
    ];

    bins.forEach((b, i) => {
      const total = b.benign + b.malicious;
      const benH = (b.benign / maxTotal) * chartH;
      const malH = (b.malicious / maxTotal) * chartH;
      const x = leftPad + i * slotW + 4;
      const yBen = topPad + chartH - benH;
      const yMal = yBen - malH;
      const selected = state.selectedBucketIdx === i;
      const tLabel = new Date(b.startMs).toISOString().slice(11, 16);

      parts.push(`<g class="timeline-bar" data-bucket="${i}">`);
      parts.push(`<title>${escapeHtml(tLabel)} UTC | Benign: ${b.benign}, Malicious: ${b.malicious}</title>`);
      if (selected) {
        parts.push(`<rect x="${x - 2}" y="${topPad - 2}" width="${barW + 4}" height="${chartH + 4}" fill="rgba(56,189,248,0.12)" stroke="#38bdf8" rx="3"/>`);
      }
      if (b.benign > 0) {
        parts.push(`<rect x="${x}" y="${yBen.toFixed(1)}" width="${barW}" height="${benH.toFixed(1)}" fill="#38bdf8" rx="2"/>`);
      }
      if (b.malicious > 0) {
        parts.push(`<rect x="${x}" y="${yMal.toFixed(1)}" width="${barW}" height="${malH.toFixed(1)}" fill="#f43f5e" rx="2"/>`);
      }
      if (i % 3 === 0) {
        parts.push(`<text x="${x + barW / 2}" y="${topPad + chartH + 16}" fill="#93a6c2" font-size="10" text-anchor="middle">${escapeHtml(tLabel)}</text>`);
      }
      if (total > 0 && selected) {
        parts.push(`<text x="${x + barW / 2}" y="${Math.max(10, yMal - 4).toFixed(1)}" fill="#e6edf7" font-size="10" text-anchor="middle">${total}</text>`);
      }
      parts.push('</g>');
    });

    svg.innerHTML = parts.join('');
    svg.querySelectorAll('.timeline-bar').forEach((el) => {
      el.addEventListener('click', () => {
        const idx = parseInt(el.getAttribute('data-bucket'), 10);
        state.selectedBucketIdx = state.selectedBucketIdx === idx ? null : idx;
        $('btn-clear-bucket').classList.toggle('hidden', state.selectedBucketIdx === null);
        renderTimeline();
        renderEventTable();
      });
    });
  }

  function populateSourceFilter() {
    const sel = $('filter-source');
    const current = sel.value;
    const sources = Array.from(new Set(state.events.map((e) => e.source))).sort();
    sel.innerHTML = '<option value="all">All Log Sources</option>' +
      sources.map((s) => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`).join('');
    if (sources.includes(current)) sel.value = current;
  }

  function renderEventTable() {
    const nature = $('filter-nature').value;
    const src = $('filter-source').value;
    const sev = $('filter-severity').value;
    const query = $('filter-search').value.trim().toLowerCase();
    const bucket = state.selectedBucketIdx !== null ? state.timelineBuckets[state.selectedBucketIdx] : null;

    const indices = [];
    state.events.forEach((ev, idx) => {
      if (nature === 'malicious' && !ev.isMalicious) return;
      if (nature === 'benign' && ev.isMalicious) return;
      if (src !== 'all' && ev.source !== src) return;
      if (sev !== 'all' && ev.severity !== sev) return;
      if (bucket && (!Number.isFinite(ev.tsMs) || ev.tsMs < bucket.startMs || ev.tsMs > bucket.endMs)) return;
      if (query && !ev.searchText.includes(query)) return;
      indices.push(idx);
    });
    state.filteredIndices = indices;

    const slice = indices.slice(0, 250);
    $('event-count-badge').textContent = `${indices.length} matching${indices.length > 250 ? ' (top 250)' : ''}`;

    const tbody = $('events-tbody');
    if (slice.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted">No events match the active filters.</td></tr>';
      return;
    }

    tbody.innerHTML = slice
      .map((idx) => {
        const ev = state.events[idx];
        const shortTs = ev.tsStr ? ev.tsStr.replace('T', ' ').slice(0, 19) : '-';
        const gtBadge = ev.isMalicious
          ? `<span class="pill pill-mal">${escapeHtml(ev.mitre || 'MAL')}</span>`
          : '<span class="pill pill-ben">BEN</span>';
        const selCls = state.selectedEventIdx === idx ? 'selected' : '';
        return `
          <tr class="${selCls}" data-ev-idx="${idx}">
            <td class="mono">${escapeHtml(shortTs)}</td>
            <td class="mono">${escapeHtml(ev.source)}</td>
            <td><span class="pill pill-sev-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
            <td>${escapeHtml(ev.actor)}</td>
            <td class="mono">${escapeHtml(ev.action.slice(0, 34))}</td>
            <td class="mono">${escapeHtml(ev.target)}</td>
            <td>${gtBadge}</td>
          </tr>
        `;
      })
      .join('');

    tbody.querySelectorAll('tr[data-ev-idx]').forEach((row) => {
      row.addEventListener('click', () => {
        state.selectedEventIdx = parseInt(row.getAttribute('data-ev-idx'), 10);
        const ev = state.events[state.selectedEventIdx];
        $('event-detail-pre').textContent = ev ? ev.rawDisplay : '';
        tbody.querySelectorAll('tr').forEach((r) => r.classList.remove('selected'));
        row.classList.add('selected');
      });
    });
  }

  function renderMitreHeatmap() {
    const container = $('mitre-heatmap');
    const summaryCounts = (state.summary && state.summary.mitre_technique_counts) || {};
    const bmCov = (state.benchmark && state.benchmark.mitre_technique_coverage) || {};

    // Map techniques to tactics from event details + catalog scenarios
    const techByTactic = new Map();
    for (const t of TACTIC_ORDER) techByTactic.set(t, new Map());

    const ensureEntry = (tactic, techId) => {
      const tac = techByTactic.has(tactic) ? tactic : 'Impact';
      const map = techByTactic.get(tac);
      if (!map.has(techId)) map.set(techId, { count: summaryCounts[techId] || 0, detected: null });
      return map.get(techId);
    };

    for (const ev of state.events) {
      if (ev.isMalicious && ev.mitre) {
        ensureEntry(ev.tactic || 'Impact', ev.mitre);
      }
    }
    if (state.catalog && state.catalog.attack_scenarios) {
      for (const sc of Object.values(state.catalog.attack_scenarios)) {
        const tacs = sc.mitre_tactics || [];
        (sc.mitre_techniques || []).forEach((tech, idx) => {
          const tac = tacs[Math.min(idx, Math.max(0, tacs.length - 1))] || 'Execution';
          if (summaryCounts[tech] || bmCov[tech]) {
            ensureEntry(tac, tech);
          }
        });
      }
    }

    for (const [techId, cnt] of Object.entries(summaryCounts)) {
      let exists = false;
      for (const map of techByTactic.values()) {
        if (map.has(techId)) {
          map.get(techId).count = Math.max(map.get(techId).count, cnt);
          exists = true;
        }
      }
      if (!exists && cnt > 0) {
        const e = ensureEntry('Execution', techId);
        e.count = cnt;
      }
    }

    for (const [techId, info] of Object.entries(bmCov)) {
      let found = false;
      for (const map of techByTactic.values()) {
        if (map.has(techId)) {
          map.get(techId).detected = info.detected;
          map.get(techId).count = Math.max(map.get(techId).count, info.total_events);
          found = true;
        }
      }
      if (!found) {
        const e = ensureEntry('Execution', techId);
        e.count = info.total_events;
        e.detected = info.detected;
      }
    }

    const activeTactics = Array.from(techByTactic.entries()).filter(([, m]) => m.size > 0);
    if (activeTactics.length === 0) {
      container.innerHTML = '<p class="muted">No malicious MITRE ATT&amp;CK techniques observed in this run (try raising Threat Ratio).</p>';
      return;
    }

    container.innerHTML = activeTactics
      .map(([tactic, techs]) => {
        const cells = Array.from(techs.entries())
          .sort((a, b) => b[1].count - a[1].count)
          .map(([techId, meta]) => {
            const heatCls = meta.count >= 7 ? 'heat-high' : meta.count >= 3 ? 'heat-med' : 'heat-low';
            const detTag =
              meta.detected === true
                ? '<span class="pill pill-ben">DET</span>'
                : meta.detected === false
                  ? '<span class="pill pill-mal">MISS</span>'
                  : '';
            return `
              <div class="tech-cell ${heatCls}">
                <strong class="mono">${escapeHtml(techId)}</strong>
                <span>${detTag} <span class="mono">${meta.count}</span></span>
              </div>
            `;
          })
          .join('');
        return `<div class="tactic-col"><div class="tactic-title">${escapeHtml(tactic)}</div>${cells}</div>`;
      })
      .join('');
  }

  function renderBenchmarkReport() {
    const bm = state.benchmark;
    if (!bm) return;
    $('bm-precision').textContent = bm.precision.toFixed(4);
    $('bm-recall').textContent = bm.recall.toFixed(4);
    $('bm-f1').textContent = bm.f1_score.toFixed(4);
    $('bm-mttd').textContent = bm.mttd_seconds !== null && bm.mttd_seconds !== undefined ? `${bm.mttd_seconds}s` : '—';
    $('bm-campaigns').textContent = `${bm.detected_campaigns}/${bm.total_campaigns}`;
    $('bm-kc').textContent = `${Math.round(bm.mean_kill_chain_coverage * 100)}%`;

    const rulesBody = $('benchmark-rules-tbody');
    if (!bm.per_rule || bm.per_rule.length === 0) {
      rulesBody.innerHTML = '<tr><td colspan="7" class="muted">No rule metrics available.</td></tr>';
    } else {
      rulesBody.innerHTML = bm.per_rule
        .map(
          (r) => `
          <tr>
            <td class="mono">${escapeHtml(r.rule_id)}</td>
            <td>${escapeHtml(r.level)}</td>
            <td class="mono">${r.true_positives}</td>
            <td class="mono">${r.false_positives}</td>
            <td class="mono">${r.precision.toFixed(4)}</td>
            <td class="mono">${r.recall.toFixed(4)}</td>
            <td class="mono">${r.f1_score.toFixed(4)}</td>
          </tr>`
        )
        .join('');
    }

    const campBody = $('benchmark-campaigns-tbody');
    if (!bm.kill_chains || bm.kill_chains.length === 0) {
      campBody.innerHTML = '<tr><td colspan="5" class="muted">No attack campaigns in simulated window.</td></tr>';
    } else {
      campBody.innerHTML = bm.kill_chains
        .map(
          (kc) => `
          <tr>
            <td class="mono">${escapeHtml(kc.scenario_id)}</td>
            <td class="mono">${escapeHtml(kc.actor_id)}</td>
            <td class="mono">${kc.detected_steps}/${kc.total_steps}</td>
            <td class="mono">${kc.ttd_seconds !== null && kc.ttd_seconds !== undefined ? kc.ttd_seconds : '—'}</td>
            <td>${kc.detected ? '<span class="pill pill-ben">DETECTED</span>' : '<span class="pill pill-mal">MISSED</span>'}</td>
          </tr>`
        )
        .join('');
    }
  }

  async function runPredictOnly() {
    clearError();
    const content = $('arch-input').value.trim();
    if (!content) {
      showError('Please provide an architecture specification or natural language prompt.');
      return;
    }
    setBusy(true);
    try {
      const format = $('input-format').value;
      const useLlm = $('use-llm').checked;
      const scale = buildScalePayload();
      const [parsedSpec, pred] = await Promise.all([
        apiJson('/api/v1/parse', {
          method: 'POST',
          body: JSON.stringify({ content, format, use_llm: useLlm }),
        }),
        apiJson('/api/v1/predict', {
          method: 'POST',
          body: JSON.stringify({ content, format, scale, include_actors: false, use_llm: useLlm }),
        }),
      ]);
      state.architecture = parsedSpec;
      state.cohorts = pred.cohorts || [];
      state.summary = {
        total_actors: pred.total_actors,
        threat_actors: pred.threat_actors,
        total_events: 0,
        malicious_events: 0,
        benign_events: 0,
        events_by_log_source: {},
        mitre_technique_counts: {},
      };
      state.events = [];
      state.selectedNodeId = null;
      resetBenchmarkUI();
      updateKPIs();
      renderTopology();
      renderCohortAndSourceBars();
      renderTimeline();
      populateSourceFilter();
      renderEventTable();
      renderMitreHeatmap();
    } catch (err) {
      showError(`Prediction failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function runSimulation() {
    clearError();
    const content = $('arch-input').value.trim();
    if (!content) {
      showError('Please provide an architecture specification or natural language prompt.');
      return;
    }
    setBusy(true);
    try {
      const maxReturned = Math.min(20000, Math.max(50, parseInt($('max-events').value || '500', 10)));
      const resp = await apiJson('/api/v1/simulate', {
        method: 'POST',
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: buildScalePayload(),
          export_format: $('export-format').value,
          strip_labels: $('strip-labels').checked,
          max_events_returned: maxReturned,
          include_architecture: true,
          use_llm: $('use-llm').checked,
        }),
      });
      state.architecture = resp.architecture || null;
      state.cohorts = resp.cohorts || [];
      state.summary = resp.summary || null;
      state.exportFormat = resp.export_format || 'json';
      state.events = normalizeEventsPayload(resp);
      state.selectedNodeId = null;
      state.selectedBucketIdx = null;
      state.selectedEventIdx = null;
      resetBenchmarkUI();
      $('btn-clear-bucket').classList.add('hidden');
      $('event-detail-pre').textContent = 'Select an event row to inspect the exported record.';

      updateKPIs();
      renderTopology();
      renderCohortAndSourceBars();
      renderTimeline();
      populateSourceFilter();
      renderEventTable();
      renderMitreHeatmap();
    } catch (err) {
      showError(`Simulation failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function runBenchmark() {
    clearError();
    const content = $('arch-input').value.trim();
    const sigmaYaml = $('sigma-yaml-input').value.trim();
    if (!content || !sigmaYaml) {
      showError('Provide both architecture input and Sigma rules YAML to run benchmark.');
      return;
    }
    setBusy(true);
    try {
      const report = await apiJson('/api/v1/benchmark', {
        method: 'POST',
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: buildScalePayload(),
          sigma_rules_yaml: sigmaYaml,
          use_llm: $('use-llm').checked,
        }),
      });
      state.benchmark = report;
      updateKPIs();
      renderBenchmarkReport();
      renderMitreHeatmap();
      switchTab('benchmark');
    } catch (err) {
      showError(`Benchmark failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function downloadStream() {
    clearError();
    const content = $('arch-input').value.trim();
    if (!content) {
      showError('Provide an architecture specification before exporting.');
      return;
    }
    setBusy(true);
    try {
      const fmt = $('export-format').value;
      const res = await fetch('/api/v1/simulate/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: buildScalePayload(),
          export_format: fmt,
          strip_labels: $('strip-labels').checked,
          use_llm: $('use-llm').checked,
        }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `archsim_events${EXT_BY_FORMAT[fmt] || '.ndjson'}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      showError(`Stream export failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const active = btn.getAttribute('data-tab') === tabName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('.tab-pane').forEach((pane) => {
      pane.classList.toggle('active', pane.id === `tab-${tabName}`);
    });
  }

  function wireEvents() {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
    });

    $('btn-dismiss-error').addEventListener('click', clearError);
    $('btn-predict').addEventListener('click', runPredictOnly);
    $('btn-simulate').addEventListener('click', runSimulation);
    $('btn-benchmark').addEventListener('click', runBenchmark);
    $('btn-run-bench-tab').addEventListener('click', runBenchmark);
    $('btn-download').addEventListener('click', downloadStream);

    $('threat-ratio').addEventListener('input', (e) => {
      $('threat-ratio-val').textContent = `${e.target.value}%`;
    });

    $('example-select').addEventListener('change', (e) => {
      const chosen = state.examples.find((ex) => ex.id === e.target.value);
      if (chosen) {
        $('input-format').value = chosen.format;
        $('arch-input').value = chosen.content;
      }
    });

    $('btn-clear-scenarios').addEventListener('click', () => {
      state.selectedScenarios.clear();
      document.querySelectorAll('.scenario-chip').forEach((c) => c.classList.remove('active'));
    });

    $('btn-zoom-in').addEventListener('click', () => {
      state.topoZoom = Math.min(2.4, state.topoZoom + 0.25);
      renderTopology();
    });
    $('btn-zoom-out').addEventListener('click', () => {
      state.topoZoom = Math.max(0.6, state.topoZoom - 0.25);
      renderTopology();
    });
    $('btn-zoom-reset').addEventListener('click', () => {
      state.topoZoom = 1.0;
      renderTopology();
    });

    ['filter-nature', 'filter-source', 'filter-severity'].forEach((id) => {
      $(id).addEventListener('change', renderEventTable);
    });
    $('filter-search').addEventListener('input', renderEventTable);
    $('btn-clear-bucket').addEventListener('click', () => {
      state.selectedBucketIdx = null;
      $('btn-clear-bucket').classList.add('hidden');
      renderTimeline();
      renderEventTable();
    });
    $('btn-copy-event').addEventListener('click', async () => {
      const txt = $('event-detail-pre').textContent || '';
      if (txt && navigator.clipboard) {
        await navigator.clipboard.writeText(txt).catch(() => {});
      }
    });
  }

  async function init() {
    wireEvents();
    try {
      const [health, catalog, examplesResp] = await Promise.all([
        apiJson('/health'),
        apiJson('/api/v1/catalog'),
        apiJson('/api/v1/examples'),
      ]);

      const pill = $('health-pill');
      pill.classList.remove('status-checking');
      pill.classList.add('status-ok');
      $('health-text').textContent = health.llm_enabled
        ? `API v${health.version} · LLM: ${health.llm_model}`
        : `API v${health.version} · Rule Mode`;
      $('use-llm').checked = Boolean(health.llm_enabled);

      state.catalog = catalog;
      const presetSel = $('scale-preset');
      presetSel.innerHTML = Object.entries(catalog.scale_presets || {})
        .map(([k, v]) => `<option value="${escapeHtml(k)}" ${k === 'small' ? 'selected' : ''}>${escapeHtml(k)} (${v})</option>`)
        .join('');

      const chipGrid = $('scenario-chips');
      chipGrid.innerHTML = Object.entries(catalog.attack_scenarios || {})
        .map(
          ([scId, sc]) =>
            `<button type="button" class="scenario-chip" data-sc-id="${escapeHtml(scId)}" title="${escapeHtml(sc.description)}">${escapeHtml(scId)}</button>`
        )
        .join('');
      chipGrid.querySelectorAll('.scenario-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          const id = btn.getAttribute('data-sc-id');
          if (state.selectedScenarios.has(id)) {
            state.selectedScenarios.delete(id);
            btn.classList.remove('active');
          } else {
            state.selectedScenarios.add(id);
            btn.classList.add('active');
          }
        });
      });

      state.examples = examplesResp.examples || [];
      $('example-select').innerHTML = state.examples
        .map((ex) => `<option value="${escapeHtml(ex.id)}">${escapeHtml(ex.label)}</option>`)
        .join('');
      if (state.examples.length > 0) {
        $('input-format').value = state.examples[0].format;
        $('arch-input').value = state.examples[0].content;
      }
      if (examplesResp.sigma_rules_yaml) {
        $('sigma-yaml-input').value = examplesResp.sigma_rules_yaml;
      }

      await runSimulation();
    } catch (err) {
      $('health-pill').classList.remove('status-checking');
      $('health-pill').classList.add('status-err');
      $('health-text').textContent = 'API Offline';
      showError(`Dashboard initialization failed: ${err.message}`);
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
