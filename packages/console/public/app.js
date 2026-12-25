/* ProofGate console — dependency-free client. No build step, no external requests. */
(() => {
  'use strict';

  const state = {
    meta: null,
    result: null,
    lastPayload: null,
    selectedId: null,
    selectedStep: null,
    /** The view on screen: one of `VIEWS`. */
    view: 'findings',
    /** The node picked in the attack graph: `{ type: 'finding' | 'step' | 'file', … }`. */
    graphNode: null,
    /** True when what is on screen is a saved scan that was opened, not a scan just run. */
    savedView: false,
    filters: {
      severity: 'ALL',
      gate: 'ALL',
      search: '',
      rules: new Set(),
    },
    /** Hosted mode and whether this browser holds a session (see `hosted()`). */
    hosted: false,
    authenticated: true,
  };

  /* ------------------------------------------------------------ helpers */

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = String(value);
      else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key === 'hidden') {
        node.hidden = Boolean(value);
      } else {
        node.setAttribute(key, String(value));
      }
    }
    // `kvRow()` returns a [dt, dd] pair, so a children list can be nested one level deep.
    const list = Array.isArray(children) ? children.flat() : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function badge(text, kind) {
    return el('span', { class: `badge ${kind}`, text });
  }

  function setStatus(message, isError) {
    const status = document.getElementById('status');
    if (!message) {
      status.hidden = true;
      clear(status);
      return;
    }
    status.hidden = false;
    status.className = isError ? 'status error' : 'status';
    status.textContent = message;
  }

  /* -------------------------------------------------------------- hosted */

  /**
   * Hosted mode: `/api/meta` says `hosted: true`, which means the console runs
   * on a public server. There is no folder to browse on that machine, so the
   * pickers upload what the browser hands them, `List…` shows what this session
   * already uploaded or cloned, the repository field cannot be typed into, and
   * the scan controls ask for the access token first.
   */
  function hosted() {
    return Boolean(state.meta && state.meta.hosted);
  }

  function showAuthBar(message) {
    const form = document.getElementById('auth-form');
    if (!form) return;
    form.hidden = false;
    if (message) setStatus(message, true);
    const input = document.getElementById('auth-token');
    if (input && typeof input.focus === 'function') input.focus();
  }

  function hideAuthBar() {
    const form = document.getElementById('auth-form');
    if (form) form.hidden = true;
  }

  /**
   * Every `/api/**` call goes through here, so a session that ran out (or was
   * never opened) asks for the token again instead of failing silently.
   */
  const nativeFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;
  if (nativeFetch) {
    window.fetch = (input, init) => {
      const url = typeof input === 'string' ? input : (input && input.url) || '';
      const promise = nativeFetch(input, init);
      if (!url.startsWith('/api/') || url.startsWith('/api/session') || url.startsWith('/api/meta')) {
        return promise;
      }
      return promise.then((response) => {
        if (response.status === 401 && hosted()) {
          state.authenticated = false;
          setScanControls(true);
          showAuthBar('this hosted console needs the access token — paste it above');
        }
        return response;
      });
    };
  }

  /** Rewrites the parts of the page that only make sense next to the visitor's own disk. */
  function applyHosted() {
    if (!hosted()) return;

    // The server decides how long an upload stays; say what it said, not a guess.
    const hours = typeof state.meta?.retentionHours === 'number' ? state.meta.retentionHours : null;
    const kept = hours === null ? 'when the server is restarted' : hours === 1 ? 'after an hour' : `after ${hours} hours`;

    const chip = document.getElementById('mode-chip');
    if (chip) chip.textContent = 'hosted · scans run on the server';

    const footer = document.getElementById('footer-note');
    if (footer) {
      footer.textContent = `ProofGate console · code you upload is scanned on the server and deleted ${kept}`;
    }

    const step = document.getElementById('hint-step-1');
    if (step) {
      clear(step);
      step.append(
        'Choose a repository: upload a folder from this computer — it is copied to the server — or paste a link to a public repository to clone it.',
      );
    }

    const note = document.getElementById('hint-note');
    if (note) {
      note.textContent =
        `Your code is uploaded to this server, scanned there and deleted ${kept}; a cloned repository is deleted the same way. Nothing is written into your repository, and the scanner cannot read anything else on the server.`;
    }

    const rootInput = document.getElementById('root-dir');
    if (rootInput) {
      rootInput.readOnly = true;
      rootInput.placeholder = 'upload or clone a repository';
    }

    const folder = document.getElementById('locate-folder');
    if (folder) folder.title = 'Upload a folder from this computer';
    const file = document.getElementById('locate-file');
    if (file) file.title = 'Upload the files you pick from this computer';
    const upload = document.getElementById('upload-button');
    if (upload) upload.title = 'Upload a whole folder from this computer';
    const browse = document.getElementById('browse-button');
    if (browse) browse.title = 'The folders and repositories you uploaded or cloned in this session';

    // The history pane still works — scans are saved per session.
    renderQuickPicks();
  }

  /* --------------------------------------------------------------- views */

  /**
   * The views of the console. `Findings` is the list with its detail panel;
   * every other view is a section of the markup that is shown on its own.
   * `Scan history` lives in the sidebar, so it has no tab.
   */
  const VIEWS = [
    { id: 'findings', label: 'Findings', element: 'layout', needsResult: true },
    { id: 'graph', label: 'Attack graph', element: 'view-graph', needsResult: true },
    { id: 'files', label: 'Files', element: 'view-files', needsResult: true },
    { id: 'plain', label: 'Plain language', element: 'view-plain', needsResult: true },
    { id: 'share', label: 'CI snippet', element: 'view-share', needsResult: true },
    { id: 'history', label: 'Scan history', element: 'view-history', needsResult: false, sidebarButton: 'history-button' },
  ];

  /** Line drawings for the sidebar entries, 24×24, drawn in the current text colour. */
  const ICON_STYLE = {
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 1.8,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
  };

  const VIEW_ICONS = {
    findings: [{ tag: 'path', d: 'M4 6h16M4 12h16M4 18h10' }],
    graph: [
      { tag: 'circle', cx: 6, cy: 6, r: 2.4 },
      { tag: 'circle', cx: 18, cy: 12, r: 2.4 },
      { tag: 'circle', cx: 6, cy: 18, r: 2.4 },
      { tag: 'path', d: 'M8.1 7.2l7.8 3.6M8.1 16.8l7.8-3.6' },
    ],
    files: [{ tag: 'path', d: 'M7 3h7l5 5v13H7zM14 3v5h5' }],
    plain: [{ tag: 'path', d: 'M5 5h14v10H10l-5 4z' }],
    share: [{ tag: 'path', d: 'M4 5h16v14H4zM8 10l3 2.5L8 15M13 15h3' }],
    history: [
      { tag: 'circle', cx: 12, cy: 12, r: 8.5 },
      { tag: 'path', d: 'M12 7.5V12l3 2' },
    ],
  };

  /** The nav item and tab built for each view that has them. */
  const viewControls = [];

  function viewIcon(id) {
    const parts = (VIEW_ICONS[id] ?? VIEW_ICONS.findings).map((part) => {
      const { tag, ...attributes } = part;
      return svg(tag, { ...ICON_STYLE, ...attributes });
    });
    return svg('svg', { class: 'ico', viewBox: '0 0 24 24', width: 16, height: 16, 'aria-hidden': 'true' }, parts);
  }

  function renderViews() {
    const navList = document.getElementById('nav-items');
    const tabs = document.getElementById('view-tabs');
    clear(navList);
    clear(tabs);
    viewControls.length = 0;

    for (const view of VIEWS) {
      if (view.sidebarButton) continue;

      const count = view.id === 'findings' ? el('span', { class: 'nav-count', id: 'nav-count', text: '0' }) : null;
      const nav = el('button', { class: 'nav-item', type: 'button', onClick: () => openView(view.id) }, [
        viewIcon(view.id),
        el('span', { class: 'label', text: view.label }),
        count,
      ]);
      const tab = el('button', { class: 'tab', type: 'button', role: 'tab', onClick: () => openView(view.id) }, [
        viewIcon(view.id),
        el('span', { class: 'label', text: view.label }),
      ]);

      navList.append(nav);
      tabs.append(tab);
      viewControls.push({ view, nav, tab });
    }

    syncViewControls();
  }

  /** A view that needs a scan stays out of reach until there is one. */
  function syncViewControls() {
    const ready = Boolean(state.result);
    for (const control of viewControls) {
      const disabled = control.view.needsResult && !ready;
      control.nav.disabled = disabled;
      control.tab.disabled = disabled;
    }
    const count = document.getElementById('nav-count');
    if (count) count.textContent = ready ? String(state.result.findings.length) : '0';
  }

  function showView(id) {
    const view = VIEWS.find((item) => item.id === id) ?? VIEWS[0];
    state.view = view.id;

    for (const item of VIEWS) {
      const node = document.getElementById(item.element);
      if (!node) continue;
      node.hidden = item.id !== view.id || (item.id === 'findings' && !state.result);
    }

    for (const control of viewControls) {
      const active = control.view.id === view.id;
      control.nav.className = active ? 'nav-item active' : 'nav-item';
      control.tab.className = active ? 'tab active' : 'tab';
      control.tab.setAttribute('aria-selected', active ? 'true' : 'false');
      if (active) control.nav.setAttribute('aria-current', 'page');
      else control.nav.removeAttribute('aria-current');
    }
    for (const item of VIEWS) {
      if (!item.sidebarButton) continue;
      const button = document.getElementById(item.sidebarButton);
      if (!button) continue;
      button.className = item.id === view.id ? 'nav-item active' : 'nav-item';
      if (item.id === view.id) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }

    // The three-step hint is only for someone who has not scanned anything yet.
    const hint = document.getElementById('start-hint');
    if (hint) hint.hidden = Boolean(state.result) || view.id !== 'findings';

    // The scan-wide card and the export buttons belong to the findings view; every
    // other view has its own header, so they fold away and the view gets the room.
    const onFindings = view.id === 'findings' && Boolean(state.result);
    const summary = document.getElementById('summary');
    if (summary) summary.hidden = !onFindings;
    const toolbar = document.getElementById('results-toolbar');
    if (toolbar) toolbar.hidden = !onFindings;

    document.getElementById('page-title').textContent = view.label;
    document.getElementById('page-crumb').textContent = state.result
      ? `${state.result.rootDir} — ${state.result.findings.length} finding(s) — ${state.result.gateStatus}`
      : 'No scan yet — choose a repository and press Scan';

    if (view.id === 'graph') renderGraph();
  }

  /** The repository field, the options and the clone link fold away once a scan is on screen. */
  function setScanControls(open) {
    const controls = document.getElementById('scan-controls');
    const toggle = document.getElementById('scan-toggle');
    controls.hidden = !open;
    toggle.textContent = open ? 'Hide scan controls' : 'Change repository';
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  function backToFindings() {
    showView('findings');
  }

  /**
   * Opens a view the way its own entry point does: the file tree is listed,
   * the plain summary is written, the CI snippet is built.
   */
  function openView(id) {
    if (id === 'files') {
      void openFilesView();
      return;
    }
    if (id === 'plain') {
      openPlainSummary();
      return;
    }
    if (id === 'share') {
      openCiSnippet();
      return;
    }
    if (id === 'history') {
      void openHistory();
      return;
    }
    showView(id);
  }

  /* --------------------------------------------------------------- data */

  async function loadMeta() {
    const response = await fetch('/api/meta');
    if (!response.ok) throw new Error(`meta request failed (${response.status})`);
    return response.json();
  }

  async function runScan(payload) {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || `scan failed (${response.status})`);
    return body;
  }

  /** Re-runs the last scan and returns a rendered report (SARIF / Markdown). */
  async function requestReport(format) {
    // A saved scan is exported as it was saved; anything else is re-scanned.
    const payload =
      state.savedView && currentHistoryId
        ? { historyId: currentHistoryId, format }
        : { ...(state.lastPayload ?? {}), format };
    const response = await fetch('/api/report', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const text = await response.text();
    if (!response.ok) {
      let message = `report failed (${response.status})`;
      try {
        message = JSON.parse(text).error || message;
      } catch {
        /* keep the generic message */
      }
      throw new Error(message);
    }
    return text;
  }

  /* ------------------------------------------------------------ rendering */

  function renderQuickPicks() {
    const container = document.getElementById('quick-picks');
    const list = document.getElementById('fixture-list');
    clear(list);
    const fixtures = state.meta?.fixtures ?? [];
    if (fixtures.length === 0) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    for (const fixture of fixtures) {
      list.append(
        el('button', {
          class: 'chip',
          type: 'button',
          text: shortenPath(fixture),
          title: fixture,
          onClick: () => {
            document.getElementById('root-dir').value = fixture;
            document.getElementById('scan-form').requestSubmit();
          },
        }),
      );
    }
  }

  function shortenPath(value) {
    const parts = String(value).split(/[\\/]/).filter(Boolean);
    return parts.slice(-2).join('/');
  }

  function renderSummary() {
    const container = document.getElementById('summary');
    const result = state.result;
    container.hidden = false;
    clear(container);

    // The verdict first, in plain words, then the four numbers that matter;
    // the rest of the counters are one click away.
    const verdict = plainVerdict(result);

    container.append(
      el('div', { class: `gate ${result.gateStatus}` }, [
        el('div', { class: 'gate-status', text: result.gateStatus }),
        el('div', { class: 'gate-plain', text: verdict.headline }),
        el('div', { class: 'gate-detail', text: verdict.detail }),
      ]),
      el('div', { class: 'kpis' }, [
        card('Findings', String(result.findings.length)),
        card('Blocking', String(result.counts.block)),
        card('Warnings', String(result.counts.warn)),
        card('Duration', `${result.durationMs} ms`),
      ]),
      el('details', { class: 'stats-more' }, [
        el('summary', { text: 'More about this scan' }),
        el('div', { class: 'cards' }, [
          card('Gate reason', result.gateReason),
          card('Files read', `${result.filesRead} / ${result.filesTotal}`),
          card('Routes scanned', String(result.routesScanned ?? 0)),
          card('Context cap', `${result.contextTrace.length} files`),
          card('Summary cache', `${result.cacheHits ?? 0} hit / ${result.cacheMisses ?? 0} miss`),
          card(
            'Decisions',
            result.decisionSummary
              ? `${result.decisionSummary.suppressed} suppressed · ${result.decisionSummary.drifted} drifted`
              : '—',
          ),
        ]),
      ]),
    );
  }

  function card(label, value) {
    return el('div', { class: 'card' }, [
      el('div', { class: 'label', text: label }),
      el('div', { class: 'value', text: value }),
    ]);
  }

  const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const GATE_ACTIONS = ['BLOCK', 'WARN', 'PASS'];

  function filtersAreSet() {
    return (
      state.filters.severity !== 'ALL' ||
      state.filters.gate !== 'ALL' ||
      state.filters.search !== '' ||
      state.filters.rules.size > 0
    );
  }

  function clearFilters() {
    state.filters.severity = 'ALL';
    state.filters.gate = 'ALL';
    state.filters.search = '';
    state.filters.rules.clear();
    renderFilters();
    renderFindings();
  }

  /** One countable filter: the label, how many findings carry it, pressed when it is the filter. */
  function filterChip(kind, label, count, active, onClick) {
    return el(
      'button',
      {
        class: `filter-chip ${kind}${active ? ' active' : ''}`,
        type: 'button',
        'aria-pressed': active ? 'true' : 'false',
        onClick,
      },
      [el('span', { class: 'chip-label', text: label }), el('span', { class: 'chip-count', text: String(count) })],
    );
  }

  function renderFilters() {
    const container = document.getElementById('filters');
    clear(container);
    const rules = state.meta?.rules ?? [];
    const all = state.result?.findings ?? [];

    const chipRow = (label, options, current, key, field) => {
      const chips = el('div', { class: 'filter-chips', role: 'group', 'aria-label': label });
      const choose = (value) => () => {
        state.filters[key] = value;
        renderFilters();
        renderFindings();
      };
      chips.append(filterChip('ALL', 'All', all.length, current === 'ALL', choose('ALL')));
      for (const option of options) {
        const count = all.filter((finding) => finding[field] === option).length;
        if (count === 0) continue;
        chips.append(
          filterChip(option, option, count, current === option, choose(current === option ? 'ALL' : option)),
        );
      }
      return el('div', { class: 'filter-row' }, [el('span', { class: 'filter-label', text: label }), chips]);
    };

    const search = el('input', {
      type: 'text',
      id: 'filter-search',
      placeholder: 'Search path, title, CWE…',
      spellcheck: 'false',
      'aria-label': 'Search the findings',
    });
    search.value = state.filters.search;
    search.addEventListener('input', () => {
      state.filters.search = search.value.trim().toLowerCase();
      renderFindings();
    });

    const toggles = el('div', { class: 'rule-toggles' });
    for (const rule of rules) {
      const checked = state.filters.rules.has(rule.id);
      const checkbox = el('input', { type: 'checkbox' });
      checkbox.checked = checked;
      checkbox.addEventListener('change', () => {
        if (checkbox.checked) state.filters.rules.add(rule.id);
        else state.filters.rules.delete(rule.id);
        renderFilters();
        renderFindings();
      });
      toggles.append(
        el('label', { class: checked ? 'toggle' : 'toggle off', title: `${rule.cwe} — ${rule.description}` }, [
          checkbox,
          rule.id,
        ]),
      );
    }

    container.append(
      el('div', { class: 'filters-head' }, [
        el('span', { class: 'filter-label', text: 'Filter' }),
        filtersAreSet()
          ? el('button', { class: 'link', type: 'button', text: 'Clear filters', onClick: clearFilters })
          : null,
      ]),
      chipRow('Severity', SEVERITIES, state.filters.severity, 'severity', 'severity'),
      chipRow('Gate', GATE_ACTIONS, state.filters.gate, 'gate', 'gateAction'),
      el('div', { class: 'filter-row' }, [el('span', { class: 'filter-label', text: 'Search' }), search]),
      el('details', { class: 'rules-more' }, [el('summary', { text: `Rules (${rules.length})` }), toggles]),
    );
  }

  function visibleFindings() {
    const result = state.result;
    if (!result) return [];
    return result.findings.filter((finding) => {
      if (state.filters.severity !== 'ALL' && finding.severity !== state.filters.severity) return false;
      if (state.filters.gate !== 'ALL' && finding.gateAction !== state.filters.gate) return false;
      if (state.filters.rules.size > 0 && !state.filters.rules.has(finding.ruleId)) return false;
      if (state.filters.search) {
        const haystack = `${finding.title} ${finding.filePath} ${finding.cwe} ${finding.symbolName}`.toLowerCase();
        if (!haystack.includes(state.filters.search)) return false;
      }
      return true;
    });
  }

  /** One place to change the selected finding, so every panel follows it. */
  function selectFinding(id) {
    state.selectedId = id;
    state.selectedStep = null;
    state.graphNode = null;
    renderFindings();
    renderDetail();
    if (state.view === 'graph') renderGraph();
  }

  function renderFindings() {
    const list = document.getElementById('findings');
    const count = document.getElementById('findings-count');
    clear(list);

    const findings = visibleFindings();
    const total = state.result?.findings.length ?? 0;
    count.textContent =
      findings.length === total
        ? `${total} finding${total === 1 ? '' : 's'}`
        : `${findings.length} of ${total} findings`;

    if (findings.length === 0) {
      list.append(
        el('li', { class: 'finding empty-row' }, [
          el('div', { class: 'muted', text: 'No findings match the filters.' }),
          el('button', { class: 'link', type: 'button', text: 'Clear filters', onClick: clearFilters }),
        ]),
      );
      return;
    }

    // A selected finding the filters hide means the first visible one is shown instead.
    let selectionMoved = false;
    if (!findings.some((finding) => finding.id === state.selectedId)) {
      state.selectedId = findings[0].id;
      state.selectedStep = null;
      selectionMoved = true;
    }

    for (const finding of findings) {
      const selected = finding.id === state.selectedId;
      const item = el(
        'li',
        {
          class: selected ? 'finding selected' : 'finding',
          role: 'option',
          tabindex: selected ? '0' : '-1',
          'aria-selected': selected ? 'true' : 'false',
          onClick: () => {
            selectFinding(finding.id);
          },
          onKeydown: (event) => {
            if (event.key !== 'Enter' && event.key !== ' ') return;
            if (typeof event.preventDefault === 'function') event.preventDefault();
            selectFinding(finding.id);
          },
        },
        [
          el('div', { class: 'title', text: finding.title }),
          el('div', { class: 'meta' }, [
            badge(finding.severity, finding.severity),
            badge(finding.gateAction, finding.gateAction),
            el('span', { class: 'cwe', text: finding.cwe }),
            el('span', { class: 'where', text: `${finding.filePath}:${finding.startLine}` }),
          ]),
        ],
      );
      list.append(item);
    }

    if (selectionMoved) renderDetail();
  }

  function renderDetail() {
    const container = document.getElementById('detail');
    clear(container);

    const finding = state.result?.findings.find((item) => item.id === state.selectedId);
    if (!finding) {
      container.append(el('p', { class: 'empty', text: 'Select a finding to see its attack path.' }));
      return;
    }

    container.append(
      el('h2', { text: finding.title }),
      el('div', { class: 'sub' }, [
        badge(finding.severity, finding.severity),
        badge(finding.gateAction, finding.gateAction),
        el('span', { class: 'loc', text: `${finding.filePath}:${finding.startLine}-${finding.endLine}` }),
        el('button', {
          class: 'ghost mini',
          type: 'button',
          text: 'Show in file',
          onClick: () => {
            void openFilesView(finding.filePath, finding.startLine);
          },
        }),
        hosted()
          ? null
          : el('button', {
              class: 'ghost mini',
              type: 'button',
              text: 'Accept with reason…',
              onClick: () => {
                openDecideModal(finding);
              },
            }),
      ]),
    );

    // What it is, why it matters and how to fix it, before anything technical.
    const plain = plainFor(finding);
    container.append(
      el('div', { class: 'lead' }, [
        el('p', { class: 'lead-what', text: plain.what }),
        el('p', { class: 'lead-risk' }, [el('strong', { text: 'Why it matters. ' }), plain.risk]),
        el('p', { class: 'lead-fix' }, [el('strong', { text: 'How to fix. ' }), finding.remediation]),
      ]),
    );

    container.append(
      section(
        'Attack path',
        el('div', {}, [
          renderAttackPath(finding),
          el('p', {
            class: 'hint',
            text:
              finding.attackPath.length === 0
                ? 'This finding has no attack path: nothing reaches it from outside the code.'
                : 'Select a step to read exactly what happens there.',
          }),
        ]),
      ),
    );

    if (state.selectedStep !== null) {
      const step = finding.attackPath[state.selectedStep];
      if (step) {
        container.append(
          section(
            `Step ${step.step} · ${step.kind}`,
            el('dl', { class: 'kv' }, [
              kvRow('label', step.label),
              kvRow('detail', step.detail),
              kvRow('location', `${step.filePath}:${step.line}`),
              kvRow('symbol', step.symbol ?? '—'),
            ]),
          ),
        );
      }
    }

    container.append(
      section(
        'Evidence',
        el('ul', { class: 'evidence' }, finding.evidence.map((item) => el('li', { text: item }))),
      ),
    );

    container.append(
      section('Finding', el('dl', { class: 'kv' }, [
        kvRow('rule', finding.ruleId),
        kvRow('cwe', finding.cwe),
        kvRow('cvss', `${finding.cvssScore} — ${finding.cvssVector}`),
        kvRow('status', finding.status),
        kvRow('symbol', finding.symbolName),
        kvRow('ast hash', finding.astHash),
        kvRow('route id', finding.routeId ?? '—'),
        kvRow('sink', finding.sinkType ?? '—'),
        kvRow('decision', finding.decisionId ?? '—'),
      ])),
    );

    container.append(
      el('details', { class: 'detail-more' }, [
        el('summary', {
          text: `Why these files were analysed (${state.result.contextTrace.length} in the context budget)`,
        }),
        renderTrace(state.result.contextTrace),
      ]),
    );

    if (state.result.warnings.length > 0) {
      container.append(
        section(
          'Warnings',
          el('ul', { class: 'warnings' }, state.result.warnings.map((warning) => el('li', { text: warning }))),
        ),
      );
    }
  }

  function kvRow(key, value) {
    return [el('dt', { text: key }), el('dd', { text: String(value) })];
  }

  function section(title, body) {
    return el('div', { class: 'section' }, [el('h3', { text: title }), body]);
  }

  function renderAttackPath(finding) {
    const path = el('div', { class: 'path' });

    finding.attackPath.forEach((step, index) => {
      if (index > 0) path.append(el('div', { class: 'connector' }));

      const node = el(
        'div',
        {
          class: state.selectedStep === index ? 'step selected' : 'step',
          'data-kind': step.kind,
          onClick: () => {
            state.selectedStep = state.selectedStep === index ? null : index;
            renderDetail();
          },
        },
        [
          el('div', { class: 'kind' }, [el('span', { class: 'step-dot' }), step.kind]),
          el('div', {}, [
            el('div', { class: 'label', text: step.label }),
            el('div', { class: 'detail-text', text: step.detail }),
            el('div', { class: 'where', text: `${step.filePath}:${step.line}` }),
          ]),
        ],
      );

      path.append(node);
    });

    return path;
  }

  function renderTrace(trace) {
    const table = el('table', { class: 'trace' });
    table.append(
      el('thead', {}, [
        el('tr', {}, [
          el('th', { text: 'File' }),
          el('th', { text: 'Dir' }),
          el('th', { text: 'Dist' }),
          el('th', { text: 'Reason' }),
        ]),
      ]),
    );

    const body = el('tbody');
    for (const item of trace) {
      body.append(
        el('tr', {}, [
          el('td', { class: 'file', text: item.filePath }),
          el('td', { class: 'dir', text: item.direction }),
          el('td', { class: 'dir', text: String(item.distance) }),
          el('td', { text: item.reason }),
        ]),
      );
    }
    table.append(body);
    return table;
  }

  /* --------------------------------------------------------- graph view */

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const GRAPH = { width: 216, height: 58, gap: 16, pad: 24, columnGap: 84 };

  function svg(tag, attrs = {}, children = []) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'text') node.textContent = String(value);
      else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else {
        node.setAttribute(key, String(value));
        if (key === 'class') {
          // A DOM stub keeps classes on `className`; a real SVG element only needs the attribute.
          try {
            node.className = String(value);
          } catch {
            /* read-only on some SVG implementations */
          }
        }
      }
    }
    const list = Array.isArray(children) ? children.flat() : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function clip(text, max) {
    const value = String(text ?? '');
    return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
  }

  /**
   * The finding, every step of its attack path and every file those steps
   * touch, with how many findings of the scan live in each file.
   *
   * This is drawn from the scan result only: the graph adds nothing to it.
   */
  function buildGraph(finding, result) {
    const steps = finding.attackPath ?? [];
    const files = [];
    const add = (filePath, step) => {
      let entry = files.find((item) => item.filePath === filePath);
      if (!entry) {
        entry = {
          filePath,
          steps: [],
          findings: result.findings.filter((item) => item.filePath === filePath).length,
        };
        files.push(entry);
      }
      if (step) entry.steps.push(step);
    };

    for (const step of steps) add(step.filePath, step);
    add(finding.filePath, null);
    return { steps, files };
  }

  function graphNodeExists(node, steps, files) {
    if (!node) return false;
    if (node.type === 'finding') return true;
    if (node.type === 'step') return Number.isInteger(node.index) && node.index >= 0 && node.index < steps.length;
    if (node.type === 'file') return files.some((item) => item.filePath === node.filePath);
    return false;
  }

  function renderGraphPicker() {
    const select = document.getElementById('graph-finding');
    if (!select) return;
    clear(select);
    if (!state.result) return;
    for (const finding of visibleFindings()) {
      select.append(el('option', { value: finding.id, text: `${finding.severity} · ${finding.title}` }));
    }
    select.value = state.selectedId ?? '';
  }

  function graphNodeRows(finding, steps, files, node) {
    if (node.type === 'step') {
      const step = steps[node.index];
      return [
        kvRow('type', step.kind),
        kvRow('step', step.step),
        kvRow('label', step.label),
        kvRow('detail', step.detail),
        kvRow('location', `${step.filePath}:${step.line}`),
        kvRow('symbol', step.symbol ?? '—'),
      ];
    }
    if (node.type === 'file') {
      const entry = files.find((item) => item.filePath === node.filePath);
      return [
        kvRow('type', 'file'),
        kvRow('path', entry.filePath),
        kvRow('findings in file', entry.findings),
        kvRow('steps of this path', entry.steps.length),
      ];
    }
    return [
      kvRow('type', 'finding'),
      kvRow('rule', finding.ruleId),
      kvRow('cwe', finding.cwe),
      kvRow('severity', finding.severity),
      kvRow('gate', finding.gateAction),
      kvRow('location', `${finding.filePath}:${finding.startLine}-${finding.endLine}`),
    ];
  }

  /** The facts of the selected finding, as plain text: id, where it is, which rule produced it. */
  function graphCode(finding) {
    return [
      `id        ${finding.id}`,
      `location  ${finding.filePath}:${finding.startLine}-${finding.endLine}`,
      `rule      ${finding.ruleId} (${finding.cwe})`,
      `severity  ${finding.severity} · gate ${finding.gateAction}`,
      `symbol    ${finding.symbolName}`,
    ].join(String.fromCharCode(10));
  }

  function renderGraph() {
    const canvas = document.getElementById('graph-canvas');
    const info = document.getElementById('graph-info');
    if (!canvas || !info) return;
    clear(canvas);
    clear(info);
    renderGraphPicker();

    const finding = state.result?.findings.find((item) => item.id === state.selectedId);
    if (!finding) {
      canvas.append(el('p', { class: 'empty', text: 'Select a finding to see its attack path as a graph.' }));
      return;
    }

    const { steps, files } = buildGraph(finding, state.result);
    const { width: nodeWidth, height: nodeHeight, gap, pad, columnGap } = GRAPH;
    const columns = [pad, pad + nodeWidth + columnGap, pad + 2 * (nodeWidth + columnGap)];
    const rows = Math.max(steps.length, files.length, 1);
    const width = columns[2] + nodeWidth + pad;
    const height = pad * 2 + rows * nodeHeight + (rows - 1) * gap;
    const yOf = (index, count) => pad + ((rows - count) * (nodeHeight + gap)) / 2 + index * (nodeHeight + gap);
    const hubY = pad + (height - pad * 2 - nodeHeight) / 2;

    if (!graphNodeExists(state.graphNode, steps, files)) state.graphNode = { type: 'finding' };
    const picked = state.graphNode;
    const pick = (node) => {
      state.graphNode = node;
      renderGraph();
    };

    const root = svg('svg', {
      viewBox: `0 0 ${width} ${height}`,
      width,
      height,
      role: 'img',
      'aria-label': `Attack path of ${clip(finding.title, 60)}`,
    });

    const edge = (x1, y1, x2, y2) =>
      svg('path', {
        class: 'g-edge',
        d: `M ${x1} ${y1} C ${x1 + columnGap / 2} ${y1}, ${x2 - columnGap / 2} ${y2}, ${x2} ${y2}`,
      });

    // Edges first, so the nodes sit on top of them.
    for (const [index, step] of steps.entries()) {
      const stepY = yOf(index, steps.length) + nodeHeight / 2;
      root.append(edge(columns[0] + nodeWidth, hubY + nodeHeight / 2, columns[1], stepY));
      const fileIndex = files.findIndex((item) => item.filePath === step.filePath);
      if (fileIndex >= 0) {
        root.append(
          edge(columns[1] + nodeWidth, stepY, columns[2], yOf(fileIndex, files.length) + nodeHeight / 2),
        );
      }
    }
    if (steps.length === 0) {
      root.append(edge(columns[0] + nodeWidth, hubY + nodeHeight / 2, columns[2], yOf(0, files.length) + nodeHeight / 2));
    }

    const node = (x, y, className, title, sub, key) => {
      const choose = () => pick(key);
      return svg(
        'g',
        {
          class: `g-node ${className}${picked.type === key.type && picked.index === key.index && picked.filePath === key.filePath ? ' selected' : ''}`,
          tabindex: '0',
          role: 'button',
          'aria-label': title,
          onClick: choose,
          onKeydown: (event) => {
            if (event.key !== 'Enter' && event.key !== ' ') return;
            if (typeof event.preventDefault === 'function') event.preventDefault();
            choose();
          },
        },
        [
          svg('rect', { x, y, width: nodeWidth, height: nodeHeight, rx: 9 }),
          svg('text', { class: 'g-title', x: x + 12, y: y + 24, text: clip(title, 26) }),
          svg('text', { class: 'g-sub', x: x + 12, y: y + 43, text: clip(sub, 32) }),
        ],
      );
    };

    root.append(
      node(columns[0], hubY, 'kind-finding', `${finding.ruleId} · ${finding.cwe}`, `${finding.filePath}:${finding.startLine}`, {
        type: 'finding',
      }),
    );
    steps.forEach((step, index) => {
      root.append(
        node(columns[1], yOf(index, steps.length), `kind-${step.kind}`, `${step.step}. ${step.label}`, `${step.filePath}:${step.line}`, {
          type: 'step',
          index,
        }),
      );
    });
    files.forEach((entry, index) => {
      root.append(
        node(
          columns[2],
          yOf(index, files.length),
          entry.findings > 1 ? 'kind-file multi' : 'kind-file',
          entry.filePath,
          `${entry.findings} finding(s) here`,
          { type: 'file', filePath: entry.filePath },
        ),
      );
    });

    canvas.append(
      root,
      el('div', { class: 'graph-legend' }, [
        el('span', {}, [el('i', { class: 'kind-finding' }), 'finding']),
        el('span', {}, [el('i', { class: 'kind-source' }), 'source']),
        el('span', {}, [el('i', { class: 'kind-sink' }), 'sink']),
        el('span', {}, [el('i', { class: 'kind-file' }), 'file']),
        el('span', {}, [el('i', { class: 'kind-file multi' }), 'file with other findings']),
      ]),
    );

    info.append(
      el('h3', { text: finding.title }),
      el('p', { text: finding.remediation }),
      el('h4', { text: 'Evidence' }),
      el('ul', {}, finding.evidence.map((item) => el('li', { text: item }))),
      el('h4', { text: 'Selected node' }),
      el('dl', { class: 'kv' }, graphNodeRows(finding, steps, files, picked)),
      el('pre', { class: 'graph-code', text: graphCode(finding) }),
    );
  }

  /* ------------------------------------------------- plain-language summary */

  /**
   * Plain words for each rule. The wording is fixed text, never generated, so the
   * summary cannot invent a finding, drop one, or change any severity.
   */
  const PLAIN_BY_RULE = {
    sqli: {
      what: 'Something a visitor types is put straight into a database command.',
      risk: 'A stranger could read, change or delete data they were never meant to touch.',
    },
    nosqli: {
      what: 'Something a visitor types is put straight into a database search.',
      risk: 'A stranger could trick the database into returning or changing records they should not see.',
    },
    auth: {
      what: 'A page that changes data or shows private data can be used without logging in.',
      risk: 'Anyone who knows the address can use it, including a stranger.',
    },
    'cmd-exec': {
      what: 'Something a visitor types is handed to a program that runs on the server.',
      risk: 'A stranger could run their own commands on your server.',
    },
    ssrf: {
      what: 'The server fetches an address chosen by the visitor instead of one you chose.',
      risk: 'A stranger could use your server to reach systems that are not supposed to be visible from the internet.',
    },
    'path-traversal': {
      what: 'A visitor can ask for a file by name, and the app does not check that the name stays inside the folder it is meant to use.',
      risk: 'A stranger could read files outside that folder, such as settings or other people’s data.',
    },
    redirect: {
      what: 'A visitor can choose where the app sends people next.',
      risk: 'A link on your site could quietly take people to a fake site that looks like yours.',
    },
    idor: {
      what: 'A record is looked up by the number in the address, and nobody checks that it belongs to the person asking.',
      risk: 'A logged-in user could look at or change other people’s records just by changing the number.',
    },
    secrets: {
      what: 'A password or key is written directly into the program code.',
      risk: 'Anyone who can read the code has the key, and it stays in the history of the code for ever.',
    },
  };

  const PLAIN_BY_CWE = {
    'CWE-942': {
      what: 'The app tells web browsers that any other website may read its data.',
      risk: 'A page on another site could read data from your app inside a visitor’s browser.',
    },
    'CWE-295': {
      what: 'The app has switched off the check that proves a server is really the one it claims to be.',
      risk: 'Someone on the network could read or change the connection without being noticed.',
    },
    'CWE-614': {
      what: 'The cookie that keeps a user logged in is not marked as private.',
      risk: 'It could be read by other scripts, or sent over a connection that is not encrypted.',
    },
    'CWE-250': {
      what: 'The container runs as the all-powerful administrator account.',
      risk: 'If someone gets in, they get the whole machine instead of a small part of it.',
    },
    'CWE-1188': {
      what: 'The container image is not pinned to one exact version.',
      risk: 'A future update could change what gets installed without you choosing it.',
    },
  };

  const PLAIN_SEVERITY = {
    CRITICAL: 'Critical — fix before this goes live',
    HIGH: 'High — fix soon',
    MEDIUM: 'Medium — should be fixed',
    LOW: 'Low — worth knowing',
    INFO: 'For information',
  };
  const PLAIN_SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const PLAIN_WORDS = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'informational' };
  const PLAIN_MAX_ITEMS = 200;

  function plainFor(finding) {
    return (
      PLAIN_BY_RULE[finding.ruleId] ??
      PLAIN_BY_CWE[finding.cwe] ?? {
        what: `A problem was found here: ${finding.title}.`,
        risk: 'Someone could use this to make the app behave in a way you did not intend.',
      }
    );
  }

  function plainVerdict(result) {
    const blocked = result.counts.block;
    const warned = result.counts.warn;
    if (result.gateStatus === 'BLOCK') {
      return {
        headline: 'Do not ship this yet',
        detail: `${blocked} problem${blocked === 1 ? ' is' : 's are'} serious enough to stop a release. Fix them, then scan again.`,
      };
    }
    if (result.gateStatus === 'WARN') {
      return {
        headline: 'Safe to ship, but it needs attention',
        detail: `Nothing here stops a release, but ${warned} problem${warned === 1 ? '' : 's'} should be fixed soon.`,
      };
    }
    if (result.gateStatus === 'ERROR') {
      return { headline: 'The scan could not finish', detail: result.gateReason || 'The engine reported an error.' };
    }
    return { headline: 'No blocking problems found', detail: 'Nothing in this scan stops a release.' };
  }

  function comparePlain(left, right) {
    const bySeverity = PLAIN_SEVERITY_ORDER.indexOf(left.severity) - PLAIN_SEVERITY_ORDER.indexOf(right.severity);
    if (bySeverity !== 0) return bySeverity;
    if (left.filePath !== right.filePath) return left.filePath < right.filePath ? -1 : 1;
    return left.startLine - right.startLine;
  }

  function plainItem(finding) {
    const plain = plainFor(finding);
    const rows = [
      el('div', { class: 'plain-row' }, [
        el('span', { class: 'plain-key', text: 'Where' }),
        el('span', { class: 'plain-value mono', text: `${finding.filePath}, line ${finding.startLine}` }),
      ]),
      el('div', { class: 'plain-row' }, [
        el('span', { class: 'plain-key', text: 'Why it matters' }),
        el('span', { class: 'plain-value', text: plain.risk }),
      ]),
      el('div', { class: 'plain-row' }, [
        el('span', { class: 'plain-key', text: 'What to do' }),
        el('span', { class: 'plain-value', text: `Ask a developer to: ${finding.remediation}` }),
      ]),
    ];

    if (finding.status === 'needs_human_review') {
      rows.push(
        el('p', { class: 'plain-note', text: 'The tool could not be sure about this one, so a person should check it.' }),
      );
    }
    if (finding.gateAction === 'PASS') {
      rows.push(
        el('p', {
          class: 'plain-note',
          text: finding.decisionId
            ? `This one was already reviewed and accepted (decision ${finding.decisionId}).`
            : 'This one neither blocks a release nor raises a warning.',
        }),
      );
    }

    rows.push(
      el('div', {
        class: 'plain-tech',
        text: `For the developer: ${finding.title} · ${finding.cwe} · CVSS ${finding.cvssScore} · ${finding.gateAction}`,
      }),
    );

    return el('article', { class: `plain-item ${finding.severity}` }, [el('div', { class: 'plain-what', text: plain.what }), ...rows]);
  }

  function plainFiles(findings) {
    const byFile = new Map();
    for (const finding of findings) {
      const entry = byFile.get(finding.filePath) ?? { count: 0, worst: finding.severity };
      entry.count += 1;
      if (PLAIN_SEVERITY_ORDER.indexOf(finding.severity) < PLAIN_SEVERITY_ORDER.indexOf(entry.worst)) {
        entry.worst = finding.severity;
      }
      byFile.set(finding.filePath, entry);
    }

    const list = el('ul', { class: 'plain-files' });
    const entries = [...byFile.entries()].sort((left, right) => right[1].count - left[1].count || (left[0] < right[0] ? -1 : 1));
    for (const [file, entry] of entries) {
      list.append(
        el('li', {
          text: `${file} — ${entry.count} problem${entry.count === 1 ? '' : 's'} (worst: ${PLAIN_WORDS[entry.worst] ?? entry.worst})`,
        }),
      );
    }
    return list;
  }

  function renderPlainSummary() {
    const body = document.getElementById('plain-body');
    clear(body);
    const result = state.result;
    if (!result) return;

    const findings = [...result.findings].sort(comparePlain);
    const verdict = plainVerdict(result);

    body.append(
      el('div', { class: `plain-verdict ${result.gateStatus}` }, [
        el('div', { class: 'plain-verdict-headline', text: verdict.headline }),
        el('div', { class: 'plain-verdict-detail', text: verdict.detail }),
      ]),
    );

    const breakdown = PLAIN_SEVERITY_ORDER.map((severity) => ({
      severity,
      count: findings.filter((finding) => finding.severity === severity).length,
    }))
      .filter((item) => item.count > 0)
      .map((item) => `${item.count} ${PLAIN_WORDS[item.severity] ?? item.severity.toLowerCase()}`)
      .join(', ');

    body.append(
      el('p', {
        class: 'plain-intro',
        text:
          findings.length === 0
            ? `The tool looked at ${result.filesRead} of ${result.filesTotal} files and found no problems.`
            : `The tool looked at ${result.filesRead} of ${result.filesTotal} files and found ${findings.length} problem${
                findings.length === 1 ? '' : 's'
              }: ${breakdown}. ${result.counts.block} of them stop a release and ${result.counts.warn} are warnings.`,
      }),
    );

    if (findings.length > 0) {
      let shown = 0;
      for (const severity of PLAIN_SEVERITY_ORDER) {
        const group = findings.filter((finding) => finding.severity === severity);
        if (group.length === 0) continue;

        body.append(el('h3', { class: 'plain-group', text: `${PLAIN_SEVERITY[severity]} — ${group.length}` }));

        const visible = group.slice(0, Math.max(0, PLAIN_MAX_ITEMS - shown));
        shown += visible.length;
        for (const finding of visible) body.append(plainItem(finding));

        if (visible.length < group.length) {
          body.append(
            el('p', {
              class: 'plain-note',
              text: `${group.length - visible.length} more in this group are not shown here — they are in the findings list.`,
            }),
          );
        }
      }

      body.append(el('h3', { class: 'plain-group', text: 'Files with problems' }));
      body.append(plainFiles(findings));
    }

    body.append(
      el('p', {
        class: 'plain-note',
        text: 'This is the same list the scan produced: nothing was added, left out or re-graded. The wording is fixed text, not written for this scan.',
      }),
    );
  }

  function openPlainSummary() {
    if (!state.result) return;
    renderPlainSummary();
    showView('plain');
  }

  /* -------------------------------------------------------------- events */

  function downloadBlob(text, fileName, type) {
    const blob = new Blob([text], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  function downloadJson() {
    if (!state.result) return;
    downloadBlob(JSON.stringify(state.result, null, 2), 'proofgate-scan.json', 'application/json');
  }

  async function downloadSarif() {
    const button = document.getElementById('download-sarif');
    button.disabled = true;
    setStatus(state.savedView ? 'rendering SARIF from the saved scan…' : 'rendering SARIF (re-running the scan)…', false);
    try {
      const sarif = await requestReport('sarif');
      downloadBlob(sarif, 'proofgate.sarif', 'application/sarif+json');
      setStatus('SARIF downloaded', false);
    } catch (error) {
      setStatus(`SARIF failed: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  async function copyMarkdown() {
    const button = document.getElementById('copy-markdown');
    button.disabled = true;
    setStatus(
      state.savedView ? 'rendering PR comment from the saved scan…' : 'rendering PR comment (re-running the scan)…',
      false,
    );
    try {
      const markdown = await requestReport('markdown');
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(markdown);
        setStatus('PR comment copied to the clipboard', false);
      } else {
        downloadBlob(markdown, 'proofgate-comment.md', 'text/markdown');
        setStatus('clipboard unavailable — downloaded proofgate-comment.md instead', false);
      }
    } catch (error) {
      setStatus(`PR comment failed: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  /* ------------------------------------------------------------- browser */

  const browse = { path: null, parent: null, open: false, request: 0 };

  function setBrowseStatus(message, isError) {
    const status = document.getElementById('browse-status');
    if (!message) {
      status.hidden = true;
      clear(status);
      return;
    }
    status.hidden = false;
    status.className = isError ? 'modal-status error' : 'modal-status';
    status.textContent = message;
  }

  /** Loads the sub-folders of `target` and renders them. */
  async function loadBrowser(target) {
    const list = document.getElementById('browse-list');
    const up = document.getElementById('browse-up');
    const pathInput = document.getElementById('browse-path');
    if (!target) {
      setBrowseStatus('enter a folder path', true);
      return;
    }

    const ticket = ++browse.request;
    setBrowseStatus('loading…', false);
    clear(list);

    try {
      const response = await fetch(`/api/browse?path=${encodeURIComponent(target)}`);
      const body = await response.json();
      if (ticket !== browse.request) return; // a newer request superseded this one
      if (!response.ok) throw new Error(body.error || `browse failed (${response.status})`);

      browse.path = body.path;
      browse.parent = body.parent;
      pathInput.value = body.path;
      up.disabled = body.parent === null;

      for (const entry of body.directories) {
        list.append(
          el('li', {}, [
            el('button', {
              class: 'browse-entry',
              type: 'button',
              text: entry.name,
              title: entry.path,
              onClick: () => {
                void loadBrowser(entry.path);
              },
            }),
          ]),
        );
      }

      const count = body.directories.length;
      if (count === 0) {
        setBrowseStatus('no sub-folders here', false);
      } else {
        setBrowseStatus(
          `${count} folder${count === 1 ? '' : 's'}${body.truncated ? ' (listing truncated)' : ''}`,
          false,
        );
      }
    } catch (error) {
      if (ticket !== browse.request) return;
      // Keep the typed path so it can be corrected instead of being thrown away.
      setBrowseStatus(error.message, true);
    }
  }

  function openBrowser() {
    const modal = document.getElementById('browse-modal');
    const current = document.getElementById('root-dir').value.trim();
    modal.hidden = false;
    browse.open = true;
    void loadBrowser(current || state.meta?.defaultRoot || '');
    document.getElementById('browse-path').focus();
  }

  /**
   * Hosted mode has no folder tree to walk: `List…` shows the directories this
   * session uploaded or cloned, and picking one puts it in the repository field.
   */
  async function openRoots() {
    const modal = document.getElementById('browse-modal');
    const list = document.getElementById('browse-list');
    const title = document.getElementById('browse-title');
    if (title) title.textContent = 'Your uploads and clones';
    for (const id of ['browse-up', 'browse-path', 'browse-go', 'browse-select']) {
      const node = document.getElementById(id);
      if (node) node.hidden = true;
    }

    modal.hidden = false;
    browse.open = true;
    browse.path = null;
    clear(list);
    setBrowseStatus('loading…', false);

    try {
      const response = await fetch('/api/roots');
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `request failed (${response.status})`);

      const roots = body.roots ?? [];
      if (roots.length === 0) {
        setBrowseStatus('nothing uploaded or cloned in this session yet', false);
        return;
      }

      for (const entry of roots) {
        list.append(
          el('li', {}, [
            el('button', {
              class: 'browse-entry',
              type: 'button',
              text: `${entry.kind === 'clone' ? 'clone' : 'upload'} — ${entry.label}`,
              title: entry.rootDir,
              onClick: () => {
                document.getElementById('root-dir').value = entry.rootDir;
                closeBrowser();
                setStatus(`folder set to ${entry.rootDir} — press Scan`, false);
              },
            }),
          ]),
        );
      }
      setBrowseStatus(`${roots.length} directory(ies) from this session`, false);
    } catch (error) {
      setBrowseStatus(error.message, true);
    }
  }

  /** Hosted mode: the access token is exchanged for a session cookie. */
  async function unlock(event) {
    event.preventDefault();
    const input = document.getElementById('auth-token');
    const token = input.value.trim();
    if (!token) {
      setStatus('paste the access token first', true);
      return;
    }

    const button = document.getElementById('auth-button');
    button.disabled = true;
    try {
      const response = await (nativeFetch ?? window.fetch)('/api/session', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(body.error || `sign-in failed (${response.status})`);

      state.authenticated = true;
      input.value = '';
      hideAuthBar();
      setStatus('unlocked — upload a folder or paste a link to a public repository', false);
    } catch (error) {
      setStatus(`could not unlock: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  function closeBrowser() {
    document.getElementById('browse-modal').hidden = true;
    browse.open = false;
    document.getElementById('browse-button').focus();
  }

  function useCurrentFolder() {
    if (!browse.path) {
      setBrowseStatus('open a folder first', true);
      return;
    }
    document.getElementById('root-dir').value = browse.path;
    closeBrowser();
    setStatus(`folder set to ${browse.path} — press Scan`, false);
  }

  /* -------------------------------------------------------------- upload */

  /** Directories that never belong in an upload: VCS data, dependencies, build output. */
  const UPLOAD_IGNORED_DIRS = new Set([
    '.git',
    '.hg',
    '.svn',
    'node_modules',
    'bower_components',
    'dist',
    'build',
    'out',
    '.next',
    '.nuxt',
    'target',
    'vendor',
    '.venv',
    'venv',
    '__pycache__',
    '.idea',
    '.vscode',
    'coverage',
  ]);
  const UPLOAD_MAX_FILE_BYTES = 10 * 1024 * 1024;
  const UPLOAD_CONCURRENCY = 4;
  let uploading = false;

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  /** Works out which files to send and which to leave behind, with a reason each. */
  function planUpload(files) {
    const accepted = [];
    const skipped = [];
    for (const file of files) {
      const relative = String(file.webkitRelativePath || file.name || '').split('\\').join('/');
      if (!relative) {
        skipped.push({ path: '(unnamed)', reason: 'no path' });
        continue;
      }
      const parts = relative.split('/').filter(Boolean);
      const ignored = parts.slice(0, -1).find((part) => UPLOAD_IGNORED_DIRS.has(part));
      if (ignored) {
        skipped.push({ path: relative, reason: `inside ${ignored}/` });
        continue;
      }
      if (file.size > UPLOAD_MAX_FILE_BYTES) {
        skipped.push({ path: relative, reason: `larger than ${formatBytes(UPLOAD_MAX_FILE_BYTES)}` });
        continue;
      }
      accepted.push({ file, relative });
    }
    return { accepted, skipped };
  }

  /** Uploads a folder the browser handed us, then points the scan at it. */
  async function uploadRepository(fileList) {
    if (uploading) return;
    const { accepted, skipped } = planUpload(Array.from(fileList ?? []));
    if (accepted.length === 0) {
      setStatus(skipped.length ? `nothing to upload — ${skipped.length} file(s) skipped` : 'no files chosen', true);
      return;
    }

    uploading = true;
    const button = document.getElementById('upload-button');
    button.disabled = true;
    setStatus(`uploading ${accepted.length} file(s)…`, false);

    try {
      const startResponse = await fetch('/api/upload', { method: 'POST' });
      const session = await startResponse.json();
      if (!startResponse.ok) throw new Error(session.error || `upload failed (${startResponse.status})`);

      let done = 0;
      let bytes = 0;
      const queue = [...accepted];
      const worker = async () => {
        for (;;) {
          const item = queue.shift();
          if (!item) return;
          const response = await fetch(`/api/upload/${session.id}?path=${encodeURIComponent(item.relative)}`, {
            method: 'PUT',
            body: item.file,
          });
          if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            throw new Error(body.error || `upload failed for ${item.relative}`);
          }
          done += 1;
          bytes += item.file.size;
          if (done === 1 || done % 25 === 0 || done === accepted.length) {
            setStatus(`uploading ${done}/${accepted.length} files (${formatBytes(bytes)})…`, false);
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(UPLOAD_CONCURRENCY, accepted.length) }, worker));

      const commitResponse = await fetch(`/api/upload/${session.id}/commit`, { method: 'POST' });
      const summary = await commitResponse.json();
      if (!commitResponse.ok) throw new Error(summary.error || `commit failed (${commitResponse.status})`);

      document.getElementById('root-dir').value = summary.rootDir;
      const skipNote = skipped.length ? `, ${skipped.length} skipped` : '';
      setStatus(
        `uploaded ${summary.files} file(s) (${formatBytes(summary.bytes)}${skipNote}) — press Scan`,
        false,
      );
    } catch (error) {
      setStatus(`upload failed: ${error.message}`, true);
    } finally {
      uploading = false;
      button.disabled = false;
      document.getElementById('upload-input').value = '';
    }
  }


  /* --------------------------------------------------------------- files */

  const fileTree = { root: null, files: [], truncated: false, open: new Set(), loadedFor: null };
  /** Line number to the row element of the file currently on screen. */
  let codeRows = new Map();
  let focusedRow = null;
  let filesFocusFinding = null;

  function findingsByFile() {
    const map = new Map();
    for (const finding of state.result?.findings ?? []) {
      const list = map.get(finding.filePath) ?? [];
      list.push(finding);
      map.set(finding.filePath, list);
    }
    return map;
  }

  const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };

  function worstSeverity(findings) {
    let worst = 'INFO';
    for (const finding of findings) {
      if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[worst]) worst = finding.severity;
    }
    return worst;
  }

  function buildTree(files) {
    const root = { name: '', dirs: new Map(), files: [] };
    for (const file of files) {
      const parts = file.path.split('/');
      let node = root;
      for (let index = 0; index < parts.length - 1; index += 1) {
        const dir = parts[index];
        if (!node.dirs.has(dir)) node.dirs.set(dir, { name: dir, dirs: new Map(), files: [] });
        node = node.dirs.get(dir);
      }
      node.files.push({ name: parts[parts.length - 1], path: file.path, size: file.size });
    }
    return root;
  }

  /** Directories that lead to at least one file with a finding. */
  function defectiveDirs(files) {
    const dirs = new Set();
    const byFile = findingsByFile();
    for (const file of files) {
      if (!byFile.has(file.path)) continue;
      const parts = file.path.split('/');
      let current = '';
      for (let index = 0; index < parts.length - 1; index += 1) {
        current = current ? `${current}/${parts[index]}` : parts[index];
        dirs.add(current);
      }
    }
    return dirs;
  }

  function renderTreeNode(node, prefix, container, byFile) {
    const list = el('ul', { class: 'tree-list' });

    const dirs = [...node.dirs.values()].sort((left, right) => (left.name < right.name ? -1 : 1));
    for (const dir of dirs) {
      const dirPath = prefix ? `${prefix}/${dir.name}` : dir.name;
      const open = fileTree.open.has(dirPath);
      const item = el('li', { class: 'tree-item' });
      const toggle = el('button', { class: open ? 'tree-dir open' : 'tree-dir', type: 'button' }, [
        el('span', { class: 'tree-caret', text: open ? '▾' : '▸' }),
        el('span', { text: dir.name }),
      ]);
      const children = el('div', { class: 'tree-children' });
      renderTreeNode(dir, dirPath, children, byFile);
      children.hidden = !open;
      toggle.addEventListener('click', () => {
        const nowOpen = children.hidden;
        children.hidden = !nowOpen;
        toggle.className = nowOpen ? 'tree-dir open' : 'tree-dir';
        toggle.firstChild.textContent = nowOpen ? '▾' : '▸';
        if (nowOpen) fileTree.open.add(dirPath);
        else fileTree.open.delete(dirPath);
      });
      item.append(toggle, children);
      list.append(item);
    }

    const files = [...node.files].sort((left, right) => (left.name < right.name ? -1 : 1));
    for (const file of files) {
      const findings = byFile.get(file.path) ?? [];
      const worst = findings.length > 0 ? worstSeverity(findings) : null;
      const item = el('li', { class: findings.length > 0 ? 'tree-item has-finding' : 'tree-item' }, [
        el(
          'button',
          {
            class: findings.length > 0 ? `tree-file ${worst.toLowerCase()}` : 'tree-file',
            type: 'button',
            title: findings.length > 0 ? `${findings.length} problem(s) in this file` : file.path,
            onClick: () => {
              void openFile(file.path, null);
            },
          },
          [
            el('span', { class: 'tree-name', text: file.name }),
            findings.length > 0
              ? el('span', { class: `tree-count ${worst.toLowerCase()}`, text: String(findings.length) })
              : null,
          ],
        ),
      ]);
      list.append(item);
    }

    container.append(list);
  }

  function renderFileTree() {
    const container = document.getElementById('files-tree');
    clear(container);
    const byFile = findingsByFile();
    const tree = buildTree(fileTree.files);

    if (fileTree.files.length === 0) {
      container.append(el('p', { class: 'empty', text: 'No files were found here.' }));
      return;
    }

    // Open every folder that leads to a problem; the rest start closed.
    fileTree.open = defectiveDirs(fileTree.files);
    renderTreeNode(tree, '', container, byFile);

    const defective = fileTree.files.filter((file) => byFile.has(file.path)).length;
    setFilesStatus(
      `${fileTree.files.length} files, ${defective} with problems${fileTree.truncated ? ' (list truncated)' : ''}`,
      false,
    );
  }

  function setFilesStatus(message, isError) {
    const status = document.getElementById('files-status');
    status.textContent = message;
    status.className = isError ? 'files-status error' : 'files-status';
  }

  async function openFile(relativePath, focusLine) {
    const view = document.getElementById('files-view');
    clear(view);
    filesFocusFinding = null;
    document.getElementById('files-open-finding').disabled = true;
    setFilesStatus(`loading ${relativePath}…`, false);

    try {
      const response = await fetch(
        `/api/file?path=${encodeURIComponent(`${fileTree.root}/${relativePath}`)}&root=${encodeURIComponent(fileTree.root)}`,
      );
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `could not read the file (${response.status})`);

      if (body.truncated) {
        view.append(el('p', { class: 'empty', text: `${relativePath} is too large to show (${body.size} bytes).` }));
        setFilesStatus(relativePath, false);
        return;
      }
      if (body.binary) {
        view.append(el('p', { class: 'empty', text: `${relativePath} is not a text file.` }));
        setFilesStatus(relativePath, false);
        return;
      }

      const findings = findingsByFile().get(relativePath) ?? [];
      const byLine = new Map();
      for (const finding of findings) {
        const last = Math.max(finding.startLine, finding.endLine);
        for (let line = finding.startLine; line <= last; line += 1) {
          const list = byLine.get(line) ?? [];
          list.push(finding);
          byLine.set(line, list);
        }
      }

      const head = el('div', { class: 'code-head' }, [
        el('span', { class: 'code-path', text: relativePath }),
        findings.length > 0
          ? el('span', {
              class: 'code-summary',
              text: `${findings.length} problem(s) · worst: ${worstSeverity(findings).toLowerCase()}`,
            })
          : el('span', { class: 'code-summary', text: 'no problems' }),
      ]);
      view.append(head);

      const jump = el('div', { class: 'code-jumps' });
      for (const finding of findings) {
        jump.append(
          el('button', {
            class: `code-jump ${finding.severity.toLowerCase()}`,
            type: 'button',
            text: `${finding.severity} · line ${finding.startLine} · ${finding.title}`,
            onClick: () => focusCodeLine(finding.startLine),
          }),
        );
      }
      if (findings.length > 0) view.append(jump);

      const code = el('div', { class: 'code' });
      codeRows = new Map();
      focusedRow = null;
      const lines = body.content.split('\n');
      for (let index = 0; index < lines.length; index += 1) {
        const number = index + 1;
        const hits = byLine.get(number) ?? [];
        const row = el(
          'div',
          {
            class: hits.length > 0 ? `code-line ${worstSeverity(hits).toLowerCase()}` : 'code-line',
            'data-line': number,
          },
          [
            el('span', { class: 'code-num', text: String(number) }),
            el('span', { class: 'code-text', text: lines[index].length > 0 ? lines[index] : ' ' }),
          ],
        );
        if (hits.length > 0) {
          row.addEventListener('click', () => selectFileFinding(hits[0]));
        }
        codeRows.set(number, row);
        code.append(row);
      }
      view.append(code);

      setFilesStatus(relativePath, false);
      if (focusLine) focusCodeLine(focusLine);
    } catch (error) {
      view.append(el('p', { class: 'empty', text: error.message }));
      setFilesStatus(error.message, true);
    }
  }

  function focusCodeLine(line) {
    const row = codeRows.get(Number(line));
    if (!row) return;
    if (focusedRow) focusedRow.className = focusedRow.className.replace(' focus', '');
    row.className = `${row.className} focus`;
    focusedRow = row;
    if (typeof row.scrollIntoView === 'function') row.scrollIntoView({ block: 'center' });
  }

  function selectFileFinding(finding) {
    filesFocusFinding = finding;
    const button = document.getElementById('files-open-finding');
    button.disabled = false;
    setFilesStatus(`${finding.title} — ${finding.filePath}:${finding.startLine}`, false);
  }

  async function openFilesView(relativePath, line) {
    if (!state.result) return;
    const root = state.result.rootDir;
    showView('files');

    if (fileTree.loadedFor !== state.result) {
      setFilesStatus('listing files…', false);
      try {
        const response = await fetch(`/api/tree?root=${encodeURIComponent(root)}`);
        const body = await response.json();
        if (!response.ok) throw new Error(body.error || `could not list files (${response.status})`);
        fileTree.root = body.root;
        fileTree.files = body.files;
        fileTree.truncated = body.truncated;
        fileTree.loadedFor = state.result;
      } catch (error) {
        clear(document.getElementById('files-tree'));
        setFilesStatus(error.message, true);
        return;
      }
    }

    renderFileTree();
    clear(document.getElementById('files-view'));
    document.getElementById('files-view').append(el('p', { class: 'empty', text: 'Pick a file to see its code.' }));
    document.getElementById('files-open-finding').disabled = true;
    if (relativePath) await openFile(relativePath, line ?? null);
  }

  /* ------------------------------------------------------------- history */

  let historyEntries = [];
  let currentHistoryId = null;

  function setHistoryStatus(message, isError) {
    const status = document.getElementById('history-status');
    status.textContent = message;
    status.className = isError ? 'files-status error' : 'files-status';
  }

  function closeHistory() {
    backToFindings();
  }

  async function openHistory() {
    showView('history');
    clear(document.getElementById('history-list'));
    const pane = document.getElementById('history-diff');
    clear(pane);
    pane.append(
      el('p', { class: 'empty', text: 'Open a saved scan, or compare it with the scan on screen.' }),
    );
    setHistoryStatus('loading saved scans…', false);

    try {
      const root = state.result?.rootDir ?? document.getElementById('root-dir').value.trim();
      const response = await fetch(`/api/history${root ? `?root=${encodeURIComponent(root)}` : ''}`);
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `could not list scans (${response.status})`);
      historyEntries = body.entries ?? [];
      renderHistory();
    } catch (error) {
      setHistoryStatus(error.message, true);
    }
  }

  function renderHistory() {
    const list = document.getElementById('history-list');
    clear(list);

    if (historyEntries.length === 0) {
      list.append(
        el('p', {
          class: 'empty',
          text: 'No scans are saved for this repository yet. Every scan is saved automatically.',
        }),
      );
      setHistoryStatus('0 saved scans', false);
      return;
    }

    for (const entry of historyEntries) {
      const row = el(
        'li',
        { class: entry.id === currentHistoryId ? 'history-row current' : 'history-row' },
        [
          el('div', { class: 'history-when' }, [
            el('span', { class: `badge ${entry.gateStatus}`, text: entry.gateStatus }),
            el('span', { text: new Date(entry.savedAt).toLocaleString() }),
            entry.id === currentHistoryId ? el('span', { class: 'muted', text: 'on screen' }) : null,
          ]),
          el('div', {
            class: 'history-meta',
            text: `${entry.findings} problem(s) · ${entry.filesRead}/${entry.filesTotal} files · ${entry.durationMs} ms · ${entry.mode}`,
          }),
          el('div', { class: 'history-actions' }, [
            el('button', {
              class: 'ghost mini',
              type: 'button',
              text: 'Open',
              onClick: () => {
                void loadSavedScan(entry.id);
              },
            }),
            el('button', {
              class: 'ghost mini',
              type: 'button',
              text: 'Compare with current',
              onClick: () => {
                void compareWithCurrent(entry);
              },
            }),
            el('button', {
              class: 'ghost mini',
              type: 'button',
              text: 'Delete',
              onClick: () => {
                void deleteSavedScan(entry.id);
              },
            }),
          ]),
        ],
      );
      list.append(row);
    }

    setHistoryStatus(`${historyEntries.length} saved scan(s) for this repository`, false);
  }

  async function loadSavedScan(id) {
    try {
      const response = await fetch(`/api/history/${encodeURIComponent(id)}`);
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `could not load that scan (${response.status})`);

      showResult(body.result, { rootDir: body.result.rootDir, mode: body.result.mode }, id, true);
      closeHistory();
      setStatus(`opened the scan saved on ${new Date(body.entry.savedAt).toLocaleString()}`, false);
    } catch (error) {
      setHistoryStatus(error.message, true);
    }
  }

  async function deleteSavedScan(id) {
    try {
      const response = await fetch(`/api/history/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!response.ok && response.status !== 404) {
        const body = await response.json().catch(() => ({}));
        throw new Error(body.error || `could not delete that scan (${response.status})`);
      }
      historyEntries = historyEntries.filter((entry) => entry.id !== id);
      renderHistory();
    } catch (error) {
      setHistoryStatus(error.message, true);
    }
  }

  async function compareWithCurrent(entry) {
    const pane = document.getElementById('history-diff');
    clear(pane);

    if (!currentHistoryId) {
      pane.append(el('p', { class: 'empty', text: 'The scan on screen is not saved, so there is nothing to compare with.' }));
      return;
    }
    if (entry.id === currentHistoryId) {
      pane.append(el('p', { class: 'empty', text: 'That is the scan already on screen.' }));
      return;
    }

    const current = historyEntries.find((item) => item.id === currentHistoryId);
    // Older scan first, so "new" means new since then.
    const entryIsOlder = !current || entry.savedAt <= current.savedAt;
    const older = entryIsOlder ? entry : current;
    const newer = entryIsOlder ? current : entry;

    setHistoryStatus('comparing…', false);
    try {
      const response = await fetch(
        `/api/diff?from=${encodeURIComponent(older.id)}&to=${encodeURIComponent(newer.id)}`,
      );
      const diff = await response.json();
      if (!response.ok) throw new Error(diff.error || `could not compare (${response.status})`);
      renderDiff(diff, older, newer);
      setHistoryStatus(
        `compared ${new Date(older.savedAt).toLocaleString()} with ${new Date(newer.savedAt).toLocaleString()}`,
        false,
      );
    } catch (error) {
      clear(pane);
      pane.append(el('p', { class: 'empty', text: error.message }));
      setHistoryStatus(error.message, true);
    }
  }

  function renderDiff(diff, older, newer) {
    const pane = document.getElementById('history-diff');
    clear(pane);

    pane.append(
      el('div', { class: 'diff-head' }, [
        el('div', { class: 'diff-title', text: `${older.gateStatus} → ${newer.gateStatus}` }),
        el('div', {
          class: 'diff-counts',
          text: `${diff.added.length} new · ${diff.fixed.length} fixed · ${diff.changed.length} changed · ${diff.unchanged} unchanged`,
        }),
      ]),
    );

    const groups = [
      ['New problems', diff.added, 'added'],
      ['Fixed since then', diff.fixed, 'fixed'],
      ['Changed', diff.changed.map((change) => change.after), 'changed'],
    ];

    let listed = 0;
    for (const [label, items, kind] of groups) {
      if (items.length === 0) continue;
      listed += items.length;
      pane.append(el('h3', { class: 'plain-group', text: `${label} — ${items.length}` }));
      const list = el('ul', { class: 'diff-list' });
      for (const finding of items) {
        list.append(
          el('li', { class: `diff-item ${kind}` }, [
            el('span', { class: `badge ${finding.severity}`, text: finding.severity }),
            el('span', { class: 'diff-text', text: `${finding.title} — ${finding.filePath}:${finding.startLine}` }),
          ]),
        );
      }
      pane.append(list);
    }

    if (listed === 0) pane.append(el('p', { class: 'empty', text: 'Nothing changed between the two scans.' }));
  }

  /* -------------------------------------------------------- scan options */

  const options = { open: false, disabledRules: new Set() };

  function renderOptionRules() {
    const container = document.getElementById('options-rules');
    clear(container);
    const rules = state.meta?.rules ?? [];
    if (rules.length === 0) {
      container.append(el('p', { class: 'muted', text: 'The rule list is not available yet.' }));
      return;
    }

    for (const rule of rules) {
      const enabled = !options.disabledRules.has(rule.id);
      const checkbox = el('input', { type: 'checkbox' });
      checkbox.checked = enabled;
      const label = el('label', { class: enabled ? 'toggle' : 'toggle off', title: `${rule.cwe} — ${rule.description}` }, [
        checkbox,
        rule.id,
      ]);
      // The label is restyled in place: rebuilding the list would take the focus off the box
      // the user is working through with the keyboard.
      checkbox.addEventListener('change', () => {
        if (checkbox.checked) options.disabledRules.delete(rule.id);
        else options.disabledRules.add(rule.id);
        label.className = checkbox.checked ? 'toggle' : 'toggle off';
        updateOptionsLabel();
      });
      container.append(label);
    }
  }

  /** The context caps only mean something when there is a diff to grow a window from. */
  function syncOptionFields() {
    const mode = document.getElementById('mode').value;
    const usesWindow = mode === 'staged' || mode === 'range';
    document.getElementById('options-context-fields').hidden = !usesWindow;
    document.getElementById('options-range').hidden = mode !== 'range';
    document.getElementById('options-context-note').textContent = usesWindow
      ? 'How far the engine follows imports from the changed files. Leave empty to use the default.'
      : 'A full scan reads every file, so these caps only apply to staged and range scans.';
  }

  function updateOptionsLabel() {
    const off = options.disabledRules.size;
    document.getElementById('options-button').textContent =
      off > 0 ? `Scan options (${off} rule${off === 1 ? '' : 's'} off)` : 'Scan options';
  }

  function toggleOptions() {
    options.open = !options.open;
    document.getElementById('options-panel').hidden = !options.open;
    document.getElementById('options-button').setAttribute('aria-expanded', String(options.open));
  }

  function readOptionNumber(id, label, max) {
    const raw = document.getElementById(id).value.trim();
    if (raw === '') return undefined;
    const value = Number(raw);
    if (!/^[0-9]+$/.test(raw) || value < 1 || value > max) {
      throw new Error(`${label} must be a whole number between 1 and ${max}`);
    }
    return value;
  }

  /** What the Scan button sends; throws with a readable message when an option is not usable. */
  function buildScanPayload() {
    const payload = {
      rootDir: document.getElementById('root-dir').value.trim(),
      mode: document.getElementById('mode').value,
    };

    if (hosted() && !payload.rootDir) {
      throw new Error('choose a repository first: upload a folder or clone a public repository');
    }

    const rules = state.meta?.rules ?? [];
    if (rules.length > 0 && options.disabledRules.size > 0) {
      const chosen = rules.map((rule) => rule.id).filter((id) => !options.disabledRules.has(id));
      if (chosen.length === 0) throw new Error('every rule is switched off — switch at least one on');
      payload.onlyRules = chosen;
    }

    if (payload.mode !== 'full') {
      const maxFiles = readOptionNumber('option-max-files', 'Max files', 5000);
      const maxDepth = readOptionNumber('option-max-depth', 'Max depth', 64);
      if (maxFiles !== undefined) payload.maxFiles = maxFiles;
      if (maxDepth !== undefined) payload.maxDepth = maxDepth;
    }

    if (payload.mode === 'range') {
      const base = document.getElementById('option-base').value.trim();
      const head = document.getElementById('option-head').value.trim();
      if (base) payload.baseRef = base;
      if (head) payload.headRef = head;
    }

    return payload;
  }

  /* ------------------------------------------------------- share report */

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  /**
   * Serialises a node built by `el()`.
   *
   * It walks `childNodes` (or `children` on the test stub), so the report is
   * the very markup the panel shows and never a second rendering of it.
   */
  function serializeNode(node) {
    const isText = node.nodeType === 3 || node.isText === true || node.tagName === '#text';
    if (isText) return escapeHtml(node.textContent);

    const tag = String(node.tagName).toLowerCase();
    const attributes = [];
    if (node.className) attributes.push(`class="${escapeHtml(node.className)}"`);
    if (node.id) attributes.push(`id="${escapeHtml(node.id)}"`);
    const open = attributes.length > 0 ? `<${tag} ${attributes.join(' ')}>` : `<${tag}>`;

    // A stub element can carry its text directly, where a real one has a text child.
    const children = node.childNodes ?? node.children ?? [];
    let inner = '';
    if (children.length === 0 && node.textContent) {
      inner = escapeHtml(node.textContent);
    } else {
      for (const child of children) inner += serializeNode(child);
    }
    return `${open}${inner}</${tag}>`;
  }

  let stylesheetText = null;

  async function loadStylesheet() {
    if (stylesheetText === null) {
      const response = await fetch('/styles.css');
      if (!response.ok) throw new Error(`could not read the stylesheet (${response.status})`);
      stylesheetText = await response.text();
    }
    return stylesheetText;
  }

  /**
   * One self-contained HTML file: the plain-language panel of the scan on
   * screen, with the console's own styles inlined.
   *
   * No script, no network request and no absolute path: the report can be sent
   * to someone else as it is. It shows exactly the findings of that scan.
   */
  function buildShareReport(styles) {
    renderPlainSummary();
    const panel = document.getElementById('plain-body');
    const result = state.result;

    let inner = '';
    for (const child of panel.childNodes ?? panel.children ?? []) inner += serializeNode(child);

    const scanned = `Scanned ${result.filesRead} of ${result.filesTotal} files in ${result.durationMs} ms — ${result.findings.length} finding(s) — ${result.gateStatus}: ${result.gateReason}`;
    const head = [
      '<!doctype html>',
      '<html lang="en">',
      '<head>',
      '<meta charset="utf-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      `<title>${escapeHtml(`ProofGate report — ${result.gateStatus}`)}</title>`,
      // A stray closing tag inside the sheet would end the block early.
      `<style>${styles.replace(/<\/style/gi, '<\\/style')}</style>`,
      '</head>',
      '<body class="report-body">',
      '<header class="report-head">',
      '<h1>ProofGate report</h1>',
      `<p class="muted">${escapeHtml(scanned)}</p>`,
      '<p class="muted">File paths are relative to the scanned folder. This file has no script and makes no network request.</p>',
      '</header>',
      '<main class="plain-body report-main">',
    ];
    const tail = [
      '</main>',
      '<footer class="footer"><span class="muted">Written by the ProofGate console · the findings are the scan result: nothing was added, left out or re-graded</span></footer>',
      '</body>',
      '</html>',
      '',
    ];
    return head.join(String.fromCharCode(10)) + inner + tail.join(String.fromCharCode(10));
  }

  async function downloadReport() {
    if (!state.result) return;
    const button = document.getElementById('download-report');
    button.disabled = true;
    setStatus('building the report…', false);
    try {
      const styles = await loadStylesheet();
      downloadBlob(buildShareReport(styles), 'proofgate-report.html', 'text/html;charset=utf-8');
      setStatus('report downloaded (proofgate-report.html)', false);
    } catch (error) {
      setStatus(`report failed: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  /* ----------------------------------------------------- accept with reason */

  let decideFindingId = null;

  function setDecideStatus(message, isError) {
    const status = document.getElementById('decide-status');
    status.textContent = message;
    status.className = isError ? 'files-status error' : 'files-status';
  }

  function closeDecideModal() {
    document.getElementById('decide-modal').hidden = true;
    decideFindingId = null;
  }

  function syncDecideSubmit() {
    document.getElementById('decide-submit').disabled = !document.getElementById('decide-confirm').checked;
  }

  function openDecideModal(finding) {
    decideFindingId = finding.id;
    document.getElementById('decide-finding').textContent =
      `${finding.title} — ${finding.filePath}:${finding.startLine} (${finding.cwe})`;
    document.getElementById('decide-file').textContent = `${state.result.rootDir}/.proofgate/decisions.json`;
    document.getElementById('decide-type').value = 'accepted_risk';
    document.getElementById('decide-rationale').value = '';
    document.getElementById('decide-expires').value = '';
    document.getElementById('decide-by').value = '';
    document.getElementById('decide-confirm').checked = false;
    syncDecideSubmit();
    setDecideStatus('', false);
    document.getElementById('decide-modal').hidden = false;
  }

  async function submitDecision() {
    const rationale = document.getElementById('decide-rationale').value.trim();
    if (rationale.length === 0) {
      setDecideStatus('a reason is required', true);
      return;
    }

    const button = document.getElementById('decide-submit');
    button.disabled = true;
    setDecideStatus('scanning the repository again, then writing the decision…', false);

    try {
      const response = await fetch('/api/decide', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          rootDir: state.result.rootDir,
          findingId: decideFindingId,
          rationale,
          decisionType: document.getElementById('decide-type').value,
          expires: document.getElementById('decide-expires').value.trim() || 'never',
          by: document.getElementById('decide-by').value.trim(),
        }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `could not record the decision (${response.status})`);

      closeDecideModal();
      setStatus(`recorded ${body.decision.decisionType} decision ${body.decision.id} in ${body.file} — scanning again`, false);
      // The scan on screen was made before the decision, so it is refreshed.
      await handleScan({ preventDefault: () => {} });
    } catch (error) {
      setDecideStatus(error.message, true);
      button.disabled = false;
    }
  }

  /* ---------------------------------------------------------- ci snippet */

  /** The same plain-ref rule the server applies, so nothing odd reaches a shell or a YAML file. */
  const CI_REF_PATTERN = /^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/@^~-]{0,199}$/;

  function setCiStatus(message, isError) {
    const status = document.getElementById('ci-status');
    status.textContent = message;
    status.className = isError ? 'files-status error' : 'files-status';
  }

  /** The command for the options on screen; throws when an option is not usable. */
  function ciCommand() {
    const payload = buildScanPayload();
    for (const ref of [payload.baseRef, payload.headRef]) {
      if (ref !== undefined && !CI_REF_PATTERN.test(ref)) {
        throw new Error('a ref is not a plain git ref, so it cannot go into a snippet');
      }
    }

    const parts = ['proofgate scan'];
    if (payload.mode === 'staged') {
      parts.push('--staged');
    } else if (payload.mode === 'range') {
      parts.push('--range', `--base ${payload.baseRef ?? 'HEAD~1'}`, `--head ${payload.headRef ?? 'HEAD'}`);
    } else {
      parts.push('--full');
    }
    if (payload.onlyRules) parts.push(`--rules ${payload.onlyRules.join(',')}`);
    if (payload.maxFiles !== undefined) parts.push(`--max-files ${payload.maxFiles}`);
    if (payload.maxDepth !== undefined) parts.push(`--max-depth ${payload.maxDepth}`);
    parts.push('--fail-on block', '--sarif proofgate.sarif', '--pr-comment-file proofgate-comment.md');
    return { command: parts.join(' '), mode: payload.mode };
  }

  function ciWorkflow(command, mode) {
    const lines = [
      'name: ProofGate',
      'on: [push, pull_request]',
      '',
      'jobs:',
      '  gate:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
    ];
    // A range scan diffs two commits, so the checkout needs more than the latest one.
    if (mode === 'range') lines.push('        with:', '          fetch-depth: 0');
    lines.push(
      '      - uses: actions/setup-node@v4',
      '        with:',
      '          node-version: 22',
      '      # ProofGate is not published to a registry: build it from a checkout',
      '      # (pnpm install && pnpm build) or use your own install, then put it on the PATH.',
      '      - name: Scan',
      '        run: |',
      `          ${command}`,
      '      # The scan step fails the job when the gate blocks, so the reports are kept either way.',
      '      - name: Keep the reports',
      '        if: always()',
      '        uses: actions/upload-artifact@v4',
      '        with:',
      '          name: proofgate',
      '          path: |',
      '            proofgate.sarif',
      '            proofgate-comment.md',
    );
    return lines.join(String.fromCharCode(10)) + String.fromCharCode(10);
  }

  function openCiSnippet() {
    // A snippet that was not written must never be left behind to copy.
    document.getElementById('ci-command').value = '';
    document.getElementById('ci-workflow').value = '';

    let command;
    let mode;
    try {
      ({ command, mode } = ciCommand());
    } catch (error) {
      setStatus(error.message, true);
      backToFindings();
      return;
    }

    document.getElementById('ci-command').value = command;
    document.getElementById('ci-workflow').value = ciWorkflow(command, mode);
    setCiStatus('written for the options on screen', false);
    showView('share');
  }

  function closeCiSnippet() {
    backToFindings();
  }

  async function copyCiSnippet(id, label) {
    const field = document.getElementById(id);
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(field.value);
        setCiStatus(`${label} copied to the clipboard`, false);
        return;
      }
    } catch {
      /* fall through to the manual route */
    }
    if (typeof field.select === 'function') field.select();
    setCiStatus(`clipboard unavailable — the ${label} is selected, copy it with Ctrl+C`, false);
  }

  /* --------------------------------------------------------------- clone */

  function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }

  /**
   * Clones a public repository from a link and scans the clone.
   *
   * The server only accepts http(s) links to a short list of public hosts and
   * writes the clone into a temporary directory, so the Repository field is
   * filled with that directory before the scan starts.
   */
  async function cloneFromUrl(event) {
    event.preventDefault();
    const input = document.getElementById('clone-url');
    const button = document.getElementById('clone-button');
    const url = input.value.trim();
    if (url.length === 0) {
      setStatus('paste a repository link first', true);
      return;
    }

    button.disabled = true;
    setStatus(`cloning ${url}…`, false);

    try {
      const response = await fetch('/api/clone', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || `clone failed (${response.status})`);

      document.getElementById('root-dir').value = body.rootDir;
      setStatus(
        `cloned ${body.name} (${body.files} files, ${formatBytes(body.bytes)}${body.branch ? `, branch ${body.branch}` : ''}) — scanning…`,
        false,
      );
      document.getElementById('scan-form').requestSubmit();
    } catch (error) {
      setStatus(`clone failed: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  /* ------------------------------------------------------------- locate */

  const LOCATE_HEAD_BYTES = 1024;
  const LOCATE_MAX_SAMPLES = 20;
  const LOCATE_MAX_LISTED_FILES = 500;
  let locating = false;

  function toHex(bytes) {
    let out = '';
    for (let index = 0; index < bytes.length; index += 1) {
      out += bytes[index].toString(16).padStart(2, '0');
    }
    return out;
  }

  async function headOf(file) {
    const buffer = await file.slice(0, LOCATE_HEAD_BYTES).arrayBuffer();
    return toHex(new Uint8Array(buffer));
  }

  function rootNameOf(files) {
    for (const file of files) {
      const first = String(file.webkitRelativePath || '').split('/').filter(Boolean)[0];
      if (first) return first;
    }
    return '';
  }

  /**
   * Turns a browser picker selection into a real path.
   *
   * The browser will not say where the files live, so the console sends a
   * fingerprint — the folder name plus real files with their sizes and first
   * bytes — and the server looks for a directory that satisfies all of it.
   */
  async function locateSelection(kind, fileList) {
    if (locating) return;
    const files = Array.from(fileList ?? []);
    if (files.length === 0) {
      setStatus('nothing chosen — repository unchanged', false);
      return;
    }

    locating = true;
    const folderButton = document.getElementById('locate-folder');
    const fileButton = document.getElementById('locate-file');
    folderButton.disabled = true;
    fileButton.disabled = true;

    try {
      let body;
      let label;
      if (kind === 'folder') {
        const name = rootNameOf(files);
        const candidates = files.filter((file) => {
          const parts = String(file.webkitRelativePath || '').split('/').filter(Boolean);
          return parts.length > 1 && !parts.slice(0, -1).some((part) => UPLOAD_IGNORED_DIRS.has(part));
        });
        // The largest files make the strongest fingerprint, and a small set keeps the request small.
        if (candidates.length === 0) throw new Error('that folder has no file to fingerprint');
        const chosen = [...candidates].sort((left, right) => right.size - left.size).slice(0, LOCATE_MAX_SAMPLES);
        // Every listed file must also exist with that size where we look, which rules out
        // a twin copy that shares only the sampled files.
        const entries = candidates
          .map((file) => ({
            path: String(file.webkitRelativePath || '')
              .split('/')
              .filter(Boolean)
              .slice(1)
              .join('/'),
            size: file.size,
          }))
          .sort((left, right) => left.path.localeCompare(right.path))
          .slice(0, LOCATE_MAX_LISTED_FILES);
        const samples = await Promise.all(
          chosen.map(async (file) => ({
            path: String(file.webkitRelativePath || '')
              .split('/')
              .filter(Boolean)
              .slice(1)
              .join('/'),
            size: file.size,
            head: await headOf(file),
          })),
        );
        body = { kind, name, samples, entries };
        label = name;
      } else {
        const file = files[0];
        body = { kind, name: file.name, size: file.size, head: await headOf(file) };
        label = file.name;
      }

      setStatus(`looking for ${label} on this machine…`, false);

      const response = await fetch('/api/locate', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      const result = await response.json();

      if (!response.ok) {
        if (result.status === 'not-found') {
          throw new Error(`could not find ${label} on this machine — paste the path or use Upload repo…`);
        }
        if (result.status === 'ambiguous') {
          throw new Error(`${result.candidates.length} copies of ${label} match — paste the path you want, or use Upload repo…`);
        }
        if (result.status === 'gave-up') {
          throw new Error('the search ran out of time — paste the path or use Upload repo…');
        }
        throw new Error(result.error || `lookup failed (${response.status})`);
      }

      document.getElementById('root-dir').value = result.folder;
      const suffix = result.complete ? '' : ' (search was incomplete)';
      setStatus(
        kind === 'file'
          ? `picked ${result.path} — scanning the folder that contains it${suffix}`
          : `folder set to ${result.folder}${suffix} — press Scan`,
        false,
      );
    } catch (error) {
      setStatus(error.message, true);
    } finally {
      locating = false;
      folderButton.disabled = false;
      fileButton.disabled = false;
      document.getElementById('locate-folder-input').value = '';
      document.getElementById('locate-file-input').value = '';
    }
  }

  /**
   * Puts a scan on screen — the one just run, or a saved one from history.
   *
   * Both go through here so a saved scan shows exactly what a fresh one shows.
   */
  function showResult(result, payload, historyId, savedView) {
    state.result = result;
    state.lastPayload = payload;
    state.selectedId = result.findings[0]?.id ?? null;
    state.selectedStep = null;
    state.savedView = Boolean(savedView);
    currentHistoryId = historyId ?? null;

    document.getElementById('results-toolbar').hidden = false;
    document.getElementById('download').disabled = false;
    document.getElementById('download-sarif').disabled = false;
    document.getElementById('copy-markdown').disabled = false;
    document.getElementById('download-report').disabled = false;
    renderSummary();
    renderFilters();
    renderFindings();
    renderDetail();
    syncViewControls();
    setScanControls(false);
    showView('findings');
  }

  async function handleScan(event) {
    event.preventDefault();
    const button = document.getElementById('scan-button');

    let payload;
    try {
      payload = buildScanPayload();
    } catch (error) {
      setStatus(error.message, true);
      return;
    }

    button.disabled = true;
    setStatus(`scanning ${payload.rootDir} (${payload.mode})…`, false);
    document.getElementById('status').className = 'status busy';

    try {
      const body = await runScan(payload);
      const result = body.result;
      showResult(result, payload, body.historyId, false);
      // The engine falls back to a full scan when git cannot give the diff; say so.
      const fellBack =
        result.mode !== payload.mode
          ? ` — git could not give the ${payload.mode} diff, so this was a full scan`
          : '';
      setStatus(
        `scanned ${result.filesRead}/${result.filesTotal} files in ${result.durationMs} ms — ${result.findings.length} finding(s)${fellBack}`,
        false,
      );
    } catch (error) {
      setStatus(`scan failed: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  async function init() {
    renderViews();
    showView('findings');

    document.getElementById('scan-toggle').addEventListener('click', () => {
      setScanControls(document.getElementById('scan-controls').hidden);
    });
    document.getElementById('scan-form').addEventListener('submit', handleScan);
    document.getElementById('options-button').addEventListener('click', toggleOptions);
    document.getElementById('mode').addEventListener('change', syncOptionFields);
    document.getElementById('clone-form').addEventListener('submit', cloneFromUrl);
    document.getElementById('download').addEventListener('click', downloadJson);
    document.getElementById('download-sarif').addEventListener('click', downloadSarif);
    document.getElementById('copy-markdown').addEventListener('click', copyMarkdown);
    document.getElementById('download-report').addEventListener('click', () => {
      void downloadReport();
    });
    document.getElementById('files-close').addEventListener('click', backToFindings);
    document.getElementById('files-done').addEventListener('click', backToFindings);
    document.getElementById('files-open-finding').addEventListener('click', () => {
      if (!filesFocusFinding) return;
      selectFinding(filesFocusFinding.id);
      backToFindings();
    });
    document.getElementById('graph-back').addEventListener('click', backToFindings);
    document.getElementById('graph-finding').addEventListener('change', (event) => {
      if (event.target.value) selectFinding(event.target.value);
    });
    document.getElementById('findings').addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      if (typeof event.preventDefault === 'function') event.preventDefault();
      const findings = visibleFindings();
      if (findings.length === 0) return;
      const index = findings.findIndex((finding) => finding.id === state.selectedId);
      const next = event.key === 'ArrowDown' ? Math.min(findings.length - 1, index + 1) : Math.max(0, index - 1);
      if (next === index || next < 0) return;
      selectFinding(findings[next].id);
      const row = document.getElementById('findings').children[next];
      if (row && typeof row.focus === 'function') row.focus();
    });
    document.getElementById('decide-close').addEventListener('click', closeDecideModal);
    document.getElementById('decide-cancel').addEventListener('click', closeDecideModal);
    document.getElementById('decide-modal').addEventListener('click', (event) => {
      if (event.target.id === 'decide-modal') closeDecideModal();
    });
    document.getElementById('decide-confirm').addEventListener('change', syncDecideSubmit);
    document.getElementById('decide-submit').addEventListener('click', () => {
      void submitDecision();
    });
    document.getElementById('ci-close').addEventListener('click', closeCiSnippet);
    document.getElementById('ci-done').addEventListener('click', closeCiSnippet);
    document.getElementById('ci-copy-command').addEventListener('click', () => {
      void copyCiSnippet('ci-command', 'command');
    });
    document.getElementById('ci-copy-workflow').addEventListener('click', () => {
      void copyCiSnippet('ci-workflow', 'workflow');
    });
    document.getElementById('history-button').addEventListener('click', () => {
      void openHistory();
    });
    document.getElementById('history-close').addEventListener('click', closeHistory);
    document.getElementById('history-done').addEventListener('click', closeHistory);
    document.getElementById('plain-close').addEventListener('click', backToFindings);
    document.getElementById('plain-done').addEventListener('click', backToFindings);

    document.getElementById('browse-button').addEventListener('click', () => {
      if (hosted()) void openRoots();
      else openBrowser();
    });
    document.getElementById('upload-button').addEventListener('click', () => {
      document.getElementById('upload-input').click();
    });
    document.getElementById('upload-input').addEventListener('change', (event) => {
      void uploadRepository(event.target.files);
    });
    document.getElementById('locate-folder').addEventListener('click', () => {
      document.getElementById('locate-folder-input').click();
    });
    document.getElementById('locate-file').addEventListener('click', () => {
      document.getElementById('locate-file-input').click();
    });
    document.getElementById('locate-folder-input').addEventListener('change', (event) => {
      if (!hosted()) {
        void locateSelection('folder', event.target.files);
        return;
      }
      // Hosted mode cannot look for the folder on a machine that is not the visitor's: upload it.
      const input = event.target;
      void uploadRepository(input.files).then(() => {
        input.value = '';
      });
    });
    document.getElementById('locate-file-input').addEventListener('change', (event) => {
      if (!hosted()) {
        void locateSelection('file', event.target.files);
        return;
      }
      const input = event.target;
      void uploadRepository(input.files).then(() => {
        input.value = '';
      });
    });
    document.getElementById('auth-form').addEventListener('submit', (event) => {
      void unlock(event);
    });
    document.getElementById('browse-close').addEventListener('click', closeBrowser);
    document.getElementById('browse-cancel').addEventListener('click', closeBrowser);
    document.getElementById('browse-select').addEventListener('click', useCurrentFolder);
    document.getElementById('browse-up').addEventListener('click', () => {
      if (browse.parent) void loadBrowser(browse.parent);
    });
    document.getElementById('browse-go').addEventListener('click', () => {
      void loadBrowser(document.getElementById('browse-path').value.trim());
    });
    document.getElementById('browse-path').addEventListener('keydown', (event) => {
      if (event.key !== 'Enter') return;
      event.preventDefault();
      void loadBrowser(document.getElementById('browse-path').value.trim());
    });
    document.getElementById('browse-modal').addEventListener('click', (event) => {
      if (event.target.id === 'browse-modal') closeBrowser();
    });
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      if (browse.open) closeBrowser();
      else if (!document.getElementById('decide-modal').hidden) closeDecideModal();
      else if (state.view !== 'findings') backToFindings();
    });

    try {
      state.meta = await loadMeta();
      state.hosted = Boolean(state.meta.hosted);
      state.authenticated = state.meta.authenticated !== false;
      document.getElementById('root-dir').value = state.meta.defaultRoot ?? '';
      applyHosted();
      renderQuickPicks();
      renderOptionRules();
      syncOptionFields();
      updateOptionsLabel();
      if (hosted() && !state.authenticated) {
        showAuthBar('');
        setStatus('paste the access token to scan', false);
      } else {
        setStatus(hosted() ? 'ready — upload a folder or paste a link to a public repository' : 'ready — press Scan', false);
      }
    } catch (error) {
      setStatus(`could not reach the engine: ${error.message}`, true);
    }
  }

  init();
})();
