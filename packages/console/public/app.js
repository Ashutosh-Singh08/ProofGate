/* ProofGate console — dependency-free client. No build step, no external requests. */
(() => {
  'use strict';

  const state = {
    meta: null,
    result: null,
    lastPayload: null,
    selectedId: null,
    selectedStep: null,
    filters: {
      severity: 'ALL',
      gate: 'ALL',
      search: '',
      rules: new Set(),
    },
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
    return body.result;
  }

  /** Re-runs the last scan and returns a rendered report (SARIF / Markdown). */
  async function requestReport(format) {
    const payload = { ...(state.lastPayload ?? {}), format };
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

    container.append(
      el('div', { class: `gate ${result.gateStatus}` }, [
        el('div', { class: 'gate-status', text: result.gateStatus }),
        el('div', { class: 'gate-reason', text: result.gateReason }),
      ]),
      card('Findings', String(result.findings.length)),
      card('Blocking', String(result.counts.block)),
      card('Warnings', String(result.counts.warn)),
      card('Duration', `${result.durationMs} ms`),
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
    );
  }

  function card(label, value) {
    return el('div', { class: 'card' }, [
      el('div', { class: 'label', text: label }),
      el('div', { class: 'value', text: value }),
    ]);
  }

  function renderFilters() {
    const container = document.getElementById('filters');
    clear(container);
    const rules = state.meta?.rules ?? [];

    const severitySelect = el('select', { id: 'filter-severity' }, [
      el('option', { value: 'ALL', text: 'all severities' }),
      ...['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((severity) =>
        el('option', { value: severity, text: severity }),
      ),
    ]);
    severitySelect.value = state.filters.severity;
    severitySelect.addEventListener('change', () => {
      state.filters.severity = severitySelect.value;
      renderFindings();
    });

    const gateSelect = el('select', { id: 'filter-gate' }, [
      el('option', { value: 'ALL', text: 'all gate actions' }),
      ...['BLOCK', 'WARN', 'PASS'].map((action) => el('option', { value: action, text: action })),
    ]);
    gateSelect.value = state.filters.gate;
    gateSelect.addEventListener('change', () => {
      state.filters.gate = gateSelect.value;
      renderFindings();
    });

    const search = el('input', { type: 'text', id: 'filter-search', placeholder: 'path, title, cwe…', spellcheck: 'false' });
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
      el('div', { class: 'row' }, [
        el('div', {}, [el('label', { for: 'filter-severity', text: 'Severity' }), severitySelect]),
        el('div', {}, [el('label', { for: 'filter-gate', text: 'Gate action' }), gateSelect]),
      ]),
      el('div', {}, [el('label', { for: 'filter-search', text: 'Search' }), search]),
      el('div', {}, [el('label', { text: 'Rules' }), toggles]),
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

  function renderFindings() {
    const list = document.getElementById('findings');
    const count = document.getElementById('findings-count');
    clear(list);

    const findings = visibleFindings();
    count.textContent = `${findings.length} finding${findings.length === 1 ? '' : 's'}`;

    if (findings.length === 0) {
      list.append(el('li', { class: 'finding' }, [el('div', { class: 'muted', text: 'No findings match the filters.' })]));
      return;
    }

    for (const finding of findings) {
      const item = el(
        'li',
        {
          class: finding.id === state.selectedId ? 'finding selected' : 'finding',
          onClick: () => {
            state.selectedId = finding.id;
            state.selectedStep = null;
            renderFindings();
            renderDetail();
          },
        },
        [
          el('div', { class: 'title', text: finding.title }),
          el('div', { class: 'meta' }, [
            badge(finding.severity, finding.severity),
            badge(finding.gateAction, finding.gateAction),
            el('span', { text: finding.cwe }),
            el('span', { text: `${finding.filePath}:${finding.startLine}` }),
          ]),
        ],
      );
      list.append(item);
    }

    if (!findings.some((finding) => finding.id === state.selectedId)) {
      state.selectedId = findings[0].id;
      state.selectedStep = null;
      renderDetail();
    }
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
      ]),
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

    container.append(section('Attack path', renderAttackPath(finding)));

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

    container.append(section('Remediation', el('div', { class: 'remediation', text: finding.remediation })));

    container.append(section('Context budget (why each file was analysed)', renderTrace(state.result.contextTrace)));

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
    setStatus('rendering SARIF (re-running the scan)…', false);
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
    setStatus('rendering PR comment (re-running the scan)…', false);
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

  async function handleScan(event) {
    event.preventDefault();
    const button = document.getElementById('scan-button');
    const rootDir = document.getElementById('root-dir').value.trim();
    const mode = document.getElementById('mode').value;

    button.disabled = true;
    setStatus(`scanning ${rootDir} (${mode})…`, false);

    try {
      const payload = { rootDir, mode };
      const result = await runScan(payload);
      state.result = result;
      state.lastPayload = payload;
      state.selectedId = result.findings[0]?.id ?? null;
      state.selectedStep = null;

      document.getElementById('layout').hidden = false;
      document.getElementById('results-toolbar').hidden = false;
      document.getElementById('download').disabled = false;
      document.getElementById('download-sarif').disabled = false;
      document.getElementById('copy-markdown').disabled = false;
      renderSummary();
      renderFilters();
      renderFindings();
      renderDetail();
      setStatus(
        `scanned ${result.filesRead}/${result.filesTotal} files in ${result.durationMs} ms — ${result.findings.length} finding(s)`,
        false,
      );
    } catch (error) {
      setStatus(`scan failed: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  async function init() {
    document.getElementById('scan-form').addEventListener('submit', handleScan);
    document.getElementById('download').addEventListener('click', downloadJson);
    document.getElementById('download-sarif').addEventListener('click', downloadSarif);
    document.getElementById('copy-markdown').addEventListener('click', copyMarkdown);

    document.getElementById('browse-button').addEventListener('click', openBrowser);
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
      void locateSelection('folder', event.target.files);
    });
    document.getElementById('locate-file-input').addEventListener('change', (event) => {
      void locateSelection('file', event.target.files);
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
      if (event.key === 'Escape' && browse.open) closeBrowser();
    });

    try {
      state.meta = await loadMeta();
      document.getElementById('root-dir').value = state.meta.defaultRoot ?? '';
      renderQuickPicks();
      setStatus('ready — press Scan', false);
    } catch (error) {
      setStatus(`could not reach the engine: ${error.message}`, true);
    }
  }

  init();
})();
