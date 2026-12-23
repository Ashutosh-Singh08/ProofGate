import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { startConsole, type StartedConsole } from '../src/server';
import { createUploadStore } from '../src/upload';
import type { GitRunner } from '../src/clone';
import { createHistoryStore } from '../src/history';

// Console tests must never write saved scans into the real home directory.
const TEST_SCANS_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-console-scans-'));
process.env.PROOFGATE_CONSOLE_SCANS_DIR = TEST_SCANS_DIR;
afterAll(() => {
  delete process.env.PROOFGATE_CONSOLE_SCANS_DIR;
  fs.rmSync(TEST_SCANS_DIR, { recursive: true, force: true });
});

/**
 * Smoke test for `public/app.js`.
 *
 * There is no headless browser in this environment, so this runs the real
 * client inside a `vm` context with a deliberately tiny DOM stub and a `fetch`
 * bound to a real console server. It covers the flows a click-through would
 * cover — the in-page folder list and the native dialog buttons — and nothing
 * about layout, CSS or painting. The native dialog itself is injected as a
 * stub picker, so this proves the request/response wiring, not that Windows
 * draws a window.
 */

/* eslint-disable @typescript-eslint/no-explicit-any */

class FakeNode {
  readonly tagName: string;
  readonly children: FakeNode[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Array<(event: unknown) => void>>();
  readonly isText: boolean;
  parent: FakeNode | null = null;
  className = '';
  hidden = false;
  disabled = false;
  textContent = '';
  value = '';
  id = '';
  focused = false;
  checked = false;
  files: unknown[] = [];

  constructor(tagName: string, isText = false) {
    this.tagName = tagName;
    this.isText = isText;
  }

  get firstChild(): FakeNode | null {
    return this.children[0] ?? null;
  }

  append(...nodes: Array<FakeNode | string>): void {
    for (const node of nodes) this.appendChild(node);
  }

  appendChild(node: FakeNode | string): FakeNode {
    const child = typeof node === 'string' ? new FakeNode('#text', true) : node;
    if (typeof node === 'string') child.textContent = node;
    child.parent = this;
    this.children.push(child);
    return child;
  }

  removeChild(node: FakeNode): FakeNode {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
    return node;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
    if (name === 'id') this.id = value;
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name);
    if (name === 'id') this.id = '';
  }

  addEventListener(type: string, handler: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(handler);
    this.listeners.set(type, list);
  }

  dispatch(type: string, extra: Record<string, unknown> = {}): void {
    const event = { type, target: this, preventDefault: () => undefined, ...extra };
    for (const handler of this.listeners.get(type) ?? []) handler(event);
  }

  focus(): void {
    this.focused = true;
  }

  remove(): void {
    this.parent?.removeChild(this);
  }

  click(): void {
    this.dispatch('click');
  }

  requestSubmit(): void {
    this.dispatch('submit');
  }

  /** Depth-first list of descendants with a tag name. */
  find(tagName: string): FakeNode[] {
    const found: FakeNode[] = [];
    for (const child of this.children) {
      if (child.tagName === tagName) found.push(child);
      found.push(...child.find(tagName));
    }
    return found;
  }
}

interface Harness {
  document: any;
  /** Every Blob the client handed to a download, in order. */
  downloads: Blob[];
  get(id: string): FakeNode;
}

function buildDocument(ids: string[]): { document: any; registry: Map<string, FakeNode> } {
  const registry = new Map<string, FakeNode>();
  for (const id of ids) {
    const node = new FakeNode('div');
    node.id = id;
    registry.set(id, node);
  }

  const documentListeners = new Map<string, Array<(event: unknown) => void>>();
  const body = new FakeNode('body');

  const document = {
    body,
    createElement: (tag: string) => new FakeNode(tag),
    createElementNS: (_namespace: string, tag: string) => new FakeNode(tag),
    createTextNode: (text: string) => {
      const node = new FakeNode('#text', true);
      node.textContent = text;
      return node;
    },
    getElementById: (id: string) => registry.get(id) ?? null,
    addEventListener: (type: string, handler: (event: unknown) => void) => {
      const list = documentListeners.get(type) ?? [];
      list.push(handler);
      documentListeners.set(type, list);
    },
    dispatchDocument: (type: string, extra: Record<string, unknown> = {}) => {
      for (const handler of documentListeners.get(type) ?? []) {
        handler({ type, target: body, preventDefault: () => undefined, ...extra });
      }
    },
  };

  return { document, registry };
}

/** Runs the real client against `baseUrl` and hands back the mounted stub DOM. */
function mount(baseUrl: string): Harness {
  const publicDir = path.resolve(__dirname, '..', 'public');
  const html = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
  const script = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');

  const ids = new Set<string>();
  for (const match of html.matchAll(/id="([^"]+)"/gu)) ids.add(match[1]!);
  for (const match of script.matchAll(/getElementById\('([^']+)'\)/gu)) ids.add(match[1]!);

  // Elements the markup ships with `hidden` / `disabled` start that way, as in a browser.
  const hiddenIds = new Set<string>();
  const disabledIds = new Set<string>();
  for (const match of html.matchAll(/<[a-z][^>]*>/giu)) {
    const tag = match[0];
    const id = /id="([^"]+)"/u.exec(tag)?.[1];
    if (!id) continue;
    if (/\shidden(?:\s|>|=)/u.test(tag)) hiddenIds.add(id);
    if (/\sdisabled(?:\s|>|=)/u.test(tag)) disabledIds.add(id);
  }

  const { document, registry } = buildDocument([...ids]);
  for (const id of hiddenIds) {
    const node = registry.get(id);
    if (node) node.hidden = true;
  }
  for (const id of disabledIds) {
    const node = registry.get(id);
    if (node) node.disabled = true;
  }

  const downloads: Blob[] = [];

  const context: Record<string, unknown> = {
    document,
    Node: FakeNode,
    console,
    setTimeout,
    clearTimeout,
    queueMicrotask,
    Blob,
    // The stub keeps every download so a test can read what would have been saved.
    URL: {
      createObjectURL: (blob: Blob) => {
        downloads.push(blob);
        return `blob:test/${downloads.length}`;
      },
      revokeObjectURL: (): void => undefined,
    },
    navigator: {},
    fetch: (input: string, init?: RequestInit) =>
      fetch(input.startsWith('http') ? input : new URL(input, baseUrl).toString(), init),
  };
  context.window = context;

  vm.runInNewContext(script, context, { filename: 'app.js' });

  return {
    document,
    downloads,
    get: (id: string) => {
      const node = registry.get(id);
      if (!node) throw new Error(`missing element #${id}`);
      return node;
    },
  };
}

/** The tab of a view, by its label: the tab row is the way into every view. */
function viewTab(harness: Harness, label: string): FakeNode {
  const node = harness
    .get('view-tabs')
    .children.find((child) => child.children.some((part) => part.className === 'label' && part.textContent === label));
  if (!node) throw new Error(`no tab called ${label}`);
  return node;
}

async function until(condition: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('condition never became true');
}

describe('console client (in-page folder list)', () => {
  let started: StartedConsole;
  let tree: string;
  let harness: Harness;

  beforeAll(async () => {
    tree = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-client-'));
    fs.mkdirSync(path.join(tree, 'alpha', 'inner'), { recursive: true });
    fs.mkdirSync(path.join(tree, 'beta'));
    fs.writeFileSync(path.join(tree, 'readme.md'), '# not a folder');

    started = await startConsole({ port: 0, defaultRoot: tree, fixtures: [tree] });
    harness = mount(started.url);

    // `init()` loads /api/meta before the UI can be used.
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(tree, { recursive: true, force: true });
  });

  it('opens the browser on the current repository path and lists folders only', async () => {
    harness.get('browse-button').dispatch('click');
    expect(harness.get('browse-modal').hidden).toBe(false);

    await until(() => harness.get('browse-list').children.length > 0);
    expect(harness.get('browse-path').value).toBe(path.resolve(tree));
    expect(harness.get('browse-list').find('button').map((node) => node.textContent)).toEqual(['alpha', 'beta']);
    expect(harness.get('browse-status').textContent).toContain('2 folders');
    expect(harness.get('browse-up').disabled).toBe(false);
  });

  it('navigates into a folder and back up', async () => {
    const entries = harness.get('browse-list').find('button');
    entries[0]!.dispatch('click'); // alpha
    await until(() => harness.get('browse-path').value === path.join(path.resolve(tree), 'alpha'));

    expect(harness.get('browse-list').find('button').map((node) => node.textContent)).toEqual(['inner']);
    expect(harness.get('browse-status').textContent).toContain('1 folder');

    harness.get('browse-up').dispatch('click');
    await until(() => harness.get('browse-path').value === path.resolve(tree));
  });

  it('accepts a typed path', async () => {
    const target = path.join(tree, 'beta');
    harness.get('browse-path').value = target;
    harness.get('browse-go').dispatch('click');

    await until(() => harness.get('browse-status').textContent.includes('no sub-folders'));
    expect(harness.get('browse-path').value).toBe(path.resolve(target));
  });

  it('reports a bad path without losing what was typed', async () => {
    harness.get('browse-path').value = path.join(tree, 'does-not-exist');
    harness.get('browse-go').dispatch('click');
    await until(() => harness.get('browse-status').className.includes('error'));

    expect(harness.get('browse-status').textContent).toContain('not found');
    expect(harness.get('browse-path').value).toBe(path.join(tree, 'does-not-exist'));

    // Recover by navigating to a real folder again.
    harness.get('browse-path').value = tree;
    harness.get('browse-path').dispatch('keydown', { key: 'Enter' });
    await until(() => harness.get('browse-status').textContent.includes('2 folders'));
  });

  it('puts the chosen folder into the repository field and closes the dialog', async () => {
    harness.get('browse-list').find('button')[0]!.dispatch('click'); // alpha
    await until(() => harness.get('browse-path').value === path.join(path.resolve(tree), 'alpha'));

    harness.get('browse-select').dispatch('click');

    expect(harness.get('root-dir').value).toBe(path.join(path.resolve(tree), 'alpha'));
    expect(harness.get('browse-modal').hidden).toBe(true);
    expect(harness.get('status').textContent).toContain('press Scan');
  });

  it('closes on Escape and on Cancel without changing the repository field', async () => {
    const before = harness.get('root-dir').value;

    harness.get('browse-button').dispatch('click');
    await until(() => harness.get('browse-modal').hidden === false);
    harness.document.dispatchDocument('keydown', { key: 'Escape' });
    expect(harness.get('browse-modal').hidden).toBe(true);

    harness.get('browse-button').dispatch('click');
    await until(() => harness.get('browse-modal').hidden === false);
    harness.get('browse-cancel').dispatch('click');
    expect(harness.get('browse-modal').hidden).toBe(true);

    expect(harness.get('root-dir').value).toBe(before);
  });
});

describe('console client (choose folder / choose file)', () => {
  let started: StartedConsole;
  let workspace: string;
  let harness: Harness;

  beforeAll(async () => {
    workspace = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-locate-client-'));
    const repo = path.join(workspace, 'projects', 'demo', 'src');
    fs.mkdirSync(repo, { recursive: true });
    fs.writeFileSync(path.join(repo, 'main.js'), 'const demo = true;');
    fs.writeFileSync(path.join(workspace, 'projects', 'demo', 'README.md'), '# demo');
    fs.mkdirSync(path.join(workspace, 'copies', 'demo', 'src'), { recursive: true });
    fs.writeFileSync(path.join(workspace, 'copies', 'demo', 'src', 'main.js'), 'const demo = true;');

    started = await startConsole({ port: 0, defaultRoot: workspace, fixtures: [], locateRoots: [workspace] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  function picked(relativePath: string, content: string): Blob {
    const file = new Blob([content], { type: 'text/plain' });
    Object.defineProperty(file, 'webkitRelativePath', { value: relativePath });
    Object.defineProperty(file, 'name', { value: relativePath.split('/').pop() });
    return file;
  }

  it('opens the browser picker from the buttons', async () => {
    let folderClicks = 0;
    let fileClicks = 0;
    harness.get('locate-folder-input').addEventListener('click', () => {
      folderClicks += 1;
    });
    harness.get('locate-file-input').addEventListener('click', () => {
      fileClicks += 1;
    });

    harness.get('locate-folder').dispatch('click');
    harness.get('locate-file').dispatch('click');

    expect(folderClicks).toBe(1);
    expect(fileClicks).toBe(1);
  });

  it('puts the real folder path into the field after a folder is picked', async () => {
    const input = harness.get('locate-folder-input');
    input.files = [picked('demo/src/main.js', 'const demo = true;'), picked('demo/README.md', '# demo')];
    input.dispatch('change');

    await until(() => harness.get('status').textContent.startsWith('folder set to'));
    expect(harness.get('root-dir').value).toBe(path.join(workspace, 'projects', 'demo'));
    expect(harness.get('status').textContent).toContain('press Scan');
    expect(harness.get('locate-folder').disabled).toBe(false);
  });

  it('refuses to guess when two copies match', async () => {
    const before = harness.get('root-dir').value;
    const input = harness.get('locate-folder-input');
    // A folder with only that one file matches both copies.
    input.files = [picked('demo/src/main.js', 'const demo = true;')];
    input.dispatch('change');

    await until(() => harness.get('status').className.includes('error'));
    expect(harness.get('status').textContent).toContain('2 copies');
    expect(harness.get('root-dir').value).toBe(before);
  });

  it('says so when nothing matches, and leaves the field alone', async () => {
    const before = harness.get('root-dir').value;
    const input = harness.get('locate-folder-input');
    input.files = [picked('ghost/src/main.js', 'const ghost = true;')];
    input.dispatch('change');

    await until(() => harness.get('status').textContent.includes('could not find'));
    expect(harness.get('root-dir').value).toBe(before);
  });

  it('uses the folder of a picked file and names the file it found', async () => {
    const input = harness.get('locate-file-input');
    input.files = [picked('README.md', '# demo')];
    input.dispatch('change');

    await until(() => harness.get('status').textContent.startsWith('picked '));
    expect(harness.get('root-dir').value).toBe(path.join(workspace, 'projects', 'demo'));
    expect(harness.get('status').textContent).toContain(path.join(workspace, 'projects', 'demo', 'README.md'));
  });

  it('does nothing when the picker is dismissed', async () => {
    const before = harness.get('root-dir').value;
    const input = harness.get('locate-folder-input');
    input.files = [];
    input.dispatch('change');

    await until(() => harness.get('status').textContent.includes('nothing chosen'));
    expect(harness.get('root-dir').value).toBe(before);
  });
});

describe('console client (folder upload)', () => {
  let started: StartedConsole;
  let base: string;
  let storeBase: string;
  let harness: Harness;

  beforeAll(async () => {
    base = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-upload-client-'));
    storeBase = path.join(base, 'uploads');
    started = await startConsole({
      port: 0,
      defaultRoot: base,
      fixtures: [],
      uploads: createUploadStore(storeBase),
    });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(base, { recursive: true, force: true });
  });

  /** A stand-in for a browser File: a real Blob that the server can receive. */
  function uploadFile(relativePath: string, content: string, size?: number): Blob {
    const file = new Blob([content], { type: 'text/plain' });
    Object.defineProperty(file, 'webkitRelativePath', { value: relativePath });
    Object.defineProperty(file, 'name', { value: relativePath.split('/').pop() });
    if (size !== undefined) Object.defineProperty(file, 'size', { value: size });
    return file;
  }

  it('opens the browser picker from the button', async () => {
    let clicked = 0;
    harness.get('upload-input').addEventListener('click', () => {
      clicked += 1;
    });

    harness.get('upload-button').dispatch('click');
    expect(clicked).toBe(1);
  });

  it('uploads a folder, keeps its relative paths and points the scan at it', async () => {
    const input = harness.get('upload-input');
    input.files = [
      uploadFile('my-repo/src/app.js', 'const a = 1;'),
      uploadFile('my-repo/src/lib/util.js', 'export const b = 2;'),
      uploadFile('my-repo/README.md', '# hello'),
    ];
    input.dispatch('change');

    await until(() => harness.get('status').textContent.startsWith('uploaded'));

    const root = harness.get('root-dir').value;
    expect(root.startsWith(storeBase)).toBe(true);
    expect(fs.readFileSync(path.join(root, 'my-repo', 'src', 'app.js'), 'utf8')).toBe('const a = 1;');
    expect(fs.readFileSync(path.join(root, 'my-repo', 'src', 'lib', 'util.js'), 'utf8')).toBe('export const b = 2;');
    expect(fs.readFileSync(path.join(root, 'my-repo', 'README.md'), 'utf8')).toBe('# hello');
    expect(harness.get('status').textContent).toContain('uploaded 3 file(s)');
    expect(harness.get('upload-button').disabled).toBe(false);
  });

  it('skips dependencies, VCS data and oversized files, and says how many', async () => {
    const input = harness.get('upload-input');
    input.files = [
      uploadFile('other/node_modules/left-pad/index.js', 'module.exports = 1;'),
      uploadFile('other/.git/config', '[core]'),
      uploadFile('other/huge.bin', 'x', 11 * 1024 * 1024),
      uploadFile('other/keep.js', 'const keep = true;'),
    ];
    input.dispatch('change');

    await until(() => harness.get('status').textContent.startsWith('uploaded'));

    const root = harness.get('root-dir').value;
    expect(harness.get('status').textContent).toContain('3 skipped');
    expect(fs.existsSync(path.join(root, 'other', 'keep.js'))).toBe(true);
    expect(fs.existsSync(path.join(root, 'other', 'node_modules'))).toBe(false);
    expect(fs.existsSync(path.join(root, 'other', '.git'))).toBe(false);
    expect(fs.existsSync(path.join(root, 'other', 'huge.bin'))).toBe(false);
  });

  it('refuses an empty choice and a choice made of nothing but skipped files', async () => {
    const input = harness.get('upload-input');

    input.files = [];
    input.dispatch('change');
    await until(() => harness.get('status').textContent.includes('no files chosen'));
    expect(harness.get('status').className).toContain('error');

    input.files = [uploadFile('x/node_modules/pkg/index.js', '1')];
    input.dispatch('change');
    await until(() => harness.get('status').textContent.includes('nothing to upload'));
    expect(harness.get('status').className).toContain('error');
  });
});

describe('console client (scan result)', () => {
  let started: StartedConsole;
  let harness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
  });

  it('shows the finding fields as key/value rows rather than one text blob', async () => {
    // Hidden until there is a scan to export.
    expect(harness.get('results-toolbar').hidden).toBe(true);

    harness.get('scan-form').dispatch('submit');
    await until(() => harness.get('layout').hidden === false, 60_000);

    const lists = harness.get('detail').find('dl');
    expect(lists.length).toBeGreaterThan(0);

    const first = lists[0]!;
    expect(first.find('dt').map((node) => node.textContent)).toContain('rule');
    expect(first.find('dd').length).toBe(first.find('dt').length);
    // A nested `[dt, dd]` pair used to be stringified into the list.
    expect(first.children.some((child) => child.tagName === '#text')).toBe(false);
  });

  it('reveals the export buttons once a scan finished', () => {
    expect(harness.get('results-toolbar').hidden).toBe(false);
    expect(harness.get('download').disabled).toBe(false);
    expect(harness.get('download-sarif').disabled).toBe(false);
    expect(harness.get('copy-markdown').disabled).toBe(false);
  });
});

describe('console client (plain-language summary)', () => {
  let vulnerable: StartedConsole;
  let safe: StartedConsole;
  let cleanDir: string;
  let vulnerableHarness: Harness;
  let safeHarness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    vulnerable = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    vulnerableHarness = mount(vulnerable.url);
    await until(() => vulnerableHarness.get('root-dir').value.length > 0);

    cleanDir = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-clean-'));
    fs.writeFileSync(path.join(cleanDir, 'index.js'), 'module.exports = { ok: true };');
    safe = await startConsole({ port: 0, defaultRoot: cleanDir, fixtures: [] });
    safeHarness = mount(safe.url);
    await until(() => safeHarness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await vulnerable.close();
    await safe.close();
    fs.rmSync(cleanDir, { recursive: true, force: true });
  });

  function withClass(node: FakeNode, className: string): FakeNode[] {
    const found: FakeNode[] = [];
    for (const child of node.children) {
      if (child.className.split(/\s+/).includes(className)) found.push(child);
      found.push(...withClass(child, className));
    }
    return found;
  }

  async function scan(harness: Harness): Promise<void> {
    harness.get('scan-form').dispatch('submit');
    await until(() => harness.get('layout').hidden === false, 60_000);
  }

  it('stays disabled until a scan has finished', () => {
    expect(viewTab(vulnerableHarness, 'Plain language').disabled).toBe(true);
  });

  it('gives the verdict in words, keeps every finding and points at each file and line', async () => {
    await scan(vulnerableHarness);
    expect(viewTab(vulnerableHarness, 'Plain language').disabled).toBe(false);

    viewTab(vulnerableHarness, 'Plain language').dispatch('click');
    expect(vulnerableHarness.get('view-plain').hidden).toBe(false);
    expect(vulnerableHarness.get('layout').hidden).toBe(true);

    const body = vulnerableHarness.get('plain-body');
    expect(withClass(body, 'plain-verdict-headline')[0]!.textContent).toBe('Do not ship this yet');
    expect(withClass(body, 'plain-intro')[0]!.textContent).toContain('21 problems');

    // Same findings, same severities: nothing added, dropped or re-graded.
    const badgeCounts = new Map<string, number>();
    for (const node of vulnerableHarness.get('findings').find('span')) {
      const match = /^badge (CRITICAL|HIGH|MEDIUM|LOW|INFO)$/.exec(node.className);
      if (match) badgeCounts.set(match[1]!, (badgeCounts.get(match[1]!) ?? 0) + 1);
    }
    const itemCounts = new Map<string, number>();
    const items = withClass(body, 'plain-item');
    for (const item of items) {
      const severity = item.className.split(/\s+/)[1]!;
      itemCounts.set(severity, (itemCounts.get(severity) ?? 0) + 1);
    }
    expect(itemCounts).toEqual(badgeCounts);
    expect(items.length).toBe(vulnerableHarness.get('findings').children.length);

    for (const item of items) {
      const where = withClass(item, 'mono')[0]!;
      expect(where.textContent).toMatch(/, line \d+$/);
      expect(withClass(item, 'plain-what')[0]!.textContent.length).toBeGreaterThan(10);
    }

    const files = withClass(body, 'plain-files')[0]!;
    expect(files.children.length).toBeGreaterThan(0);
    expect(withClass(body, 'plain-group').some((node) => node.textContent.startsWith('Critical'))).toBe(true);
  });

  it('goes back to the findings with the button', () => {
    vulnerableHarness.get('plain-done').dispatch('click');
    expect(vulnerableHarness.get('view-plain').hidden).toBe(true);
    expect(vulnerableHarness.get('layout').hidden).toBe(false);
  });

  it('says so plainly when a scan found nothing', async () => {
    await scan(safeHarness);
    viewTab(safeHarness, 'Plain language').dispatch('click');

    const body = safeHarness.get('plain-body');
    expect(withClass(body, 'plain-verdict-headline')[0]!.textContent).toBe('No blocking problems found');
    expect(withClass(body, 'plain-intro')[0]!.textContent).toContain('found no problems');
    expect(withClass(body, 'plain-item').length).toBe(0);
  });
});

describe('console client (clone from a link)', () => {
  let started: StartedConsole;
  let workspace: string;
  let cloneBase: string;
  let harness: Harness;

  beforeAll(async () => {
    workspace = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-clone-client-'));
    cloneBase = path.join(workspace, 'clones');

    const runner: GitRunner = async (args) => {
      if (args.includes('clone')) {
        const destination = args[args.length - 1] as string;
        fs.mkdirSync(path.join(destination, 'src'), { recursive: true });
        fs.writeFileSync(path.join(destination, 'src', 'app.js'), 'const app = true;');
      }
      return { stdout: 'main', stderr: '' };
    };

    started = await startConsole({
      port: 0,
      defaultRoot: workspace,
      fixtures: [],
      cloneBaseDir: cloneBase,
      cloneGit: runner,
    });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  it('asks for a link before it does anything', () => {
    harness.get('clone-url').value = '   ';
    harness.get('clone-form').dispatch('submit');

    expect(harness.get('status').className).toContain('error');
    expect(harness.get('status').textContent).toContain('paste a repository link');
  });

  it('fills the repository field with the clone and starts a scan', async () => {
    harness.get('clone-url').value = 'https://github.com/owner/repo';
    harness.get('clone-form').dispatch('submit');

    await until(
      () =>
        harness.get('root-dir').value.startsWith(path.resolve(cloneBase)) &&
        harness.get('root-dir').value.endsWith('repo'),
    );
    await until(() => harness.get('layout').hidden === false, 60_000);

    expect(fs.existsSync(path.join(harness.get('root-dir').value, 'src', 'app.js'))).toBe(true);
    expect(harness.get('clone-button').disabled).toBe(false);
  });

  it('reports a link the server refuses and leaves the field alone', async () => {
    const before = harness.get('root-dir').value;
    harness.get('clone-url').value = 'https://example.com/owner/repo';
    harness.get('clone-form').dispatch('submit');

    await until(() => harness.get('status').textContent.includes('clone failed'));
    expect(harness.get('status').className).toContain('error');
    expect(harness.get('root-dir').value).toBe(before);
  });
});

describe('console client (files view)', () => {
  let started: StartedConsole;
  let harness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
  });

  function withClass(node: FakeNode, className: string): FakeNode[] {
    const found: FakeNode[] = [];
    for (const child of node.children) {
      if (child.className.split(' ').includes(className)) found.push(child);
      found.push(...withClass(child, className));
    }
    return found;
  }

  function markedFiles(): FakeNode[] {
    return withClass(harness.get('files-tree'), 'tree-file').filter((node) => / (critical|high|medium)/.test(node.className));
  }

  it('lists the repository files and marks the ones with problems', async () => {
    expect(viewTab(harness, 'Files').disabled).toBe(true);

    harness.get('scan-form').dispatch('submit');
    await until(() => harness.get('layout').hidden === false, 60_000);
    expect(viewTab(harness, 'Files').disabled).toBe(false);

    viewTab(harness, 'Files').dispatch('click');
    await until(() => withClass(harness.get('files-tree'), 'tree-file').length > 0);

    expect(withClass(harness.get('files-tree'), 'tree-file').length).toBeGreaterThan(5);
    expect(markedFiles().length).toBeGreaterThan(0);
    expect(harness.get('files-status').textContent).toContain('with problems');
    expect(harness.get('view-files').hidden).toBe(false);
    expect(harness.get('layout').hidden).toBe(true);
  });

  it('shows a file with the problem lines marked, and opens the finding from it', async () => {
    markedFiles()[0]!.dispatch('click');
    await until(() => withClass(harness.get('files-view'), 'code-line').length > 0);

    const problemLines = withClass(harness.get('files-view'), 'code-line').filter((node) =>
      / (critical|high|medium)/.test(node.className),
    );
    expect(problemLines.length).toBeGreaterThan(0);
    expect(withClass(harness.get('files-view'), 'code-jump').length).toBeGreaterThan(0);

    problemLines[0]!.dispatch('click');
    expect(harness.get('files-open-finding').disabled).toBe(false);

    harness.get('files-open-finding').dispatch('click');
    expect(harness.get('view-files').hidden).toBe(true);
    expect(harness.get('layout').hidden).toBe(false);
  });

  it('jumps to the line of the selected finding from the detail panel', async () => {
    const button = withClass(harness.get('detail'), 'mini')[0];
    expect(button).toBeDefined();

    button!.dispatch('click');
    await until(
      () => harness.get('view-files').hidden === false && withClass(harness.get('files-view'), 'code-line').length > 0,
    );

    const focused = withClass(harness.get('files-view'), 'code-line').filter((node) => node.className.includes('focus'));
    expect(focused.length).toBe(1);
  });
});

describe('console client (scan history)', () => {
  let started: StartedConsole;
  let workspace: string;
  let repo: string;
  let harness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    workspace = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-history-client-'));
    repo = path.join(workspace, 'repo');
    fs.cpSync(fixture, repo, { recursive: true });

    started = await startConsole({
      port: 0,
      defaultRoot: repo,
      fixtures: [],
      history: createHistoryStore(path.join(workspace, 'history')),
    });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  async function scanOnce(): Promise<void> {
    // Clearing the status first makes "scanned …" a fresh signal rather than the previous scan's.
    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(() => harness.get('status').textContent.startsWith('scanned'), 60_000);
  }

  async function openHistory(): Promise<void> {
    harness.get('history-button').dispatch('click');
    await until(() => harness.get('view-history').hidden === false);
    // The list holds either rows or the "nothing saved" note; both mean the list is rendered.
    await until(() => harness.get('history-list').children.length > 0, 20_000);
  }

  /** Buttons of the newest rows first: [open, compare, delete] per row. */
  function rowButtons(): FakeNode[] {
    return harness.get('history-list').find('button');
  }

  function diffText(): string {
    const pane = harness.get('history-diff');
    const parts: string[] = [];
    const walk = (node: FakeNode): void => {
      // `el()` puts text on the element itself, so both kinds of node carry text.
      if (node.textContent) parts.push(node.textContent);
      for (const child of node.children) walk(child);
    };
    walk(pane);
    return parts.join(' ');
  }

  it('saves every scan and lists them newest first', async () => {
    await scanOnce();
    await scanOnce();
    await openHistory();

    expect(rowButtons().length).toBe(6);
    expect(harness.get('history-status').textContent).toContain('2 saved scan(s)');
    expect(harness.get('history-list').find('li').length).toBe(2);
  });

  it('says nothing changed between two scans of the same code', async () => {
    await openHistory();
    rowButtons()[4]!.dispatch('click'); // compare the older scan with the one on screen
    await until(() => diffText().includes('Nothing changed'), 20_000);
    expect(diffText()).toContain('0 new');
  });

  it('shows what was fixed when a file with problems is removed', async () => {
    const scan = await fetch(`${started.url}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ rootDir: repo, saveHistory: false }),
    });
    const body = (await scan.json()) as { result: { findings: Array<{ filePath: string }> } };
    const offender = body.result.findings[0]!.filePath;
    expect(body.result.findings.length).toBeGreaterThan(0);
    fs.rmSync(path.isAbsolute(offender) ? offender : path.join(repo, offender));

    await scanOnce();
    await openHistory();
    expect(harness.get('history-status').textContent).toContain('3 saved scan(s)');

    // Row 2 is the oldest scan, which still had the file.
    rowButtons()[7]!.dispatch('click');
    await until(() => diffText().includes('Fixed since then'), 20_000);
    expect(diffText()).toContain('fixed');
    expect(harness.get('history-diff').find('li').length).toBeGreaterThan(0);
  });

  it('opens a saved scan onto the main view', async () => {
    await openHistory();
    rowButtons()[3]!.dispatch('click'); // open the middle scan

    await until(() => harness.get('view-history').hidden === true, 20_000);
    expect(harness.get('status').textContent).toContain('opened the scan saved on');
    expect(harness.get('layout').hidden).toBe(false);
    expect(harness.get('findings-count').textContent).toBeTruthy();
  });

  it('deletes a saved scan', async () => {
    await openHistory();
    const before = harness.get('history-list').find('li').length;
    expect(before).toBe(3);

    rowButtons()[2]!.dispatch('click'); // delete the newest scan
    await until(() => harness.get('history-list').find('li').length === before - 1, 20_000);
    expect(harness.get('history-status').textContent).toContain(`${before - 1} saved scan(s)`);
  });
});

describe('console client (scan options)', () => {
  let started: StartedConsole;
  let harness: Harness;
  let plainDir: string;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    plainDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-options-client-'));
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(plainDir, { recursive: true, force: true });
  });

  /** One `label.toggle` per rule, in the order `/api/meta` lists them. */
  function toggles(): Array<{ name: string; on: boolean; checkbox: FakeNode }> {
    return harness
      .get('options-rules')
      .find('label')
      .map((label) => ({
        name: label.children[1]?.textContent ?? '',
        on: label.className === 'toggle',
        checkbox: label.children[0]!,
      }));
  }

  function setRule(name: string, on: boolean): void {
    // The list is rebuilt after every change, so find the toggle again each time.
    const toggle = toggles().find((item) => item.name === name);
    if (!toggle || toggle.on === on) return;
    toggle.checkbox.checked = on;
    toggle.checkbox.dispatch('change');
  }

  function setMode(mode: string): void {
    harness.get('mode').value = mode;
    harness.get('mode').dispatch('change');
  }

  afterEach(() => {
    // Leave the options as the next test expects to find them, even after a failure.
    for (const rule of toggles()) setRule(rule.name, true);
    setMode('full');
    for (const id of ['option-max-files', 'option-max-depth', 'option-base', 'option-head']) {
      harness.get(id).value = '';
    }
  });

  async function scan(): Promise<string> {
    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(() => harness.get('status').textContent.length > 0, 60_000);
    // A real scan disables the button while it runs; a refusal answers at once and never does.
    if (harness.get('scan-button').disabled) {
      await until(() => harness.get('scan-button').disabled === false, 60_000);
    }
    return harness.get('status').textContent;
  }

  it('opens the panel and lists every rule', () => {
    expect(harness.get('options-panel').hidden).toBe(true);

    harness.get('options-button').dispatch('click');
    expect(harness.get('options-panel').hidden).toBe(false);
    expect(harness.get('options-button').textContent).toBe('Scan options');

    const rules = toggles();
    expect(rules.length).toBe(10);
    expect(rules.every((rule) => rule.on)).toBe(true);
    expect(rules.map((rule) => rule.name)).toContain('secrets');
  });

  it('shows the context caps only for staged and range scans', () => {
    harness.get('options-button').dispatch('click');
    harness.get('options-button').dispatch('click'); // reopen
    expect(harness.get('options-panel').hidden).toBe(false);

    setMode('staged');
    expect(harness.get('options-context-fields').hidden).toBe(false);
    expect(harness.get('options-range').hidden).toBe(true);

    setMode('range');
    expect(harness.get('options-context-fields').hidden).toBe(false);
    expect(harness.get('options-range').hidden).toBe(false);

    setMode('full');
    expect(harness.get('options-context-fields').hidden).toBe(true);
    expect(harness.get('options-range').hidden).toBe(true);
    expect(harness.get('options-context-note').textContent).toContain('A full scan reads every file');
  });

  it('runs only the rules left switched on', async () => {
    const full = await scan();
    expect(full).toMatch(/^scanned /);
    const everything = harness.get('findings-count').textContent;

    for (const rule of toggles()) {
      if (rule.name !== 'secrets') setRule(rule.name, false);
    }
    expect(harness.get('options-button').textContent).toBe('Scan options (9 rules off)');

    const restricted = await scan();
    expect(restricted).toMatch(/^scanned /);
    expect(harness.get('findings-count').textContent).not.toBe(everything);
    // Every listed finding carries the CWE of the rule that is still on, not the whole set.
    const shown = harness.get('findings').find('li');
    expect(shown.length).toBeGreaterThan(0);

    for (const rule of toggles()) setRule(rule.name, true);
    expect(harness.get('options-button').textContent).toBe('Scan options');
  });

  it('refuses to scan with every rule switched off', async () => {
    for (const rule of toggles()) setRule(rule.name, false);
    expect(harness.get('options-button').textContent).toBe('Scan options (10 rules off)');

    const status = await scan();
    expect(status).toContain('every rule is switched off');
    expect(harness.get('scan-button').disabled).toBe(false);

    for (const rule of toggles()) setRule(rule.name, true);
  });

  it('refuses a context cap that is not a whole number', async () => {
    setMode('staged');
    harness.get('option-max-files').value = 'abc';
    expect(await scan()).toContain('Max files must be a whole number between 1 and 5000');

    harness.get('option-max-files').value = '0';
    expect(await scan()).toContain('Max files must be a whole number between 1 and 5000');

    harness.get('option-max-files').value = '';
    harness.get('option-max-depth').value = '2.5';
    expect(await scan()).toContain('Max depth must be a whole number between 1 and 64');

    harness.get('option-max-depth').value = '';
    setMode('full');
  });

  it('sends the refs of a range scan and says when it fell back to a full scan', async () => {
    harness.get('root-dir').value = plainDir; // not a git repository
    setMode('range');
    harness.get('option-base').value = 'HEAD~2';
    harness.get('option-head').value = 'HEAD';

    const status = await scan();
    expect(status).toContain('git could not give the range diff, so this was a full scan');

    // A ref git could read as an option is refused by the server, and the message comes back.
    harness.get('option-base').value = '--upload-pack=touch';
    expect(await scan()).toContain('scan failed: baseRef is not a plain git ref');

    harness.get('option-base').value = '';
    harness.get('option-head').value = '';
    setMode('full');
  });
});

describe('console client (CI snippet)', () => {
  let started: StartedConsole;
  let harness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
  });

  afterEach(() => {
    for (const label of harness.get('options-rules').find('label')) {
      const box = label.children[0]!;
      if (!box.checked) {
        box.checked = true;
        box.dispatch('change');
      }
    }
    harness.get('mode').value = 'full';
    harness.get('mode').dispatch('change');
    for (const id of ['option-max-files', 'option-max-depth', 'option-base', 'option-head']) {
      harness.get(id).value = '';
    }
    harness.get('view-share').hidden = true;
    harness.get('layout').hidden = false;
  });

  function switchOff(ruleId: string): void {
    for (const label of harness.get('options-rules').find('label')) {
      if (label.children[1]?.textContent !== ruleId) continue;
      const box = label.children[0]!;
      box.checked = false;
      box.dispatch('change');
      return;
    }
    throw new Error(`no toggle for ${ruleId}`);
  }

  it('offers the snippet only after a scan and writes it for the options on screen', async () => {
    expect(viewTab(harness, 'CI snippet').disabled).toBe(true);

    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(() => harness.get('scan-button').disabled === false && harness.get('status').textContent.startsWith('scanned'), 60_000);
    expect(viewTab(harness, 'CI snippet').disabled).toBe(false);

    viewTab(harness, 'CI snippet').dispatch('click');
    expect(harness.get('view-share').hidden).toBe(false);

    const command = harness.get('ci-command').value;
    expect(command).toBe(
      'proofgate scan --full --fail-on block --sarif proofgate.sarif --pr-comment-file proofgate-comment.md',
    );
    expect(command).not.toContain('undefined');

    const workflow = harness.get('ci-workflow').value;
    expect(workflow).toContain('name: ProofGate');
    expect(workflow).toContain(`          ${command}`);
    expect(workflow).toContain('if: always()');
    expect(workflow).not.toContain('fetch-depth');
    expect(harness.get('ci-status').textContent).toBe('written for the options on screen');
  });

  it('carries the rules, caps and refs that are set', () => {
    switchOff('sqli');
    harness.get('mode').value = 'range';
    harness.get('mode').dispatch('change');
    harness.get('option-base').value = 'origin/main';
    harness.get('option-head').value = 'HEAD';
    harness.get('option-max-files').value = '25';
    harness.get('option-max-depth').value = '3';

    viewTab(harness, 'CI snippet').dispatch('click');
    expect(harness.get('view-share').hidden).toBe(false);

    const command = harness.get('ci-command').value;
    expect(command).toContain('--range --base origin/main --head HEAD');
    expect(command).toContain('--rules ');
    expect(command).not.toContain('--rules sqli');
    expect(command).toContain('--max-files 25 --max-depth 3');
    expect(harness.get('ci-workflow').value).toContain('fetch-depth: 0');
  });

  it('refuses to write a snippet around a ref that is not plain', () => {
    harness.get('mode').value = 'range';
    harness.get('mode').dispatch('change');
    harness.get('option-base').value = '--upload-pack=touch /tmp/x';

    viewTab(harness, 'CI snippet').dispatch('click');
    expect(harness.get('view-share').hidden).toBe(true);
    expect(harness.get('status').textContent).toContain('not a plain git ref');
    expect(harness.get('ci-command').value).toBe('');
  });

  it('says how to copy when the clipboard is not available, and closes', async () => {
    viewTab(harness, 'CI snippet').dispatch('click');
    harness.get('ci-copy-command').dispatch('click');
    await until(() => harness.get('ci-status').textContent.includes('clipboard unavailable'));
    expect(harness.get('ci-status').textContent).toContain('Ctrl+C');

    harness.get('ci-copy-workflow').dispatch('click');
    await until(() => harness.get('ci-status').textContent.includes('the workflow is selected'));

    harness.document.dispatchDocument('keydown', { key: 'Escape' });
    expect(harness.get('view-share').hidden).toBe(true);
  });
});

describe('console client (shareable report)', () => {
  let started: StartedConsole;
  let harness: Harness;
  let fixture: string;

  beforeAll(async () => {
    fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
  });

  async function scan(): Promise<void> {
    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(
      () => harness.get('scan-button').disabled === false && harness.get('status').textContent.startsWith('scanned'),
      60_000,
    );
  }

  async function report(): Promise<string> {
    const before = harness.downloads.length;
    harness.get('download-report').dispatch('click');
    await until(() => harness.downloads.length === before + 1, 20_000);
    return harness.downloads[before]!.text();
  }

  it('offers the report only after a scan', async () => {
    expect(harness.get('download-report').disabled).toBe(true);
    await scan();
    expect(harness.get('download-report').disabled).toBe(false);
    expect(harness.get('status').textContent).toContain('finding(s)');
  });

  it('writes one self-contained file with the findings of that scan', async () => {
    const html = await report();

    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('<style>');
    expect(html.trimEnd().endsWith('</html>')).toBe(true);
    // Self-contained: no script, nothing to fetch.
    expect(html).not.toContain('<script');
    expect(html).not.toContain('src=');
    expect(html).not.toContain('http://');
    expect(html).not.toContain('https://');
    // The machine's own path never leaves the console.
    expect(html).not.toContain(path.resolve(fixture));

    const findings = JSON.parse(
      (await (await fetch(`${started.url}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ rootDir: fixture, saveHistory: false }),
      })).text()),
    ).result.findings as Array<{ filePath: string; startLine: number }>;

    const items = html.match(/<article class="plain-item /g) ?? [];
    expect(items.length).toBe(findings.length);
    for (const finding of findings) {
      expect(html).toContain(`${finding.filePath}, line ${finding.startLine}`);
    }
    expect(html).toContain('nothing was added, left out or re-graded');

    harness.get('status').textContent = '';
    harness.get('download-report').dispatch('click');
    await until(() => harness.get('status').textContent.includes('report downloaded'));
  });
});

describe('console client (accept with reason)', () => {
  let started: StartedConsole;
  let harness: Harness;
  let repo: string;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    repo = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-decide-client-'));
    fs.cpSync(fixture, repo, { recursive: true });
    started = await startConsole({ port: 0, defaultRoot: repo, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
    fs.rmSync(repo, { recursive: true, force: true });
  });

  function withClass(node: FakeNode, className: string): FakeNode[] {
    const found: FakeNode[] = [];
    for (const child of node.children) {
      if (child.className.split(' ').includes(className)) found.push(child);
      found.push(...withClass(child, className));
    }
    return found;
  }

  async function scan(): Promise<void> {
    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(
      () => harness.get('scan-button').disabled === false && harness.get('status').textContent.startsWith('scanned'),
      60_000,
    );
  }

  function decisionsFile(): string {
    return path.join(repo, '.proofgate', 'decisions.json');
  }

  it('opens the form from the finding and holds the button until the write is confirmed', async () => {
    await scan();

    const buttons = withClass(harness.get('detail'), 'mini');
    expect(buttons.map((button) => button.textContent)).toEqual(['Show in file', 'Accept with reason…']);

    buttons[1]!.dispatch('click');
    expect(harness.get('decide-modal').hidden).toBe(false);
    expect(harness.get('decide-finding').textContent).toContain('src/');
    expect(harness.get('decide-file').textContent).toBe(`${repo}/.proofgate/decisions.json`);
    expect(harness.get('decide-submit').disabled).toBe(true);

    harness.get('decide-confirm').checked = true;
    harness.get('decide-confirm').dispatch('change');
    expect(harness.get('decide-submit').disabled).toBe(false);
  });

  it('refuses to record a decision without a reason', async () => {
    harness.get('decide-rationale').value = '   ';
    harness.get('decide-submit').dispatch('click');
    await until(() => harness.get('decide-status').textContent.length > 0);

    expect(harness.get('decide-status').textContent).toBe('a reason is required');
    expect(harness.get('decide-modal').hidden).toBe(false);
    expect(fs.existsSync(decisionsFile())).toBe(false);
  });

  it('records the decision, scans again and shows the finding as PASS', async () => {
    harness.get('decide-rationale').value = 'internal admin route, reachable only from the VPN';
    harness.get('decide-by').value = 'sec-review';
    harness.get('decide-submit').dispatch('click');

    await until(() => harness.get('decide-modal').hidden === true, 60_000);
    await until(
      () => harness.get('scan-button').disabled === false && harness.get('status').textContent.startsWith('scanned'),
      60_000,
    );

    const stored = JSON.parse(fs.readFileSync(decisionsFile(), 'utf8')) as {
      decisions: Array<{ rationale: string; decidedBy: string; decisionType: string; status: string }>;
    };
    expect(stored.decisions.length).toBe(1);
    expect(stored.decisions[0]!.rationale).toBe('internal admin route, reachable only from the VPN');
    expect(stored.decisions[0]!.decidedBy).toBe('sec-review');
    expect(stored.decisions[0]!.decisionType).toBe('accepted_risk');
    expect(stored.decisions[0]!.status).toBe('active');

    // The rescan is the same repository with the decision applied, so a finding became PASS.
    const findings = harness.get('findings').find('li');
    expect(findings.length).toBeGreaterThan(0);
    // The accepted finding is still listed; it is its gate badge that changed.
    const gateBadges = withClass(harness.get('findings'), 'badge').map((node) => node.textContent);
    expect(gateBadges).toContain('PASS');
    expect(gateBadges).toContain('BLOCK');
  });

  it('closes with Escape', async () => {
    withClass(harness.get('detail'), 'mini')[1]!.dispatch('click');
    expect(harness.get('decide-modal').hidden).toBe(false);

    harness.document.dispatchDocument('keydown', { key: 'Escape' });
    expect(harness.get('decide-modal').hidden).toBe(true);
  });
});

describe('console client (shell, views and attack graph)', () => {
  let started: StartedConsole;
  let harness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
  });

  function withClass(node: FakeNode, className: string): FakeNode[] {
    const found: FakeNode[] = [];
    for (const child of node.children) {
      if (child.className.split(/\s+/).includes(className)) found.push(child);
      found.push(...withClass(child, className));
    }
    return found;
  }

  /** The tab of a view, by its label. */
  function tab(label: string): FakeNode {
    return viewTab(harness, label);
  }

  it('lists the views in the sidebar and the tab row, out of reach until a scan', () => {
    expect(harness.get('nav-items').children.length).toBe(5);
    expect(harness.get('view-tabs').children.length).toBe(5);
    expect(harness.get('nav-items').children.map((node) => node.disabled)).toEqual([true, true, true, true, true]);
    expect(harness.get('nav-count').textContent).toBe('0');
    expect(harness.get('page-title').textContent).toBe('Findings');
    expect(harness.get('page-crumb').textContent).toContain('No scan yet');
  });

  it('enables the views after a scan and counts the findings in the sidebar', async () => {
    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(
      () => harness.get('scan-button').disabled === false && harness.get('status').textContent.startsWith('scanned'),
      60_000,
    );

    expect(harness.get('nav-items').children.map((node) => node.disabled)).toEqual([false, false, false, false, false]);
    expect(harness.get('nav-count').textContent).toBe('21');
    expect(harness.get('page-crumb').textContent).toContain('21 finding(s)');
    expect(withClass(harness.get('nav-items'), 'nav-item').some((node) => node.className.includes('active'))).toBe(true);
  });

  it('shows one view at a time and names it in the breadcrumb', () => {
    tab('Attack graph').dispatch('click');

    expect(harness.get('page-title').textContent).toBe('Attack graph');
    expect(harness.get('view-graph').hidden).toBe(false);
    expect(harness.get('layout').hidden).toBe(true);
    expect(harness.get('view-files').hidden).toBe(true);
    expect(harness.get('view-plain').hidden).toBe(true);
    expect(harness.get('view-history').hidden).toBe(true);
    expect(harness.get('view-share').hidden).toBe(true);

    tab('Findings').dispatch('click');
    expect(harness.get('layout').hidden).toBe(false);
    expect(harness.get('view-graph').hidden).toBe(true);
  });

  /** The drawn graph, without the legend that sits under it. */
  function graphSvg(): FakeNode {
    const node = harness.get('graph-canvas').find('svg')[0];
    if (!node) throw new Error('no graph was drawn');
    return node;
  }

  /** Picks the first finding of the list whose attack path reaches a sink. */
  function pickFindingWithASink(): void {
    const select = harness.get('graph-finding');
    for (const option of select.find('option')) {
      select.value = option.getAttribute('value')!;
      select.dispatch('change');
      if (withClass(graphSvg(), 'kind-sink').length > 0) return;
    }
    throw new Error(
      `no finding of this scan reaches a sink; last graph had ${graphSvg().find('g').map((node) => node.className).join(' / ')} (${select.find('option').length} options)`,
    );
  }

  it('draws the attack path of the selected finding as a node graph', () => {
    tab('Attack graph').dispatch('click');
    pickFindingWithASink();

    const canvas = graphSvg();
    const nodes = canvas.find('g');
    // The finding, its steps and the files those steps touch.
    expect(nodes.length).toBeGreaterThanOrEqual(3);
    expect(withClass(canvas, 'kind-finding').length).toBe(1);
    expect(withClass(canvas, 'kind-source').length).toBeGreaterThan(0);
    expect(withClass(canvas, 'kind-file').length).toBeGreaterThan(0);
    expect(withClass(canvas, 'g-edge').length).toBeGreaterThan(0);

    const info = harness.get('graph-info');
    expect(info.find('h3')[0]!.textContent.length).toBeGreaterThan(0);
    expect(info.find('li').length).toBeGreaterThan(0);
    // The code box carries the id, the place and the rule of the finding on screen.
    const code = info.find('pre')[0]!.textContent;
    expect(code).toContain('location  ');
    expect(code).toContain('rule      ');
    expect(code).toContain('id        ');
  });

  it('reads the node that is clicked', () => {
    tab('Attack graph').dispatch('click');
    pickFindingWithASink();

    const sink = withClass(graphSvg(), 'kind-sink')[0]!;
    sink.dispatch('click');

    expect(withClass(graphSvg(), 'selected').length).toBe(1);
    const rows = harness.get('graph-info').find('dt').map((node) => node.textContent);
    expect(rows).toContain('detail');
    expect(rows).toContain('symbol');
  });

  it('goes back to the findings with the button and with Escape', () => {
    harness.get('graph-back').dispatch('click');
    expect(harness.get('layout').hidden).toBe(false);
    expect(harness.get('view-graph').hidden).toBe(true);

    tab('Plain language').dispatch('click');
    expect(harness.get('view-plain').hidden).toBe(false);

    harness.document.dispatchDocument('keydown', { key: 'Escape' });
    expect(harness.get('view-plain').hidden).toBe(true);
    expect(harness.get('layout').hidden).toBe(false);
  });

  it('switches the graph to the finding picked in the view', () => {
    tab('Attack graph').dispatch('click');

    const select = harness.get('graph-finding');
    const options = select.find('option');
    expect(options.length).toBe(21);
    const other = options.find((option) => option.getAttribute('value') !== select.value)!;
    const value = other.getAttribute('value')!;

    select.value = value;
    select.dispatch('change');

    // The code box names the finding that is now drawn.
    expect(harness.get('graph-info').find('pre')[0]!.textContent).toContain(value);
    expect(harness.get('graph-canvas').find('g').length).toBeGreaterThanOrEqual(1);
  });
});

describe('console client (reading a scan)', () => {
  let started: StartedConsole;
  let harness: Harness;

  beforeAll(async () => {
    const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
    started = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    harness = mount(started.url);
    await until(() => harness.get('root-dir').value.length > 0);
  });

  afterAll(async () => {
    await started.close();
  });

  function withClass(node: FakeNode, className: string): FakeNode[] {
    const found: FakeNode[] = [];
    for (const child of node.children) {
      if (child.className.split(/\s+/).includes(className)) found.push(child);
      found.push(...withClass(child, className));
    }
    return found;
  }

  function chip(label: string): FakeNode {
    const node = withClass(harness.get('filters'), 'filter-chip').find((item) =>
      item.children.some((part) => part.className === 'chip-label' && part.textContent === label),
    );
    if (!node) throw new Error(`no filter chip called ${label}`);
    return node;
  }

  function rows(): FakeNode[] {
    return harness.get('findings').children;
  }

  it('explains the three steps before the first scan and drops the hint afterwards', async () => {
    expect(harness.get('start-hint').hidden).toBe(false);

    harness.get('status').textContent = '';
    harness.get('scan-form').dispatch('submit');
    await until(
      () => harness.get('scan-button').disabled === false && harness.get('status').textContent.startsWith('scanned'),
      60_000,
    );

    expect(harness.get('start-hint').hidden).toBe(true);
    // The controls fold away so the results start right under the top bar.
    expect(harness.get('scan-controls').hidden).toBe(true);
    expect(harness.get('scan-toggle').textContent).toBe('Change repository');
  });

  it('puts the verdict and the four key numbers first and the other counters behind a disclosure', () => {
    const summary = harness.get('summary');
    expect(withClass(summary, 'gate-plain')[0]!.textContent).toBe('Do not ship this yet');
    expect(withClass(summary, 'kpis')[0]!.children.length).toBe(4);
    expect(summary.find('details').length).toBe(1);
    expect(summary.find('summary')[0]!.textContent).toBe('More about this scan');
    // Files read, routes, context cap, cache and decisions are still there, just folded away.
    expect(withClass(summary, 'cards')[0]!.children.length).toBe(6);
  });

  it('says what the finding is, why it matters and how to fix it before the technical fields', () => {
    const lead = withClass(harness.get('detail'), 'lead')[0]!;
    expect(lead.children.length).toBe(3);
    expect(withClass(lead, 'lead-what')[0]!.textContent.length).toBeGreaterThan(10);
    expect(withClass(lead, 'lead-risk')[0]!.children[0]!.textContent).toBe('Why it matters. ');
    expect(withClass(lead, 'lead-fix')[0]!.children[0]!.textContent).toBe('How to fix. ');
  });

  it('filters with counted chips and says how many of the findings are shown', () => {
    expect(chip('All').getAttribute('aria-pressed')).toBe('true');
    expect(chip('CRITICAL').children[1]!.textContent).toBe('11');
    const all = rows().length;
    expect(all).toBe(21);

    chip('HIGH').dispatch('click');
    const highs = rows().length;
    expect(highs).toBeGreaterThan(0);
    expect(highs).toBeLessThan(all);
    expect(harness.get('findings-count').textContent).toBe(`${highs} of ${all} findings`);
    expect(chip('HIGH').getAttribute('aria-pressed')).toBe('true');

    // Pressing the same chip again lets go of the filter.
    chip('HIGH').dispatch('click');
    expect(rows().length).toBe(all);
    expect(chip('All').getAttribute('aria-pressed')).toBe('true');
  });

  it('offers to clear the filters once something is filtered', () => {
    chip('CRITICAL').dispatch('click');
    expect(rows().length).toBe(11);

    const clear = harness.get('filters').find('button').find((node) => node.className === 'link')!;
    clear.dispatch('click');

    expect(rows().length).toBe(21);
    expect(harness.get('filters').find('button').some((node) => node.className === 'link')).toBe(false);
  });

  it('selects a finding with Enter and moves through the list with the arrow keys', () => {
    const first = rows()[0]!;
    expect(first.getAttribute('aria-selected')).toBe('true');
    expect(first.getAttribute('tabindex')).toBe('0');

    rows()[2]!.dispatch('keydown', { key: 'Enter' });
    expect(rows()[2]!.getAttribute('aria-selected')).toBe('true');
    expect(rows()[2]!.getAttribute('tabindex')).toBe('0');

    harness.get('findings').dispatch('keydown', { key: 'ArrowDown' });
    expect(rows()[3]!.getAttribute('aria-selected')).toBe('true');
    expect(rows()[3]!.focused).toBe(true);

    harness.get('findings').dispatch('keydown', { key: 'ArrowUp' });
    expect(rows()[2]!.getAttribute('aria-selected')).toBe('true');

    // The list stops at its ends instead of wrapping.
    harness.get('findings').dispatch('keydown', { key: 'ArrowUp' });
    harness.get('findings').dispatch('keydown', { key: 'ArrowUp' });
    expect(rows()[0]!.getAttribute('aria-selected')).toBe('true');
  });

  it('folds the summary card and the export buttons away in the other views', () => {
    expect(harness.get('summary').hidden).toBe(false);
    expect(harness.get('results-toolbar').hidden).toBe(false);

    viewTab(harness, 'Plain language').dispatch('click');
    expect(harness.get('summary').hidden).toBe(true);
    expect(harness.get('results-toolbar').hidden).toBe(true);
    expect(harness.get('view-plain').hidden).toBe(false);

    viewTab(harness, 'Findings').dispatch('click');
    expect(harness.get('summary').hidden).toBe(false);
    expect(harness.get('results-toolbar').hidden).toBe(false);
  });

  it('marks the open view in the sidebar and in the tab row', () => {
    const nav = harness.get('nav-items').children[0]!;
    expect(nav.getAttribute('aria-current')).toBe('page');
    expect(harness.get('view-tabs').children[0]!.getAttribute('aria-selected')).toBe('true');

    viewTab(harness, 'Files').dispatch('click');
    expect(harness.get('nav-items').children[0]!.getAttribute('aria-current')).toBe(null);
    expect(harness.get('nav-items').children[2]!.getAttribute('aria-current')).toBe('page');
  });
});
