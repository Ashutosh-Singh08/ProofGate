import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startConsole, type StartedConsole } from '../src/server';

/**
 * Smoke test for `public/app.js`.
 *
 * There is no headless browser in this environment, so this runs the real
 * client inside a `vm` context with a deliberately tiny DOM stub and a `fetch`
 * bound to a real console server. It covers the folder-browser flow that a
 * click-through would cover — open, navigate, go up, select — and nothing
 * about layout, CSS or painting.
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
  get(id: string): FakeNode;
  window: any;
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

async function until(condition: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('condition never became true');
}

describe('console client (folder browser)', () => {
  let started: StartedConsole;
  let tree: string;
  let harness: Harness;

  beforeAll(async () => {
    tree = fs.mkdtempSync(path.join(process.env.TEMP ?? '/tmp', 'proofgate-client-'));
    fs.mkdirSync(path.join(tree, 'alpha', 'inner'), { recursive: true });
    fs.mkdirSync(path.join(tree, 'beta'));
    fs.writeFileSync(path.join(tree, 'readme.md'), '# not a folder');

    started = await startConsole({ port: 0, defaultRoot: tree, fixtures: [tree] });

    const publicDir = path.resolve(__dirname, '..', 'public');
    const html = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
    const script = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');

    const ids = new Set<string>();
    for (const match of html.matchAll(/id="([^"]+)"/gu)) ids.add(match[1]!);
    for (const match of script.matchAll(/getElementById\('([^']+)'\)/gu)) ids.add(match[1]!);

    const { document, registry } = buildDocument([...ids]);
    const base = started.url;

    const context: Record<string, unknown> = {
      document,
      Node: FakeNode,
      console,
      setTimeout,
      clearTimeout,
      queueMicrotask,
      URL,
      navigator: {},
      fetch: (input: string, init?: RequestInit) =>
        fetch(input.startsWith('http') ? input : new URL(input, base).toString(), init),
    };
    context.window = context;

    vm.runInNewContext(script, context, { filename: 'app.js' });

    harness = {
      document,
      get: (id: string) => {
        const node = registry.get(id);
        if (!node) throw new Error(`missing element #${id}`);
        return node;
      },
      window: context,
    };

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
