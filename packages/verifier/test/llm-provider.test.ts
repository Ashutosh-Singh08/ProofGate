import { describe, expect, it } from 'vitest';
import {
  ADVISORY_FALLBACK,
  createProvider,
  DisabledProvider,
  EMPTY_FIX,
  GeminiProvider,
  LLMError,
  OllamaProvider,
  parseJsonObject,
  validateAdvisory,
  validateFix,
} from '../src/ai/llm-provider';
import type { ASTSlice, LLMProvider } from '@proofgate/types';

const SLICE: ASTSlice = {
  findingId: 'CWE-89:abc',
  filePath: 'src/app.js',
  startLine: 1,
  endLine: 5,
  source: 'const sql = "SELECT " + req.query.id;',
  routePath: 'GET /users/:id',
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

describe('parseJsonObject', () => {
  it('reads plain and fenced JSON', () => {
    expect(parseJsonObject('{"a":1}')).toEqual({ a: 1 });
    expect(parseJsonObject('```json\n{"a":2}\n```')).toEqual({ a: 2 });
    expect(parseJsonObject('sure!\n{"a":3}\n hope that helps')).toEqual({ a: 3 });
  });

  it('rejects malformed and unbalanced responses', () => {
    expect(() => parseJsonObject('no json here')).toThrow(LLMError);
    expect(() => parseJsonObject('{"a": 1')).toThrow(LLMError);
    expect(() => parseJsonObject('{a: 1}')).toThrow(LLMError);
  });
});

describe('schema validation', () => {
  it('accepts a well-formed advisory', () => {
    const advisory = validateAdvisory({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y' });
    expect(advisory.explanation).toBe('x');
  });

  it('rejects a suppression attempt at the schema level', () => {
    expect(() =>
      validateAdvisory({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y', suppress: true }),
    ).toThrow(/rejected by schema/);
    expect(() =>
      validateAdvisory({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y', cvssOverride: 1 }),
    ).toThrow(/rejected by schema/);
  });

  it('rejects a fix proposal with an extra field', () => {
    expect(() =>
      validateFix({ diff: 'd', rationale: 'r', exploitTest: 't', confidence: 'high', gateAction: 'PASS' }),
    ).toThrow(/rejected by schema/);
  });
});

describe('DisabledProvider', () => {
  // Typed through the contract: the methods ignore their arguments, so they
  // are declared without parameters on the class itself.
  const provider: LLMProvider = new DisabledProvider();

  it('never claims more than the deterministic evidence', async () => {
    const advisory = await provider.explainFinding(SLICE);
    expect(advisory).toEqual(ADVISORY_FALLBACK);
    expect(advisory.escalateToHuman).toBe(true);

    const fix = await provider.synthesizeFix(SLICE);
    expect(fix).toEqual(EMPTY_FIX);
    expect(fix.diff).toBe('');

    const profile = await provider.profileRepo([]);
    expect(profile.authMiddleware).toEqual([]);
  });
});

describe('OllamaProvider', () => {
  it('sends a JSON-mode request and validates the answer', async () => {
    const calls: Array<{ url: string; body: any }> = [];
    const provider = new OllamaProvider({
      baseUrl: 'http://127.0.0.1:11434/',
      model: 'llama3.1',
      fetchImpl: async (url, init) => {
        calls.push({ url: String(url), body: JSON.parse(String(init?.body)) });
        return jsonResponse({ response: JSON.stringify({ explanation: 'because', escalateToHuman: true, confidenceNote: 'medium' }) });
      },
    });

    const advisory = await provider.explainFinding(SLICE);
    expect(advisory.explanation).toBe('because');
    expect(calls[0]!.url).toBe('http://127.0.0.1:11434/api/generate');
    expect(calls[0]!.body.format).toBe('json');
    expect(calls[0]!.body.stream).toBe(false);
    expect(String(calls[0]!.body.prompt)).toContain('You may NOT suppress the finding');
  });

  it('fails when the model returns a veto field', async () => {
    const provider = new OllamaProvider({
      fetchImpl: async () =>
        jsonResponse({ response: JSON.stringify({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y', suppress: true }) }),
    });
    await expect(provider.explainFinding(SLICE)).rejects.toThrow(/rejected by schema/);
  });

  it('reports HTTP errors and timeouts', async () => {
    const failing = new OllamaProvider({ fetchImpl: async () => jsonResponse({}, 500) });
    await expect(failing.explainFinding(SLICE)).rejects.toThrow(/responded 500/);

    const hanging = new OllamaProvider({
      timeoutMs: 50,
      fetchImpl: () => new Promise<Response>(() => undefined),
    });
    await expect(hanging.explainFinding(SLICE)).rejects.toThrow(/timed out after 50ms/);
  });

  it('rejects a payload without a response string', async () => {
    const provider = new OllamaProvider({ fetchImpl: async () => jsonResponse({ done: true }) });
    await expect(provider.explainFinding(SLICE)).rejects.toThrow(/no `response` string/);
  });
});

describe('GeminiProvider', () => {
  it('sends the key and parses candidate text', async () => {
    const calls: string[] = [];
    const provider = new GeminiProvider({
      apiKey: 'test-key',
      model: 'gemini-2.0-flash',
      fetchImpl: async (url, init) => {
        calls.push(String(url));
        const body = JSON.parse(String(init?.body));
        expect(body.generationConfig.responseMimeType).toBe('application/json');
        return jsonResponse({
          candidates: [{ content: { parts: [{ text: JSON.stringify({ diff: 'd', rationale: 'r', exploitTest: 't', confidence: 'medium' }) }] } }],
        });
      },
    });

    const fix = await provider.synthesizeFix(SLICE);
    expect(fix.diff).toBe('d');
    expect(calls[0]).toContain('gemini-2.0-flash:generateContent');
    expect(calls[0]).toContain('key=test-key');
  });

  it('requires an API key and rejects empty candidates', async () => {
    expect(() => new GeminiProvider({ apiKey: '' })).toThrow(/API key/);

    const provider = new GeminiProvider({ apiKey: 'k', fetchImpl: async () => jsonResponse({ candidates: [] }) });
    await expect(provider.explainFinding(SLICE)).rejects.toThrow(/no candidate text/);
  });
});

describe('createProvider', () => {
  it('defaults to the disabled provider', () => {
    expect(createProvider(undefined).name).toBe('disabled');
    expect(createProvider('disabled').name).toBe('disabled');
    expect(createProvider('ollama').name).toBe('ollama');
  });

  it('refuses gemini without a key', () => {
    const previous = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    try {
      expect(() => createProvider('gemini')).toThrow(/GEMINI_API_KEY/);
    } finally {
      if (previous !== undefined) process.env.GEMINI_API_KEY = previous;
    }
  });
});
