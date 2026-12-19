import ts from 'typescript';
import type { Framework } from '@proofgate/types';
import type { FunctionRef, SourceSpec } from './types';
import type { Env } from '../indexers/env';

const EXPRESS_CONTAINERS = [
  'body',
  'query',
  'params',
  'headers',
  'cookies',
  'url',
  'originalUrl',
  'path',
  'file',
  'files',
];

const NEXT_REQUEST_CONTAINERS = ['url', 'headers', 'cookies'];

function routeSpec(key: string, label: string, container: boolean): SourceSpec {
  return { kind: 'route', key, label, container, paramKind: 'request' };
}

function identifierName(parameter: ts.ParameterDeclaration | undefined): string | null {
  if (!parameter) return null;
  return ts.isIdentifier(parameter.name) ? parameter.name.text : null;
}

function destructuredNames(parameter: ts.ParameterDeclaration | undefined): string[] {
  if (!parameter || !ts.isObjectBindingPattern(parameter.name)) return [];
  return parameter.name.elements
    .map((element) => (ts.isIdentifier(element.name) ? element.name.text : null))
    .filter((name): name is string => name !== null);
}

/**
 * Entry-state sources for a route handler.
 *
 * Express: `req.body`, `req.query`, `req.params`, … (whole containers).
 * Next App Router: `request.nextUrl.searchParams`, `request.url`, `context.params`.
 * Server Actions: every parameter comes straight from the client.
 */
export function sourceSpecsForHandler(ref: FunctionRef, framework: Framework): SourceSpec[] {
  const parameters = ref.node.parameters;
  const specs: SourceSpec[] = [];

  if (framework === 'next-server-action') {
    for (const [index, parameter] of parameters.entries()) {
      const name = identifierName(parameter) ?? `arg${index}`;
      specs.push(routeSpec(name, `server action parameter ${name}`, true));
    }
    return specs;
  }

  const first = parameters[0];
  const firstName = identifierName(first);
  const firstDestructured = destructuredNames(first);

  if (framework === 'next-app-router') {
    if (firstName) {
      specs.push(routeSpec(`${firstName}.nextUrl.searchParams`, `${firstName}.nextUrl.searchParams`, true));
      for (const key of NEXT_REQUEST_CONTAINERS) {
        specs.push(routeSpec(`${firstName}.${key}`, `${firstName}.${key}`, true));
      }
    }
    for (const name of firstDestructured) {
      if (NEXT_REQUEST_CONTAINERS.includes(name) || name === 'nextUrl' || name === 'searchParams') {
        specs.push(routeSpec(name, name, true));
      }
    }

    const second = parameters[1];
    const secondName = identifierName(second);
    if (secondName) {
      specs.push(routeSpec(`${secondName}.params`, `${secondName}.params`, true));
    }
    for (const name of destructuredNames(second)) {
      if (name === 'params') specs.push(routeSpec(name, name, true));
    }
    return specs;
  }

  // Express
  if (firstName) {
    for (const key of EXPRESS_CONTAINERS) {
      specs.push(routeSpec(`${firstName}.${key}`, `${firstName}.${key}`, true));
    }
  }
  for (const name of firstDestructured) {
    if (EXPRESS_CONTAINERS.includes(name)) {
      specs.push(routeSpec(name, name, true));
    }
  }

  return specs;
}
