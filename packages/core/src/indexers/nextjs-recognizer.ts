import ts from 'typescript';
import type { GuardNode, HttpMethod, RouteNode, RouteParam } from '@proofgate/types';
import { findInlineAuthGuard } from '../analysis/handler-auth';
import { hasModifier, hasUseServerDirective } from '../util/ast';
import { matchingPublicPattern, routePathParams } from '../util/routes';
import type { Env } from './env';

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']);

export interface NextRecognition {
  routes: RouteNode[];
  warnings: string[];
}

function appRouterPath(relPath: string): string | null {
  const normalized = relPath.replace(/^src\//, '');
  const match = /(^|\/)app\/(.*)\/route\.(ts|tsx|js|jsx|mjs|cjs)$/.exec(normalized);
  if (!match) return null;

  const segments = (match[2] ?? '')
    .split('/')
    .filter((segment) => segment.length > 0)
    .filter((segment) => !/^\(.*\)$/.test(segment)) // route groups
    .filter((segment) => !segment.startsWith('@')) // parallel routes
    .map((segment) => {
      if (/^\[\[\.\.\..*\]\]$/.test(segment)) return '*';
      if (/^\[\.\.\..*\]$/.test(segment)) return '*';
      const dynamic = /^\[(.+)\]$/.exec(segment);
      if (dynamic) return `:${dynamic[1]}`;
      return segment;
    });

  return segments.length === 0 ? '/' : `/${segments.join('/')}`;
}

function pagesApiPath(relPath: string): string | null {
  const normalized = relPath.replace(/^src\//, '');
  const match = /(^|\/)pages\/api\/(.*)\.(ts|tsx|js|jsx|mjs|cjs)$/.exec(normalized);
  if (!match) return null;
  const withoutIndex = (match[2] ?? '').replace(/\/index$/, '');
  const segments = withoutIndex
    .split('/')
    .filter((segment) => segment.length > 0)
    .map((segment) => {
      const dynamic = /^\[(.+)\]$/.exec(segment);
      return dynamic ? `:${dynamic[1]}` : segment;
    });
  return segments.length === 0 ? '/api' : `/api/${segments.join('/')}`;
}

function exportedHandlers(env: Env, sourceFile: ts.SourceFile): Array<{ name: string; id: string }> {
  const handlers: Array<{ name: string; id: string }> = [];

  for (const statement of sourceFile.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name && hasModifier(statement, ts.SyntaxKind.ExportKeyword)) {
      const id = env.functionIdByNode.get(statement);
      if (id) handlers.push({ name: statement.name.text, id });
      continue;
    }

    if (ts.isVariableStatement(statement) && hasModifier(statement, ts.SyntaxKind.ExportKeyword)) {
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        const initializer = declaration.initializer;
        const id = env.functionIdByNode.get(initializer);
        if (id) handlers.push({ name: declaration.name.text, id });
      }
      continue;
    }

    if (ts.isExportAssignment(statement)) {
      const id = env.functionIdByNode.get(statement.expression);
      if (id) handlers.push({ name: 'default', id });
    }
  }

  return handlers;
}

/**
 * Next.js recognizer.
 *
 * Covers App Router `route.ts` HTTP exports under `app/`, `pages/api` default
 * handlers and `"use server"` Server Actions (file-level and function-level).
 */
export function recognizeNext(env: Env): NextRecognition {
  const routes: RouteNode[] = [];
  const warnings: string[] = [];

  for (const [relPath, sourceFile] of env.sourceFiles) {
    const isServerActionFile = hasUseServerDirective(sourceFile);
    const routePath = appRouterPath(relPath);
    const pagesPath = pagesApiPath(relPath);

    if (routePath || pagesPath) {
      const fullPath = routePath ?? pagesPath ?? '/';
      for (const handler of exportedHandlers(env, sourceFile)) {
        const method = HTTP_METHODS.has(handler.name.toUpperCase())
          ? (handler.name.toUpperCase() as HttpMethod)
          : handler.name === 'default'
            ? ('ALL' as HttpMethod)
            : null;
        if (!method) continue;

        const ref = env.functions.get(handler.id);
        if (!ref) continue;
        ref.isRouteHandler = true;

        const guards: GuardNode[] = [];
        const inline = findInlineAuthGuard(ref, env.config.authMiddleware);
        if (inline) guards.push(inline);

        const params: RouteParam[] = routePathParams(fullPath).map((name) => ({
          name,
          accessPath: `context.params.${name}`,
          kind: 'params' as const,
        }));

        const publicPattern = matchingPublicPattern(fullPath, env.config.publicRoutes);

        routes.push({
          id: `${relPath}#${method}:${fullPath}`,
          framework: 'next-app-router',
          method,
          path: fullPath,
          routerPath: fullPath,
          routerName: 'route.ts',
          filePath: relPath,
          startLine: ref.startLine,
          endLine: ref.endLine,
          isAsync: ref.isAsync,
          orderIdx: 0,
          handlerNames: [ref.name],
          handlerIds: [ref.id],
          guards,
          authGuarded: guards.some((guard) => guard.authLike),
          publicReason: publicPattern ? `matches configured public route ${publicPattern}` : undefined,
          declaredParams: params,
        });
      }
      continue;
    }

    if (isServerActionFile) {
      for (const handler of exportedHandlers(env, sourceFile)) {
        if (handler.name === 'default') continue;
        const ref = env.functions.get(handler.id);
        if (!ref) continue;
        ref.isRouteHandler = true;
        ref.isServerAction = true;

        const guards: GuardNode[] = [];
        const inline = findInlineAuthGuard(ref, env.config.authMiddleware);
        if (inline) guards.push(inline);

        routes.push({
          id: `${relPath}#ACTION:${ref.name}`,
          framework: 'next-server-action',
          method: 'ACTION',
          path: `action:${ref.name}`,
          routerPath: ref.name,
          routerName: 'server-action',
          filePath: relPath,
          startLine: ref.startLine,
          endLine: ref.endLine,
          isAsync: ref.isAsync,
          orderIdx: 0,
          handlerNames: [ref.name],
          handlerIds: [ref.id],
          guards,
          authGuarded: guards.some((guard) => guard.authLike),
          declaredParams: ref.params.map((name, index) => ({
            name,
            accessPath: `arg${index}`,
            kind: 'payload' as const,
          })),
        });
      }
    }
  }

  routes.sort((a, b) => a.id.localeCompare(b.id));
  return { routes, warnings };
}
