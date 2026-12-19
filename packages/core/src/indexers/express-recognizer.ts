import ts from 'typescript';
import type { GuardNode, HttpMethod, RouteNode, RouteParam } from '@proofgate/types';
import { isAuthMiddlewareName } from '../analysis/guards';
import { findInlineAuthGuard } from '../analysis/handler-auth';
import { buildStatementIndex, memberPath, requireModuleName, statementIndexOf } from '../util/ast';
import { joinRoutePath } from '../util/paths';
import { matchingPublicPattern, routePathParams } from '../util/routes';
import type { Env } from './env';

interface RouterInstance {
  id: string;
  name: string;
  relPath: string;
  line: number;
  isApp: boolean;
}

interface RouteRegistration {
  routerId: string;
  method: HttpMethod;
  path: string;
  handlerIds: string[];
  handlerNames: string[];
  relPath: string;
  startLine: number;
  endLine: number;
  orderIdx: number;
  isAsync: boolean;
  routerName: string;
}

interface MiddlewareRegistration {
  routerId: string;
  names: string[];
  relPath: string;
  line: number;
  orderIdx: number;
}

interface MountRegistration {
  parentId: string;
  childId: string;
  prefix: string | null;
  middlewares: string[];
  relPath: string;
  line: number;
  orderIdx: number;
}

const ROUTE_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'all', 'head', 'options']);

const METHOD_MAP: Record<string, HttpMethod> = {
  get: 'GET',
  post: 'POST',
  put: 'PUT',
  delete: 'DELETE',
  patch: 'PATCH',
  all: 'ALL',
  head: 'HEAD',
  options: 'OPTIONS',
};

export interface ExpressRecognition {
  routes: RouteNode[];
  warnings: string[];
}

/**
 * Two-pass Express recognizer.
 *
 * Pass 1 records every `app.use(...)`, `router.<method>(path, ...handlers)` and
 * router declaration together with a statement index (`orderIdx`).
 * Pass 2 resolves router mounts across files and applies middleware guards,
 * honouring statement order: a guard only protects routes registered *after*
 * it in the same file.
 */
export function recognizeExpress(env: Env): ExpressRecognition {
  const warnings: string[] = [];
  const routers = new Map<string, RouterInstance>();
  const routerIdByDeclaration = new Map<ts.Node, string>();
  const routes = new Map<string, RouteRegistration[]>();
  const middlewares = new Map<string, MiddlewareRegistration[]>();
  const mounts = new Map<string, MountRegistration[]>();

  const addRoute = (registration: RouteRegistration): void => {
    const list = routes.get(registration.routerId) ?? [];
    list.push(registration);
    routes.set(registration.routerId, list);
  };

  const resolveRouterId = (expression: ts.Expression | undefined): string | null => {
    if (!expression) return null;
    const symbol = env.checker.getSymbolAtLocation(expression);
    if (!symbol) return null;
    const target = symbol.flags & ts.SymbolFlags.Alias ? env.checker.getAliasedSymbol(symbol) : symbol;
    for (const declaration of target.declarations ?? []) {
      const id = routerIdByDeclaration.get(declaration);
      if (id) return id;
    }
    return null;
  };

  const isExpressModule = (relPath: string, expression: ts.Expression): boolean => {
    const path = memberPath(expression);
    if (!path) return false;
    const importMap = env.importMaps.get(relPath);
    const local = importMap?.byLocal.get(path[0]!);
    if (local?.module === 'express') return true;
    if (requireModuleName(expression) === 'express') return true;
    return path[0] === 'express';
  };

  const classifyRouterFactory = (relPath: string, expression: ts.Expression): 'app' | 'router' | null => {
    const path = memberPath(expression);
    if (!path) return null;
    if (!isExpressModule(relPath, expression)) return null;
    const last = path[path.length - 1]!;
    if (last === 'Router' || last === 'router') return 'router';
    return 'app';
  };

  /* ------------------------------------------------------------- pass 1 */
  for (const [relPath, sourceFile] of env.sourceFiles) {
    const statementIndex = buildStatementIndex(sourceFile);

    const visit = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && node.initializer && ts.isCallExpression(node.initializer)) {
        const kind = classifyRouterFactory(relPath, node.initializer.expression);
        if (kind && ts.isIdentifier(node.name)) {
          const id = `${relPath}::${node.name.text}`;
          const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
          routers.set(id, { id, name: node.name.text, relPath, line, isApp: kind === 'app' });
          routerIdByDeclaration.set(node, id);
        }
      }

      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const methodName = node.expression.name.text;
        const receiverId = resolveRouterId(node.expression.expression);
        if (receiverId) {
          const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
          const orderIdx = statementIndexOf(statementIndex, node);

          if (methodName === 'use') {
            const args = [...node.arguments];
            const lastArgument = args[args.length - 1];
            const childId = resolveRouterId(lastArgument);

            if (childId && childId !== receiverId) {
              const prefixArgument = args[0];
              const prefix =
                prefixArgument && ts.isStringLiteralLike(prefixArgument) ? prefixArgument.text : null;
              const middlewaresNames = args
                .slice(prefixArgument && ts.isStringLiteralLike(prefixArgument) ? 1 : 0, -1)
                .map((argument) => argument.getText(sourceFile).slice(0, 60));
              const list = mounts.get(receiverId) ?? [];
              list.push({
                parentId: receiverId,
                childId,
                prefix,
                middlewares: middlewaresNames,
                relPath,
                line,
                orderIdx,
              });
              mounts.set(receiverId, list);
            } else {
              const names = args
                .filter((argument) => !ts.isStringLiteralLike(argument))
                .map((argument) => argument.getText(sourceFile).slice(0, 60));
              if (names.length > 0) {
                const list = middlewares.get(receiverId) ?? [];
                list.push({ routerId: receiverId, names, relPath, line, orderIdx });
                middlewares.set(receiverId, list);
              }
            }
          } else if (ROUTE_METHODS.has(methodName)) {
            const pathArgument = node.arguments[0];
            const declaredPath =
              pathArgument && ts.isStringLiteralLike(pathArgument) ? pathArgument.text : null;
            if (declaredPath === null) {
              warnings.push(`non-literal route path in ${relPath}:${line} (skipped)`);
            } else {
              const handlerArguments = node.arguments.slice(1);
              const handlerIds: string[] = [];
              const handlerNames: string[] = [];
              let endLine = line;
              let isAsync = false;

              for (const handler of handlerArguments) {
                const id =
                  ts.isArrowFunction(handler) || ts.isFunctionExpression(handler)
                    ? env.functionIdByNode.get(handler) ?? null
                    : env.resolveFunctionId(handler);
                if (id) {
                  const ref = env.functions.get(id);
                  if (ref) {
                    handlerIds.push(id);
                    handlerNames.push(ref.name);
                    endLine = Math.max(endLine, ref.endLine);
                    isAsync = isAsync || ref.isAsync;
                    ref.isRouteHandler = true;
                  }
                } else {
                  handlerNames.push(handler.getText(sourceFile).slice(0, 40));
                }
              }

              addRoute({
                routerId: receiverId,
                method: METHOD_MAP[methodName] ?? 'ALL',
                path: declaredPath,
                handlerIds,
                handlerNames,
                relPath,
                startLine: line,
                endLine,
                orderIdx,
                isAsync,
                routerName: routers.get(receiverId)?.name ?? receiverId,
              });
            }
          }
        }
      }

      ts.forEachChild(node, visit);
    };

    ts.forEachChild(sourceFile, visit);
  }

  /* ------------------------------------------------------------- pass 2 */
  const emitted = new Map<string, number>();
  const result: RouteNode[] = [];

  const guardNode = (
    name: string,
    relPath: string,
    line: number,
    orderIdx: number,
    reason: string,
  ): GuardNode => ({
    name,
    kind: 'middleware',
    authLike: isAuthMiddlewareName(name, env.config.authMiddleware),
    filePath: relPath,
    line,
    orderIdx,
    reason,
  });

  const dedupeGuards = (guards: GuardNode[]): GuardNode[] => {
    const seen = new Set<string>();
    const out: GuardNode[] = [];
    for (const guard of guards) {
      const key = `${guard.name}|${guard.filePath}|${guard.line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(guard);
    }
    return out;
  };

  const applicable = (
    middleware: MiddlewareRegistration,
    consumerFile: string,
    consumerOrder: number,
  ): boolean => {
    // Same file: statement order decides. Different file: module evaluation
    // order is unknown, so we conservatively assume the guard applies.
    if (middleware.relPath !== consumerFile) return true;
    return middleware.orderIdx < consumerOrder;
  };

  const emitRoutes = (routerId: string, prefix: string, inherited: GuardNode[], chain: Set<string>): void => {
    if (chain.has(routerId)) {
      warnings.push(`circular router mount detected at ${routerId}`);
      return;
    }
    const nextChain = new Set(chain);
    nextChain.add(routerId);

    const localMiddleware = middlewares.get(routerId) ?? [];

    for (const registration of routes.get(routerId) ?? []) {
      const guards = dedupeGuards([
        ...inherited,
        ...localMiddleware
          .filter((middleware) => applicable(middleware, registration.relPath, registration.orderIdx))
          .flatMap((middleware) =>
            middleware.names.map((name) =>
              guardNode(
                name,
                middleware.relPath,
                middleware.line,
                middleware.orderIdx,
                middleware.relPath === registration.relPath
                  ? 'registered before the route in the same file'
                  : 'registered on the parent router',
              ),
            ),
          ),
      ]);

      for (const handlerId of registration.handlerIds) {
        const ref = env.functions.get(handlerId);
        const inline = ref ? findInlineAuthGuard(ref, env.config.authMiddleware) : null;
        if (inline) guards.push(inline);
      }

      const fullPath = joinRoutePath(prefix, registration.path);
      const baseId = `${registration.relPath}#${registration.method}:${fullPath}`;
      const seenCount = emitted.get(baseId) ?? 0;
      emitted.set(baseId, seenCount + 1);
      const id = seenCount === 0 ? baseId : `${baseId}#${seenCount}`;

      const params: RouteParam[] = routePathParams(fullPath).map((name) => ({
        name,
        accessPath: `req.params.${name}`,
        kind: 'params' as const,
      }));

      const publicPattern = matchingPublicPattern(fullPath, env.config.publicRoutes);

      result.push({
        id,
        framework: 'express',
        method: registration.method,
        path: fullPath,
        routerPath: registration.path,
        routerName: registration.routerName,
        filePath: registration.relPath,
        startLine: registration.startLine,
        endLine: registration.endLine,
        isAsync: registration.isAsync,
        orderIdx: registration.orderIdx,
        handlerNames: registration.handlerNames,
        handlerIds: registration.handlerIds,
        guards: dedupeGuards(guards),
        authGuarded: guards.some((guard) => guard.authLike),
        publicReason: publicPattern ? `matches configured public route ${publicPattern}` : undefined,
        declaredParams: params,
      });
    }

    for (const mount of mounts.get(routerId) ?? []) {
      const mountGuards = dedupeGuards([
        ...inherited,
        ...mount.middlewares.map((name) =>
          guardNode(name, mount.relPath, mount.line, mount.orderIdx, 'passed directly to app.use()'),
        ),
        ...localMiddleware
          .filter((middleware) => applicable(middleware, mount.relPath, mount.orderIdx))
          .flatMap((middleware) =>
            middleware.names.map((name) =>
              guardNode(
                name,
                middleware.relPath,
                middleware.line,
                middleware.orderIdx,
                middleware.relPath === mount.relPath
                  ? 'registered before the mount in the same file'
                  : 'registered on the parent router',
              ),
            ),
          ),
      ]);

      emitRoutes(mount.childId, joinRoutePath(prefix, mount.prefix ?? '/'), mountGuards, nextChain);
    }
  };

  const mountedChildren = new Set<string>();
  for (const list of mounts.values()) {
    for (const mount of list) mountedChildren.add(mount.childId);
  }

  const roots = [...routers.values()].filter((router) => router.isApp || !mountedChildren.has(router.id));
  for (const root of roots) {
    emitRoutes(root.id, '/', [], new Set());
  }

  result.sort((a, b) => (a.path === b.path ? a.filePath.localeCompare(b.filePath) : a.path.localeCompare(b.path)));

  return { routes: result, warnings };
}
