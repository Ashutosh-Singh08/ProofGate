'use strict';

/**
 * Minimal in-memory Express stand-in for verifier tests.
 *
 * It exists so the sandbox can boot "an Express app" with zero dependencies
 * and no network: `express()` returns an app with `get`/`post`/`use`/`listen`,
 * handlers receive `(req, res)` with `req.query` / `req.params` parsed from the
 * URL, and `res.status()` / `res.json()` / `res.end()` work as expected.
 */

const http = require('node:http');

function compile(path) {
  const names = [];
  const pattern = path
    .split('/')
    .map((segment) => {
      if (segment.startsWith(':')) {
        names.push(segment.slice(1));
        return '([^/]+)';
      }
      return segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .join('/');
  return { regex: new RegExp(`^${pattern}$`), names };
}

function decorate(res) {
  res.status = (code) => {
    res.statusCode = code;
    return res;
  };
  res.json = (value) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(value));
    return res;
  };
  res.send = (value) => {
    res.end(typeof value === 'string' ? value : JSON.stringify(value));
    return res;
  };
  return res;
}

function createApp() {
  const routes = [];

  const handle = (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const layer = routes.filter((route) => route.method === (req.method || 'GET') && route.compiled.regex.test(url.pathname)).pop();

    if (!layer) {
      res.statusCode = 404;
      res.end('not found');
      return;
    }

    const match = layer.compiled.regex.exec(url.pathname) || [];
    const params = {};
    layer.compiled.names.forEach((name, index) => {
      params[name] = decodeURIComponent(match[index + 1] || '');
    });

    const request = Object.assign(req, {
      query: Object.fromEntries(url.searchParams.entries()),
      params,
      body: {},
    });

    const out = layer.handler(request, decorate(res));
    if (out && typeof out.then === 'function') {
      out.catch((error) => {
        res.statusCode = 500;
        res.end(String(error));
      });
    }
  };

  const app = function app(req, res) {
    return handle(req, res);
  };

  for (const method of ['get', 'post', 'put', 'delete', 'patch']) {
    app[method] = (path, ...handlers) => {
      routes.push({ method: method.toUpperCase(), path, compiled: compile(path), handler: handlers[handlers.length - 1] });
      return app;
    };
  }

  app.use = () => app;
  app.listen = (port, callback) => {
    const server = http.createServer(handle);
    server.listen(port, callback);
    return server;
  };

  return app;
}

createApp.Router = function Router() {
  const router = { stack: [] };
  for (const method of ['get', 'post', 'put', 'delete', 'patch']) {
    router[method] = (path, ...handlers) => {
      router.stack.push({ method, path, handler: handlers[handlers.length - 1] });
      return router;
    };
  }
  router.use = () => router;
  return router;
};

module.exports = createApp;
module.exports.default = createApp;
