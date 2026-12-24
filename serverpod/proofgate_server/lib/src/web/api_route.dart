import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:serverpod/serverpod.dart';

import 'demo_snapshots.dart';

/// Everything under `/api/**`.
///
/// Two ways of answering, decided by whether an upstream API is configured:
///
///   - **Gateway.** With `PROOFGATE_API_URL` set, the request is forwarded to
///     the real ProofGate server (Fastify, Postgres, Redis, the analysis
///     engine) and the answer is streamed back, including `text/event-stream`
///     bodies. The site calls the same-origin proxy `/api/gate-proxy/...`, so
///     that prefix is removed before forwarding. Redirects (`location`) and
///     cookies come back untouched, so the GitHub OAuth flow — state cookie,
///     callback, session cookie — completes on the public host.
///   - **Demo.** Without an upstream, the proxy path answers from recorded
///     snapshots of the demo API and every other path says so with `503`.
///     Mutating requests are refused with the same `403` the demo API uses.
class ApiRoute extends Route {
  ApiRoute({required this.snapshots, required this.upstreamBaseUrl})
      : super(
          methods: const {
            Method.get,
            Method.head,
            Method.post,
            Method.put,
            Method.patch,
            Method.delete,
            Method.options,
          },
        );

  static const proxyPrefix = '/api/gate-proxy';
  static const demoHeader = 'x-proofgate-demo';
  static const _readOnlyMessage =
      'Demo mode is read-only: sample data is shown, but no scan, verification or decision change is executed.';

  /// Request headers worth forwarding; hop-by-hop headers are never copied.
  static const _forwardedRequestHeaders = ['cookie', 'accept', 'content-type', 'authorization', 'accept-language'];

  /// Response headers worth forwarding. `location` matters for the OAuth flow:
  /// `/api/auth/github/login` answers `302` to GitHub and the callback answers
  /// `302` to the dashboard, and both redirects have to reach the browser.
  static const _forwardedResponseHeaders = ['location', 'content-disposition', 'www-authenticate', 'retry-after'];

  /// Recorded demo answers, used when no upstream API is configured.
  final DemoSnapshots snapshots;

  /// The real API's base URL, or `null` when none is configured.
  final String? upstreamBaseUrl;

  final http.Client _client = http.Client();

  @override
  Future<Result> handleCall(Session session, Request request) async {
    final path = request.url.path;
    final isProxy = path == proxyPrefix || path.startsWith('$proxyPrefix/');
    final apiPath = isProxy ? path.substring(proxyPrefix.length) : path;

    final upstream = upstreamBaseUrl;
    if (upstream != null && upstream.isNotEmpty) {
      return _forward(request, upstream, apiPath.isEmpty ? '/' : apiPath);
    }
    if (!isProxy) {
      return _json(
        503,
        {
          'error': {
            'code': 'not_configured',
            'message':
                'This Serverpod deployment serves the ProofGate site with sample data. Set the PROOFGATE_API_URL variable to the public URL of the ProofGate API to read a real repository.',
          },
        },
        demo: false,
      );
    }

    if (request.method != Method.get && request.method != Method.head) {
      return _json(403, {
        'error': {'code': 'forbidden', 'message': _readOnlyMessage},
      }, demo: true);
    }

    final entry = snapshots.lookup(apiPath.isEmpty ? '/' : apiPath, request.url.query);
    if (entry == null) {
      return _json(404, {
        'error': {
          'code': 'not_found',
          'message':
              'no sample data for ${request.method.name.toUpperCase()} $apiPath — demo mode only implements the read routes the dashboard uses',
        },
      }, demo: true);
    }

    final bytes = await entry.file.readAsBytes();
    return Response(
      entry.status,
      headers: Headers.build((headers) {
        for (final entry in entry.headers.entries) {
          headers[entry.key] = [entry.value];
        }
        headers[demoHeader] = ['1'];
      }),
      body: Body.fromData(bytes, mimeType: _mimeType(entry.headers['content-type'])),
    );
  }

  Future<Result> _forward(Request request, String baseUrl, String apiPath) async {
    final query = request.url.query;
    final target = Uri.parse('$baseUrl$apiPath${query.isEmpty ? '' : '?$query'}');
    final outgoing = http.Request(request.method.name.toUpperCase(), target);
    // A redirect belongs to the browser, not to this server: the OAuth flow
    // sends the visitor to GitHub and back, and following it here would turn
    // the 302 into whatever the next hop answers for this server.
    outgoing.followRedirects = false;
    for (final name in _forwardedRequestHeaders) {
      final values = request.headers[name];
      if (values != null && values.isNotEmpty) outgoing.headers[name] = values.join(', ');
    }

    final hasBody = request.method != Method.get && request.method != Method.head;
    if (hasBody) {
      final chunks = <int>[];
      await for (final chunk in request.read()) {
        chunks.addAll(chunk);
      }
      if (chunks.isNotEmpty) outgoing.bodyBytes = Uint8List.fromList(chunks);
    }

    try {
      final response = await _client.send(outgoing).timeout(const Duration(seconds: 30));
      final contentType = response.headers['content-type'];
      final isStream = contentType != null && contentType.contains('text/event-stream');
      return Response(
        response.statusCode,
        headers: Headers.build((headers) {
          for (final name in _forwardedResponseHeaders) {
            final value = response.headers[name];
            if (value != null) headers[name] = [value];
          }
          final cookies = response.headersSplitValues['set-cookie'] ?? const <String>[];
          if (cookies.isNotEmpty) headers['set-cookie'] = cookies.map(_hostOnlyCookie).toList();
          headers['cache-control'] = ['no-store'];
          headers[demoHeader] = ['0'];
          if (isStream) headers['x-accel-buffering'] = ['no'];
        }),
        body: Body.fromDataStream(
          response.stream.map(Uint8List.fromList),
          mimeType: _mimeType(contentType),
          contentLength: response.contentLength,
        ),
      );
    } catch (error) {
      return _json(502, {
        'error': {
          'code': 'internal',
          'message': 'ProofGate API unreachable at $baseUrl: $error',
        },
      }, demo: false);
    }
  }

  Result _json(int status, Map<String, Object?> body, {required bool demo}) {
    return Response(
      status,
      headers: Headers.build((headers) {
        headers['cache-control'] = ['no-store'];
        headers[demoHeader] = [demo ? '1' : '0'];
      }),
      body: Body.fromString(jsonEncode(body), mimeType: MimeType.json),
    );
  }

  /// `text/html; charset=utf-8` → `text/html`; `null` becomes octet-stream.
  static MimeType _mimeType(String? contentType) {
    if (contentType == null || contentType.isEmpty) return MimeType.octetStream;
    final value = contentType.split(';').first.trim();
    try {
      return MimeType.parse(value);
    } on FormatException {
      return MimeType.octetStream;
    }
  }

  /// Drops a `Domain=` attribute from a `Set-Cookie` value.
  ///
  /// The API issues host-only cookies, so normally there is nothing to drop;
  /// an upstream that names its own domain would otherwise make the browser
  /// discard the cookie on the front door, and the session would be lost.
  static String _hostOnlyCookie(String cookie) {
    return cookie
        .split(';')
        .where((attribute) => !attribute.trim().toLowerCase().startsWith('domain='))
        .join(';');
  }
}
