import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:serverpod/serverpod.dart';

/// Serves the static export of the dashboard from `assets/web`.
///
/// The export is written with `trailingSlash: true`, so every route is a
/// directory with an `index.html` (`/dashboard` → `dashboard/index.html`).
/// Client-side navigation asks for the route's `.txt` flight payload, which is
/// a file in the export like any other.
class SiteRoute extends Route {
  SiteRoute(this._root) : super(methods: const {Method.get, Method.head});

  final Directory _root;

  static const _types = <String, String>{
    '.html': 'text/html',
    '.css': 'text/css',
    '.js': 'text/javascript',
    '.json': 'application/json',
    '.txt': 'text/plain',
    '.xml': 'application/xml',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.webp': 'image/webp',
    '.gif': 'image/gif',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2',
    '.woff': 'font/woff',
    '.map': 'application/json',
    '.webmanifest': 'application/manifest+json',
  };

  @override
  Future<Result> handleCall(Session session, Request request) async {
    final segments = request.url.pathSegments.where((segment) => segment.isNotEmpty).toList();
    // Nothing may point outside the export: no traversal, no drive letters.
    if (segments.any((segment) => segment == '.' || segment == '..' || segment.contains(r'\') || segment.contains(':'))) {
      return _notFound(request);
    }

    final file = _resolve(segments);
    if (file == null) return _notFound(request);
    return _send(request, file, 200, segments);
  }

  /// The file for [segments]: the file itself, `index.html` in a directory, or
  /// `<name>.html` (the export's `404.html`). `null` when none exists.
  File? _resolve(List<String> segments) {
    final root = _root.absolute.uri.normalizePath().toFilePath();
    final candidates = <String>[
      if (segments.isEmpty) p.join(root, 'index.html'),
      if (segments.isNotEmpty) ...[
        p.join(root, p.joinAll(segments)),
        p.join(root, p.joinAll(segments), 'index.html'),
        p.join(root, '${p.joinAll(segments)}.html'),
      ],
    ];
    for (final candidate in candidates) {
      final file = File(candidate);
      if (!file.existsSync()) continue;
      final resolved = file.resolveSymbolicLinksSync();
      if (p.isWithin(root, resolved) || p.equals(root, resolved)) return file;
    }
    return null;
  }

  Future<Result> _notFound(Request request) async {
    final page = File(p.join(_root.path, '404.html'));
    if (page.existsSync()) return _send(request, page, 404, const ['404.html']);
    return Response.notFound(
      body: Body.fromString('Not found: ${request.url.path}', mimeType: MimeType.plainText),
    );
  }

  Future<Result> _send(Request request, File file, int status, List<String> segments) async {
    final length = await file.length();
    final extension = p.extension(file.path).toLowerCase();
    final type = _types[extension] ?? 'application/octet-stream';
    final immutable = segments.length >= 2 && segments[0] == '_next' && segments[1] == 'static';
    final cacheControl = immutable
        ? 'public, max-age=31536000, immutable'
        : extension == '.html'
            ? 'no-cache'
            : 'public, max-age=3600';

    return Response(
      status,
      headers: Headers.build((headers) {
        headers['cache-control'] = [cacheControl];
      }),
      body: Body.fromDataStream(
        file.openRead().map(Uint8List.fromList),
        mimeType: MimeType.parse(type),
        contentLength: length,
      ),
    );
  }
}
