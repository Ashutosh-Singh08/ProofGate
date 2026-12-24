import 'dart:convert';
import 'dart:io';

/// One recorded answer of the demo API.
class DemoEntry {
  DemoEntry({required this.status, required this.headers, required this.file});

  final int status;
  final Map<String, String> headers;
  final File file;
}

/// The demo API answers recorded by `packages/web/scripts/snapshot-demo-api.mjs`.
///
/// The static site keeps calling the same-origin proxy from the browser, and
/// on Serverpod Cloud there is no Next.js route handler to answer it. These
/// snapshots are what `src/lib/demo-api.ts` returned on a running demo-mode
/// server, so the payloads are never written twice.
class DemoSnapshots {
  DemoSnapshots._(this._entries, this.length);

  /// `GET <path>?<sorted query>` to the recorded answer.
  final Map<String, DemoEntry> _entries;

  /// How many answers were recorded.
  final int length;

  /// Reads `manifest.json` from [directory]; an empty set when it is missing.
  static DemoSnapshots load(Directory directory) {
    final manifest = File('${directory.path}${Platform.pathSeparator}manifest.json');
    if (!manifest.existsSync()) return DemoSnapshots._(const {}, 0);

    final decoded = jsonDecode(manifest.readAsStringSync()) as Map<String, dynamic>;
    final entries = <String, DemoEntry>{};
    for (final raw in decoded['entries'] as List<dynamic>) {
      final entry = raw as Map<String, dynamic>;
      final headers = (entry['headers'] as Map<String, dynamic>).map(
        (name, value) => MapEntry(name, value as String),
      );
      entries[_key(entry['method'] as String, entry['path'] as String, entry['query'] as String)] =
          DemoEntry(
            status: entry['status'] as int,
            headers: headers,
            file: File('${directory.path}${Platform.pathSeparator}${entry['file']}'),
          );
    }
    return DemoSnapshots._(entries, entries.length);
  }

  static String _key(String method, String path, String query) => '$method $path?$query';

  /// The recorded answer for a read request, or `null` when there is none.
  ///
  /// [rawQuery] is the query string as received; it is sorted by parameter name
  /// before the lookup, the same way the recorder sorted it, so the order the
  /// browser happens to use does not matter.
  DemoEntry? lookup(String path, String rawQuery) {
    final pairs = rawQuery
        .split('&')
        .where((pair) => pair.isNotEmpty)
        .map((pair) {
          final equals = pair.indexOf('=');
          return equals < 0 ? pair : '${pair.substring(0, equals)}=${pair.substring(equals + 1)}';
        })
        .toList()
      ..sort();
    return _entries[_key('GET', path, pairs.join('&'))];
  }
}
