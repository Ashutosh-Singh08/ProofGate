import 'dart:convert';

import 'package:serverpod/serverpod.dart';

/// `GET /healthz`: what this deployment is serving right now.
class HealthRoute extends Route {
  HealthRoute({
    required this.mode,
    required this.site,
    required this.snapshotCount,
    required this.siteFiles,
  }) : super(methods: const {Method.get, Method.head});

  /// `gateway` when a real API is configured, `demo` otherwise.
  final String mode;

  /// Which export is being served: `live` (reads the API in the browser) or
  /// `demo` (committed sample data).
  final String site;

  /// How many demo API answers are available.
  final int snapshotCount;

  /// How many files the static site has.
  final int siteFiles;

  @override
  Future<Result> handleCall(Session session, Request request) async {
    return Response.ok(
      headers: Headers.build((headers) {
        headers['cache-control'] = ['no-store'];
      }),
      body: Body.fromString(
        jsonEncode({
          'ok': true,
          'service': 'proofgate-serverpod',
          'mode': mode,
          'site': site,
          'demoAnswers': snapshotCount,
          'siteFiles': siteFiles,
        }),
        mimeType: MimeType.json,
      ),
    );
  }
}
