import 'dart:io';

import 'src/generated/serverpod.dart';
import 'src/web/api_route.dart';
import 'src/web/console_route.dart';
import 'src/web/demo_snapshots.dart';
import 'src/web/health_route.dart';
import 'src/web/site_route.dart';

/// The ProofGate deployment on Serverpod Cloud.
///
/// Serverpod Cloud runs Dart, and the ProofGate engine is TypeScript, so this
/// server is the public front door rather than the gate itself:
///
///   - it serves the dashboard as a static export, in one of two flavours:
///     `assets/web-live` (the pages read the real API in the browser) when
///     `PROOFGATE_API_URL` is set, otherwise `assets/web` (committed sample
///     data, no API);
///   - it answers the site's same-origin proxy from recorded demo answers
///     (`assets/demo-api`) when there is no upstream;
///   - with `PROOFGATE_API_URL` set it forwards `/api/**` to the real
///     ProofGate API instead.
///
/// Paths are relative to the directory the server runs from, on Cloud as well
/// as locally (`./assets/...`).
void run(List<String> args) async {
  final pod = Serverpod(args);

  final upstream = Platform.environment['PROOFGATE_API_URL'];
  final gateway = upstream != null && upstream.isNotEmpty;

  // The hosted console (docs/DEPLOY-CONSOLE.md) runs on Render: Cloud runs
  // Dart, so this front door points at it instead of serving it.
  final consoleUrl = Platform.environment['PROOFGATE_CONSOLE_URL'];
  final console = consoleUrl != null && consoleUrl.isNotEmpty;

  final liveRoot = Directory('assets/web-live');
  final demoRoot = Directory('assets/web');
  // The live export only makes sense with an API behind it; without one the
  // site would show an unreachable API instead of the sample data.
  final siteRoot = gateway && liveRoot.existsSync() ? liveRoot : demoRoot;
  final siteName = identical(siteRoot, liveRoot) ? 'live' : 'demo';

  final snapshots = DemoSnapshots.load(Directory('assets/demo-api'));
  final siteFiles = siteRoot.existsSync()
      ? siteRoot.listSync(recursive: true).whereType<File>().length
      : 0;

  pod.webServer.addRoute(ApiRoute(snapshots: snapshots, upstreamBaseUrl: upstream), '/api/**');
  // More specific than the tail wildcard below, so `/console` never falls
  // through to the static export.
  pod.webServer.addRoute(ConsoleRoute(consoleUrl: consoleUrl), '/console');
  pod.webServer.addRoute(
    HealthRoute(
      mode: gateway ? 'gateway' : 'demo',
      site: siteName,
      snapshotCount: snapshots.length,
      siteFiles: siteFiles,
    ),
    '/healthz',
  );
  // A tail wildcard: every path that is not `/api/**` or `/healthz`. Those two
  // are more specific, so they win over this one.
  pod.webServer.addRoute(SiteRoute(siteRoot), '/**');

  stdout.writeln(
    'proofgate-serverpod: mode=${gateway ? 'gateway' : 'demo'} site=$siteName '
    'siteFiles=$siteFiles demoAnswers=${snapshots.length} '
    'upstream=${gateway ? upstream : 'none'} '
    'console=${console ? consoleUrl : 'none'}',
  );

  await pod.start();
}
