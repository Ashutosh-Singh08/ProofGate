import 'dart:io';

import 'src/generated/serverpod.dart';
import 'src/web/api_route.dart';
import 'src/web/demo_snapshots.dart';
import 'src/web/health_route.dart';
import 'src/web/site_route.dart';

/// The ProofGate deployment on Serverpod Cloud.
///
/// Serverpod Cloud runs Dart, and the ProofGate engine is TypeScript, so this
/// server is the public front door rather than the gate itself:
///
///   - it serves the dashboard (`assets/web`, a static export in demo mode);
///   - it answers the site's same-origin proxy from recorded demo answers
///     (`assets/demo-api`);
///   - with `PROOFGATE_API_URL` set it forwards `/api/**` to the real
///     ProofGate API instead.
///
/// Paths are relative to the directory the server runs from, on Cloud as well
/// as locally (`./assets/...`).
void run(List<String> args) async {
  final pod = Serverpod(args);

  final siteRoot = Directory('assets/web');
  final snapshots = DemoSnapshots.load(Directory('assets/demo-api'));
  final upstream = Platform.environment['PROOFGATE_API_URL'];
  final gateway = upstream != null && upstream.isNotEmpty;
  final siteFiles = siteRoot.existsSync()
      ? siteRoot.listSync(recursive: true).whereType<File>().length
      : 0;

  pod.webServer.addRoute(ApiRoute(snapshots: snapshots, upstreamBaseUrl: upstream), '/api/**');
  pod.webServer.addRoute(
    HealthRoute(mode: gateway ? 'gateway' : 'demo', snapshotCount: snapshots.length, siteFiles: siteFiles),
    '/healthz',
  );
  // A tail wildcard: every path that is not `/api/**` or `/healthz`. Those two
  // are more specific, so they win over this one.
  pod.webServer.addRoute(SiteRoute(siteRoot), '/**');

  stdout.writeln(
    'proofgate-serverpod: mode=${gateway ? 'gateway' : 'demo'} '
    'siteFiles=$siteFiles demoAnswers=${snapshots.length} '
    'upstream=${gateway ? upstream : 'none'}',
  );

  await pod.start();
}
