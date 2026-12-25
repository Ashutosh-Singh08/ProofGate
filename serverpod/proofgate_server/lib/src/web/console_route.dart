import 'package:serverpod/serverpod.dart';

/// `GET /console`: sends the visitor to the hosted ProofGate console.
///
/// Serverpod Cloud runs Dart and the console is a Node server that runs the
/// TypeScript analysis engine, so the console itself cannot run here. This
/// deployment is the front door: with `PROOFGATE_CONSOLE_URL` set, `/console`
/// answers `302` to that console, and without it the route says so instead of
/// pointing somewhere that does not exist.
class ConsoleRoute extends Route {
  ConsoleRoute({required this.consoleUrl}) : super(methods: const {Method.get, Method.head});

  /// Where the hosted console lives, or `null` when none is configured.
  final String? consoleUrl;

  @override
  Future<Result> handleCall(Session session, Request request) async {
    final url = consoleUrl;
    if (url == null || url.isEmpty) {
      return Response.notFound(
        headers: Headers.build((headers) {
          headers['cache-control'] = ['no-store'];
        }),
        body: Body.fromString(
          'no console is configured on this deployment',
          mimeType: MimeType.plainText,
        ),
      );
    }

    return Response.found(
      Uri.parse(url),
      headers: Headers.build((headers) {
        headers['cache-control'] = ['no-store'];
      }),
    );
  }
}
