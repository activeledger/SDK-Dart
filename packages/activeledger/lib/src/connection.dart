import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'canonical.dart';
import 'errors.dart';
import 'transaction.dart';

/// A connection to one Activeledger node.
///
/// ```dart
/// final connection = Connection('http', 'localhost', 5260);
/// // or
/// final connection = Connection.fromUrl('http://localhost:5260');
/// ```
///
/// [timeout] is for the whole exchange, from sending the request to the end
/// of the reply: 30 seconds unless given, or no limit when null.
class Connection {
  /// A connection to `protocol://address:port`.
  Connection(
    String protocol,
    String address,
    Object port, {
    http.Client? client,
    Duration? timeout = defaultTimeout,
  }) : this.fromUrl(
         '$protocol://$address:$port',
         client: client,
         timeout: timeout,
       );

  /// A connection to the node at [url].
  Connection.fromUrl(
    String url, {
    http.Client? client,
    this.timeout = defaultTimeout,
  }) : baseUri = Uri.parse(url),
       _client = client ?? http.Client(),
       _ownsClient = client == null {
    if (!baseUri.hasScheme ||
        !(baseUri.isScheme('http') || baseUri.isScheme('https'))) {
      throw ArgumentError.value(
        url,
        'url',
        'must start with http:// or https://',
      );
    }
  }

  /// The [timeout] used when none is given.
  static const Duration defaultTimeout = Duration(seconds: 30);

  /// The largest reply body accepted, in bytes (32 MB).
  static const int maxReplyBytes = 32 * 1024 * 1024;

  /// How long one exchange may take, or null for no limit.
  final Duration? timeout;

  /// The node's address.
  final Uri baseUri;

  final http.Client _client;
  final bool _ownsClient;

  /// Sends a transaction and returns the ledger's response.
  ///
  /// Accepts a [Transaction] or an already-built envelope map. The body is
  /// serialised with [canonicalJson], so the `$tx` the node receives is
  /// byte-identical to the one that was signed.
  ///
  /// **A rejected transaction is HTTP 200.** Check
  /// [LedgerResponse.committed], never only that this did not throw. This
  /// throws a [LedgerHttpException] for a non-2xx status, and an
  /// [ActiveledgerException] for a 2xx body that is not a JSON object or a
  /// body over [maxReplyBytes].
  ///
  /// Throws a [TimeoutException] after [timeout]. The node may still have
  /// processed the transaction: set `$expire` on anything you might retry.
  Future<LedgerResponse> sendTransaction(Object transaction) async {
    final body = transaction is Transaction
        ? canonicalJson(transaction.toJson())
        : transaction is String
        ? transaction
        : canonicalJson(transaction);
    final (status, bytes) = await _post(utf8.encode(body));
    final text = utf8.decode(bytes, allowMalformed: true);
    if (status < 200 || status >= 300) {
      throw LedgerHttpException(status, text);
    }
    final Object? decoded;
    try {
      decoded = jsonDecode(text);
    } on FormatException {
      throw ActiveledgerException('Unexpected ledger response: $text');
    }
    if (decoded is! Map) {
      throw ActiveledgerException('Unexpected ledger response: $text');
    }
    return LedgerResponse(decoded.cast<String, Object?>());
  }

  /// Posts [body] and reads the reply, within [timeout] and [maxReplyBytes].
  Future<(int, Uint8List)> _post(List<int> body) async {
    final elapsed = Stopwatch()..start();
    Future<T> limited<T>(Future<T> step) {
      final limit = timeout;
      return limit == null
          ? step
          : step.timeout(
              limit - elapsed.elapsed,
              onTimeout: () => throw TimeoutException(
                'The ledger did not finish replying in time',
                limit,
              ),
            );
    }

    final request = http.Request('POST', baseUri)
      ..headers['Content-Type'] = 'application/json'
      ..bodyBytes = body;
    final sending = _client.send(request);
    final http.StreamedResponse response;
    try {
      response = await limited(sending);
    } on TimeoutException {
      // Release the socket if the reply turns up later.
      unawaited(
        sending
            .then<void>((late) => late.stream.listen(null).cancel())
            .catchError((_) {}),
      );
      rethrow;
    }

    final chunks = StreamIterator(response.stream);
    final bytes = BytesBuilder(copy: false);
    try {
      while (await limited(chunks.moveNext())) {
        bytes.add(chunks.current);
        if (bytes.length > maxReplyBytes) {
          throw ActiveledgerException(
            'The reply is larger than $maxReplyBytes bytes',
          );
        }
      }
    } finally {
      unawaited(chunks.cancel().catchError((_) {}));
    }
    return (response.statusCode, bytes.takeBytes());
  }

  /// Closes the underlying HTTP client, if this connection created it.
  void close() {
    if (_ownsClient) _client.close();
  }
}

/// The ledger's reply to a submitted transaction.
class LedgerResponse {
  LedgerResponse(this.raw);

  /// The decoded JSON, for anything the typed getters do not cover.
  final Map<String, Object?> raw;

  /// The transaction's unique id.
  String? get umid {
    final value = raw[r'$umid'];
    return value is String ? value : null;
  }

  /// Consensus totals.
  LedgerSummary get summary => LedgerSummary(_map(raw[r'$summary']));

  /// Streams created and updated.
  LedgerStreams get streams => LedgerStreams(_map(raw[r'$streams']));

  /// Values a contract returned with `returnToRemote`. This is how state is
  /// read: name the streams in `$r` and have the contract hand values back.
  List<Object?> get responses {
    final value = raw[r'$responses'];
    return value is List ? value.cast<Object?>() : const [];
  }

  /// The echoed transaction, when the node runs in debug mode.
  Object? get debug => raw[r'$debug'];

  /// Errors the network reported. Non-empty means the transaction did NOT
  /// commit, even though the HTTP status was 200. Empty does not mean it
  /// did: see [committed].
  List<String> get errors => summary.errors;

  /// Whether the transaction committed: the reply has a `$summary` object
  /// and its `errors` are absent or empty. A reply with no `$summary` (a
  /// `{}`, say) is not a ledger answer, so it is not committed.
  bool get committed {
    final summary = raw[r'$summary'];
    if (summary is! Map) return false;
    final errors = summary['errors'];
    return errors == null || (errors is List && errors.isEmpty);
  }

  Object? operator [](String key) => raw[key];

  @override
  String toString() => jsonEncode(raw);

  static Map<String, Object?> _map(Object? value) =>
      value is Map ? value.cast<String, Object?>() : const {};
}

/// `$summary`: how many nodes took part, voted and committed.
class LedgerSummary {
  LedgerSummary(this.raw);

  final Map<String, Object?> raw;

  int? get total => _int(raw['total']);
  int? get vote => _int(raw['vote']);
  int? get commit => _int(raw['commit']);

  static int? _int(Object? value) => value is num ? value.toInt() : null;

  List<String> get errors {
    final value = raw['errors'];
    if (value == null) return const [];
    if (value is! List) return [value is String ? value : jsonEncode(value)];
    return [for (final e in value) e is String ? e : jsonEncode(e)];
  }
}

/// `$streams`: stream ids the transaction created and updated.
class LedgerStreams {
  LedgerStreams(this.raw);

  final Map<String, Object?> raw;

  /// Streams created - `$streams.new`. The first one after onboarding is the
  /// new identity.
  List<StreamRef> get created => _refs(raw['new']);

  /// Streams updated - `$streams.updated`.
  List<StreamRef> get updated => _refs(raw['updated']);

  static List<StreamRef> _refs(Object? value) => value is List
      ? [
          for (final item in value)
            if (item is Map && item['id'] is String)
              StreamRef(
                item['id'] as String,
                item['name'] is String ? item['name'] as String : null,
              ),
        ]
      : const [];
}

/// A stream id and its name.
class StreamRef {
  const StreamRef(this.id, this.name);

  final String id;
  final String? name;

  @override
  String toString() => name == null ? id : '$id ($name)';
}
