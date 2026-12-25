import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:activeledger/activeledger.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// Connection over a real socket: an in-process HttpServer on loopback, so
/// the request the SDK actually puts on the wire and the failures a real
/// transport produces are both exercised. No external network.
class Seen {
  Seen(this.method, this.path, this.contentType, this.body);

  final String method;
  final String path;
  final String? contentType;
  final List<int> body;

  String get text => utf8.decode(body);
}

void main() {
  late HttpServer server;
  late List<Seen> requests;
  late Future<void> Function(HttpRequest) handler;

  Connection connect({http.Client? client}) =>
      Connection.fromUrl('http://127.0.0.1:${server.port}', client: client);

  setUp(() async {
    requests = [];
    handler = (request) async {
      request.response
        ..statusCode = 200
        ..write('{}');
    };
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      final body = await request.fold<List<int>>([], (a, c) => a..addAll(c));
      requests.add(
        Seen(
          request.method,
          request.uri.path,
          request.headers.contentType?.mimeType,
          body,
        ),
      );
      await handler(request);
      await request.response.close();
    });
  });

  tearDown(() => server.close(force: true));

  group('what goes on the wire', () {
    test(
      'a POST of the canonical JSON, key order kept, as UTF-8 with a JSON content type',
      () async {
        final connection = connect();
        addTearDown(connection.close);
        await connection.sendTransaction({
          'b': 1,
          'a': {
            'z': 'café',
            'y': [true, null],
          },
        });

        expect(requests, hasLength(1));
        expect(requests.single.method, 'POST');
        expect(requests.single.contentType, 'application/json');
        expect(
          requests.single.text,
          '{"b":1,"a":{"z":"café","y":[true,null]}}',
        );
      },
    );

    test('a Transaction is sent as its envelope, bytes as signed', () async {
      final ledger = Activeledger('http://127.0.0.1:${server.port}');
      addTearDown(ledger.close);
      final key = ledger.generateKey('k');
      key.identity = 'abc';
      final tx = ledger.transactions.labelledTransaction(
        key: key,
        namespace: 'default',
        contract: 'c',
        inputLabel: 'in',
        stream: 'abc',
        inputData: {'n': 1},
      );
      await ledger.send(tx);

      expect(requests.single.text, canonicalJson(tx.toJson()));
      final sent = jsonDecode(requests.single.text) as Map;
      expect(ledger.keys, isNotNull);
      expect(
        const DefaultCryptoProvider().verify(
          canonicalJson(sent[r'$tx']),
          (sent[r'$sigs'] as Map)['abc'] as String,
          key.key.publicKey,
        ),
        isTrue,
        reason: 'the node can verify what it received',
      );
    });

    test('posts to the path in the URL', () async {
      final connection = Connection.fromUrl(
        'http://127.0.0.1:${server.port}/some/path',
      );
      addTearDown(connection.close);
      await connection.sendTransaction('{}');
      expect(requests.single.path, '/some/path');
    });

    test('the host/port constructor reaches the same server', () async {
      final connection = Connection('http', '127.0.0.1', server.port);
      addTearDown(connection.close);
      await connection.sendTransaction({'x': 1});
      expect(requests.single.text, '{"x":1}');
    });
  });

  group('replies', () {
    test('a committed reply is typed', () async {
      handler = (request) async {
        request.response.write(
          jsonEncode({
            r'$umid': 'u1',
            r'$summary': {'total': 4, 'vote': 4, 'commit': 4},
            r'$streams': {
              'new': [
                {'id': 's1', 'name': 'one'},
              ],
              'updated': [
                {'id': 's2'},
              ],
            },
            r'$responses': ['hi'],
          }),
        );
      };
      final connection = connect();
      addTearDown(connection.close);
      final response = await connection.sendTransaction({'x': 1});

      expect(response.committed, isTrue);
      expect(response.umid, 'u1');
      expect(response.summary.commit, 4);
      expect(response.streams.created.single.toString(), 's1 (one)');
      expect(response.streams.updated.single.id, 's2');
      expect(response.responses, ['hi']);
    });

    test('a rejected transaction is HTTP 200 and is not committed', () async {
      handler = (request) async {
        request.response.write(
          jsonEncode({
            r'$summary': {
              'total': 4,
              'vote': 0,
              'commit': 0,
              'errors': ['Signature Incorrect'],
            },
          }),
        );
      };
      final connection = connect();
      addTearDown(connection.close);
      final response = await connection.sendTransaction({'x': 1});

      expect(response.committed, isFalse);
      expect(response.errors, ['Signature Incorrect']);
    });

    test('a reply with non-ASCII text decodes as UTF-8', () async {
      handler = (request) async {
        request.response.headers.contentType = ContentType(
          'application',
          'json',
        );
        request.response.add(
          utf8.encode(
            jsonEncode({
              r'$responses': ['naïve ☃'],
            }),
          ),
        );
      };
      final connection = connect();
      addTearDown(connection.close);
      final response = await connection.sendTransaction({'x': 1});
      expect(response.responses, ['naïve ☃']);
    });
  });

  group('HTTP error statuses', () {
    for (final status in [400, 404, 500, 503]) {
      test('$status is a LedgerHttpException with status and body', () async {
        handler = (request) async {
          request.response
            ..statusCode = status
            ..write('node said no: $status');
        };
        final connection = connect();
        addTearDown(connection.close);

        await expectLater(
          connection.sendTransaction({'x': 1}),
          throwsA(
            isA<LedgerHttpException>()
                .having((e) => e.statusCode, 'statusCode', status)
                .having((e) => e.body, 'body', 'node said no: $status')
                .having((e) => e.message, 'message', contains('HTTP $status')),
          ),
        );
      });
    }

    test('an error status with an empty body still throws', () async {
      handler = (request) async {
        request.response.statusCode = 502;
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(
          isA<LedgerHttpException>()
              .having((e) => e.statusCode, 'statusCode', 502)
              .having((e) => e.body, 'body', isEmpty),
        ),
      );
    });

    test('an error body that is not valid UTF-8 is kept, not fatal', () async {
      handler = (request) async {
        request.response
          ..statusCode = 500
          ..add([0x62, 0x61, 0x64, 0xff, 0xfe]);
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(
          isA<LedgerHttpException>().having(
            (e) => e.body,
            'body',
            startsWith('bad'),
          ),
        ),
      );
    });

    test('a 204 with no body is not a ledger response', () async {
      handler = (request) async {
        request.response.statusCode = 204;
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<ActiveledgerException>()),
      );
    });
  });

  group('transport failures', () {
    test('a refused connection is a ClientException', () async {
      // Bind to learn a free port, then close it so nothing listens there.
      final probe = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final port = probe.port;
      await probe.close(force: true);

      final connection = Connection('http', '127.0.0.1', port);
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<http.ClientException>()),
      );
    });

    test('a server that hangs up mid-reply is a ClientException', () async {
      handler = (request) async {
        final socket = await request.response.detachSocket(writeHeaders: false);
        socket.destroy();
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<http.ClientException>()),
      );
    });

    test('a truncated body is an error, not a half-read response', () async {
      handler = (request) async {
        final socket = await request.response.detachSocket(writeHeaders: false);
        socket.write(
          'HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{"\$umid":',
        );
        await socket.flush();
        socket.destroy();
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<http.ClientException>()),
      );
    });

    test('a 200 with a non-JSON body is an ActiveledgerException', () async {
      handler = (request) async {
        request.response.write('<html>proxy error</html>');
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<ActiveledgerException>()),
      );
    });

    test('a 200 with a JSON array is an ActiveledgerException', () async {
      handler = (request) async {
        request.response.write('[1,2]');
      };
      final connection = connect();
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(
          isA<ActiveledgerException>().having(
            (e) => e.message,
            'message',
            contains('Unexpected ledger response: [1,2]'),
          ),
        ),
      );
    });
  });

  group('limits', () {
    test('30 seconds unless given', () {
      expect(connect().timeout, const Duration(seconds: 30));
      expect(
        Connection('http', 'localhost', 5260).timeout,
        const Duration(seconds: 30),
      );
      expect(
        Connection('http', 'localhost', 5260, timeout: null).timeout,
        isNull,
      );
    });

    test('a node that does not answer is a TimeoutException', () async {
      final release = Completer<void>();
      handler = (request) => release.future;
      final connection = Connection.fromUrl(
        'http://127.0.0.1:${server.port}',
        timeout: const Duration(milliseconds: 200),
      );
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<TimeoutException>()),
      );
      release.complete();
    });

    test('the limit covers a reply that keeps trickling', () async {
      var stop = false;
      handler = (request) async {
        request.response.bufferOutput = false;
        while (!stop) {
          request.response.write(' ');
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      };
      final connection = Connection.fromUrl(
        'http://127.0.0.1:${server.port}',
        timeout: const Duration(milliseconds: 300),
      );
      addTearDown(connection.close);
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<TimeoutException>()),
      );
      stop = true;
    });

    test('no limit when the timeout is null', () async {
      handler = (request) async {
        await Future<void>.delayed(const Duration(milliseconds: 300));
        request.response.write('{}');
      };
      final connection = Connection.fromUrl(
        'http://127.0.0.1:${server.port}',
        timeout: null,
      );
      addTearDown(connection.close);
      expect((await connection.sendTransaction({'x': 1})).raw, isEmpty);
    });

    test('the TimeoutException carries the limit', () async {
      const limit = Duration(milliseconds: 50);
      final connection = Connection.fromUrl(
        'http://localhost',
        client: MockClient.streaming(
          (request, body) => Completer<http.StreamedResponse>().future,
        ),
        timeout: limit,
      );
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(
          isA<TimeoutException>().having((e) => e.duration, 'duration', limit),
        ),
      );
    });

    test('a reply that starts after the limit is released', () async {
      final answer = Completer<http.StreamedResponse>();
      final cancelled = Completer<void>();
      final reply = StreamController<List<int>>(onCancel: cancelled.complete);
      final connection = Connection.fromUrl(
        'http://localhost',
        client: MockClient.streaming((request, body) => answer.future),
        timeout: const Duration(milliseconds: 50),
      );
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<TimeoutException>()),
      );
      answer.complete(http.StreamedResponse(reply.stream, 200));
      await cancelled.future.timeout(const Duration(seconds: 5));
    });

    test(
      'a request that fails after the limit is not an unhandled error',
      () async {
        final answer = Completer<http.StreamedResponse>();
        final connection = Connection.fromUrl(
          'http://localhost',
          client: MockClient.streaming((request, body) => answer.future),
          timeout: const Duration(milliseconds: 50),
        );
        await expectLater(
          connection.sendTransaction({'x': 1}),
          throwsA(isA<TimeoutException>()),
        );
        answer.completeError(http.ClientException('closed'));
        await pumpEventQueue();
      },
    );

    test('a reply that stalls after the headers is released', () async {
      final cancelled = Completer<void>();
      final reply = StreamController<List<int>>(onCancel: cancelled.complete)
        ..add(utf8.encode('{'));
      final connection = Connection.fromUrl(
        'http://localhost',
        client: MockClient.streaming(
          (request, body) async => http.StreamedResponse(reply.stream, 200),
        ),
        timeout: const Duration(milliseconds: 50),
      );
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<TimeoutException>()),
      );
      await cancelled.future.timeout(const Duration(seconds: 5));
    });

    test('a reply over the size limit is not read to its end', () async {
      final cancelled = Completer<void>();
      final reply = StreamController<List<int>>(onCancel: cancelled.complete)
        ..add(Uint8List(Connection.maxReplyBytes))
        ..add(Uint8List(1));
      final client = MockClient.streaming(
        (request, body) async => http.StreamedResponse(reply.stream, 200),
      );
      await expectLater(
        connect(client: client).sendTransaction({'x': 1}),
        throwsA(isA<ActiveledgerException>()),
      );
      await cancelled.future.timeout(const Duration(seconds: 5));
    });

    test('the size limit is 32 MB', () {
      expect(Connection.maxReplyBytes, 32 * 1024 * 1024);
    });

    for (final (size, accepted) in [
      (Connection.maxReplyBytes, true),
      (Connection.maxReplyBytes + 1, false),
    ]) {
      test('a reply of $size bytes: accepted $accepted', () async {
        final client = MockClient.streaming(
          (request, body) async => http.StreamedResponse(
            Stream.fromIterable([
              utf8.encode('{}'),
              Uint8List(size - 2)..fillRange(0, size - 2, 0x20),
            ]),
            200,
          ),
        );
        final sent = connect(client: client).sendTransaction({'x': 1});
        if (accepted) {
          expect((await sent).raw, isEmpty);
        } else {
          await expectLater(
            sent,
            throwsA(
              isA<ActiveledgerException>().having(
                (e) => e.message,
                'message',
                contains('larger than'),
              ),
            ),
          );
        }
      });
    }
  });

  group('connection lifetime', () {
    test('close releases its own client: further sends fail', () async {
      final connection = connect();
      await connection.sendTransaction({'x': 1});
      connection.close();
      await expectLater(
        connection.sendTransaction({'x': 1}),
        throwsA(isA<http.ClientException>()),
      );
      expect(requests, hasLength(1));
    });

    test('a client passed in survives close and keeps working', () async {
      final client = http.Client();
      addTearDown(client.close);
      final connection = connect(client: client);
      connection.close();
      await connection.sendTransaction({'x': 1});
      expect(requests, hasLength(1));
    });

    test('concurrent sends each get their own reply', () async {
      handler = (request) async {
        request.response.write(jsonEncode({r'$umid': 'echo'}));
      };
      final connection = connect();
      addTearDown(connection.close);
      final responses = await Future.wait([
        for (var i = 0; i < 8; i++) connection.sendTransaction({'i': i}),
      ]);
      expect(responses.map((r) => r.umid), everyElement('echo'));
      expect(requests.map((r) => r.text).toSet(), {
        for (var i = 0; i < 8; i++) '{"i":$i}',
      });
    });
  });

  group('onboardKey against a real socket', () {
    test('sets the identity from the created stream', () async {
      handler = (request) async {
        request.response.write(
          jsonEncode({
            r'$summary': {'total': 1, 'vote': 1, 'commit': 1},
            r'$streams': {
              'new': [
                {'id': 'identity-1'},
              ],
            },
          }),
        );
      };
      final ledger = Activeledger('http://127.0.0.1:${server.port}');
      addTearDown(ledger.close);
      final key = ledger.generateKey('me', type: KeyType.mlDsa65);
      await ledger.onboard(key);

      expect(key.identity, 'identity-1');
      final sent = jsonDecode(requests.single.text) as Map;
      expect((sent[r'$sigs'] as Map).keys, ['me']);
      expect(sent[r'$selfsign'], isTrue);
    });

    test('a rejected onboarding names the ledger errors', () async {
      handler = (request) async {
        request.response.write(
          jsonEncode({
            r'$summary': {
              'errors': ['already exists'],
            },
          }),
        );
      };
      final ledger = Activeledger('http://127.0.0.1:${server.port}');
      addTearDown(ledger.close);
      final key = ledger.generateKey('me');
      await expectLater(
        ledger.onboard(key),
        throwsA(
          isA<OnboardException>().having(
            (e) => e.message,
            'message',
            contains('already exists'),
          ),
        ),
      );
      expect(key.identity, isNull);
    });
  });
}
