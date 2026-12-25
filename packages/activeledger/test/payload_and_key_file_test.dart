import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:activeledger/activeledger.dart';
import 'package:test/test.dart';

void main() {
  final keys = KeyHandler();
  final payloads = PayloadHandler();

  group('PayloadHandler', () {
    for (final type in [KeyType.secp256k1, KeyType.mlDsa65]) {
      test('${type.wire}: sign and verify an object', () {
        final key = keys.generateKey('k', type: type);
        final order = {'pair': 'VNR/USDT', 'side': 'sell', 'amount': 1.5};
        final signature = payloads.sign(order, key);
        expect(
          payloads.verify(order, signature, key.publicKey, type: type),
          isTrue,
        );
        expect(
          payloads.verify(
            payloads.canonical(order),
            signature,
            key.publicKey,
            type: type,
          ),
          isTrue,
        );
      });
    }

    test('key order matters', () {
      final key = keys.generateKey('k');
      final signature = payloads.sign({
        'pair': 'VNR/USDT',
        'side': 'sell',
      }, key);
      expect(
        payloads.verify(
          {'side': 'sell', 'pair': 'VNR/USDT'},
          signature,
          key.publicKey,
        ),
        isFalse,
      );
    });

    test('malformed input verifies false', () {
      expect(payloads.verify('x', '???', 'garbage'), isFalse);
      expect(payloads.verify(Object(), 'AAAA', 'garbage'), isFalse);
    });
  });

  group('key files', () {
    late Directory dir;
    setUp(() async => dir = await Directory.systemTemp.createTemp('al-keys'));
    tearDown(() => dir.delete(recursive: true));

    test('export and import round-trip', () async {
      final key = keys.generateBip39Key('alice', type: KeyType.mlDsa65)
        ..identity = 'stream';
      await keys.exportKey(key, dir.path);
      final back = await keys.importKey('${dir.path}/alice.json');
      expect(back.toJson(), key.toJson());
    });

    test('refuses to overwrite unless asked', () async {
      final key = keys.generateKey('bob');
      await keys.exportKey(key, dir.path);
      await expectLater(
        keys.exportKey(key, dir.path),
        throwsA(isA<FileSystemException>()),
      );
      await keys.exportKey(key, '${dir.path}/', overwrite: true, name: 'bob');
    });

    test(
      'the file is readable by its owner only, also when overwritten',
      () async {
        final key = keys.generateKey('dave');
        final file = File('${dir.path}/dave.json');
        int mode() => file.statSync().mode & 0x1ff;

        await keys.exportKey(key, dir.path);
        expect(mode(), 0x180); // 0600

        Process.runSync('chmod', ['644', file.path]);
        final before = file.readAsStringSync();
        final earlier = file.openSync();
        await keys.exportKey(key, dir.path, overwrite: true);
        expect(mode(), 0x180);
        // A new file took the name: the earlier one was not written to.
        final other = keys.generateKey('dave');
        await keys.exportKey(other, dir.path, overwrite: true);
        expect(utf8.decode(earlier.readSync(earlier.lengthSync())), before);
        earlier.closeSync();
        await keys.exportKey(key, dir.path, overwrite: true);
        // Nothing else is left in the folder.
        expect(dir.listSync().map((e) => e.path), [file.path]);
        expect((await keys.importKey(file.path)).toJson(), key.toJson());
      },
      testOn: '!windows',
    );

    test('refuses a name that is not a plain file name', () async {
      for (final name in ['../eve', 'a/b', r'a\b', '/eve', '.', '..']) {
        await expectLater(
          keys.exportKey(keys.generateKey(name), dir.path),
          throwsArgumentError,
          reason: name,
        );
        await expectLater(
          keys.exportKey(keys.generateKey('eve'), dir.path, name: name),
          throwsArgumentError,
          reason: name,
        );
      }
      expect(dir.listSync(), isEmpty);
      await keys.exportKey(keys.generateKey('a/b'), dir.path, name: 'ab');
      expect(File('${dir.path}/ab.json').existsSync(), isTrue);
    });

    test('creates the directory when asked', () async {
      final key = keys.generateKey('carol');
      final nested = '${dir.path}/a/b';
      await expectLater(
        keys.exportKey(key, nested),
        throwsA(isA<FileSystemException>()),
      );
      await keys.exportKey(key, nested, createDir: true);
      expect(File('$nested/carol.json').existsSync(), isTrue);
    });

    test('imports the JavaScript SDK key file shape', () async {
      final file = File('${dir.path}/js.json');
      final pair = keys
          .generateKeyFromSeed('js', Uint8List.fromList(List.filled(32, 0x11)))
          .key;
      await file.writeAsString(
        jsonEncode({
          'key': {
            'prv': {'pkcs8pem': pair.privateKey},
            'pub': {'pkcs8pem': pair.publicKey},
          },
          'name': 'js',
          'type': 'secp256k1',
          'identity': 'abc',
        }),
      );
      final key = await keys.importKey(file.path);
      expect(key.name, 'js');
      expect(key.type, KeyType.secp256k1);
      expect(key.identity, 'abc');
      expect(key.key.privateKey, '0x${'11' * 32}');
    });
  });
}
