import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:activeledger/activeledger.dart';
import 'package:test/test.dart';

/// Makes the file a key is first written to a [_WrittenKeyFile].
final class _KeyFileOverrides extends IOOverrides {
  final modes = <int>[];

  @override
  File createFile(String path) {
    final file = super.createFile(path);
    return path.endsWith('/key.json') ? _WrittenKeyFile(file, modes) : file;
  }
}

/// Notes its mode when the key is written, and cannot be renamed.
class _WrittenKeyFile implements File {
  _WrittenKeyFile(this._file, this._modes);

  final File _file;
  final List<int> _modes;

  @override
  String get path => _file.path;

  @override
  File get absolute => _file.absolute;

  @override
  Future<File> create({bool recursive = false, bool exclusive = false}) =>
      _file.create(recursive: recursive, exclusive: exclusive);

  @override
  Future<File> writeAsString(
    String contents, {
    FileMode mode = FileMode.write,
    Encoding encoding = utf8,
    bool flush = false,
  }) {
    _modes.add(_file.statSync().mode & 0x1ff);
    return _file.writeAsString(contents, flush: flush);
  }

  @override
  Future<File> rename(String newPath) async =>
      throw FileSystemException('rename refused', newPath);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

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

    test('keeps the existing file when it refuses to overwrite', () async {
      final first = keys.generateKey('bob');
      await keys.exportKey(first, dir.path);
      await expectLater(
        keys.exportKey(keys.generateKey('bob'), dir.path),
        throwsA(
          isA<FileSystemException>().having(
            (e) => e.message,
            'message',
            contains('already exists'),
          ),
        ),
      );
      final file = '${dir.path}/bob.json';
      expect((await keys.importKey(file)).toJson(), first.toJson());
      expect(dir.listSync(), hasLength(1));
    });

    for (final overwrite in [false, true]) {
      test('leaves nothing behind when the rename fails '
          '(overwrite: $overwrite)', () async {
        final overrides = _KeyFileOverrides();
        await IOOverrides.runWithIOOverrides(
          () => expectLater(
            keys.exportKey(
              keys.generateKey('k'),
              dir.path,
              overwrite: overwrite,
            ),
            throwsA(
              isA<FileSystemException>().having(
                (e) => e.message,
                'message',
                'rename refused',
              ),
            ),
          ),
          overrides,
        );
        expect(dir.listSync(), isEmpty);
        // The mode is set before the key is written.
        if (!Platform.isWindows) expect(overrides.modes, [0x180]);
      });
    }

    test('replaces a symbolic link and keeps the file it points to', () async {
      final key = keys.generateKey('k');
      final linked = File('${dir.path}/linked')..writeAsStringSync('kept');
      final path = '${dir.path}/k.json';
      Link(path).createSync(linked.path);
      await keys.exportKey(key, dir.path, overwrite: true);
      expect(FileSystemEntity.isLinkSync(path), isFalse);
      expect((await keys.importKey(path)).toJson(), key.toJson());
      expect(linked.readAsStringSync(), 'kept');
    }, testOn: '!windows');

    test(
      'counts a symbolic link to a missing file as an existing file',
      () async {
        final missing = File('${dir.path}/missing');
        Link('${dir.path}/k.json').createSync(missing.path);
        await expectLater(
          keys.exportKey(keys.generateKey('k'), dir.path),
          throwsA(isA<FileSystemException>()),
        );
        expect(missing.existsSync(), isFalse);
      },
      testOn: '!windows',
    );

    // chmod is looked up on PATH, which a process can only set for a child.
    for (final (description, script, message) in [
      ('is missing', null, 'chmod did not start'),
      ('fails', '#!/bin/sh\necho no modes here >&2\nexit 1\n', 'no modes here'),
    ]) {
      test('throws a FileSystemException and leaves no file when chmod '
          '$description', () async {
        final bin = Directory('${dir.path}/bin')..createSync();
        final out = Directory('${dir.path}/out')..createSync();
        if (script != null) {
          final chmod = File('${bin.path}/chmod')..writeAsStringSync(script);
          Process.runSync('chmod', ['755', chmod.path]);
        }
        final program = File('${dir.path}/export.dart')
          ..writeAsStringSync('''
import 'dart:io';
import 'package:activeledger/activeledger.dart';

Future<void> main(List<String> args) async {
  final keys = KeyHandler();
  try {
    await keys.exportKey(keys.generateKey('k'), args.single);
    print('exported');
  } on FileSystemException catch (e) {
    print('FileSystemException: \${e.message}');
  }
}
''');
        final packages = (await Isolate.packageConfig)!.toFilePath();
        final result = await Process.run(
          Platform.resolvedExecutable,
          ['--packages=$packages', program.path, out.path],
          environment: {'PATH': bin.path},
        );
        expect(
          result.stdout,
          allOf(startsWith('FileSystemException: '), contains(message)),
          reason: '${result.stderr}',
        );
        expect(out.listSync(), isEmpty);
      }, testOn: '!windows');
    }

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
