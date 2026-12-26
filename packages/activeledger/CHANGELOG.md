# Changelog

## Unreleased

### Changed behaviour

- **`exportKey` writes the key file with mode 0600** (owner read and write only) on Linux, macOS and Android, also when it overwrites a file. Overwriting puts a new file in place of the old one, so a symbolic link at that path is replaced, not followed. Overwriting needs permission to create files in the folder. Exporting on these systems needs the `chmod` command and a filesystem with Unix modes, and throws a `FileSystemException` without them. What to do: if another user account reads the file, change its mode after exporting.
- **`exportKey` refuses a file name that contains `/` or `\`, or is `.` or `..`**, with an `ArgumentError`. What to do: put the directory in `location`, and pass `name` when the key's own name contains one of these.
- **`Connection` allows 30 seconds for an exchange**, from sending the request to the end of the reply, then throws a `TimeoutException`. What to do: pass `timeout` for another limit, or `timeout: null` for none.
- **A reply body over 32 MB (`Connection.maxReplyBytes`) throws `ActiveledgerException`.**
- `labelledTransaction` and `buildOnboardKeyTx` throw `ArgumentError` for an empty `contract`, and `labelledTransaction` for an output whose `$stream` is not a string.
- The error for a recovery phrase word that is not in the wordlist gives the word's position, not the word.

### Fixed

- **Object keys that are array indexes are written first, in ascending numeric order**, as JavaScript's `JSON.stringify` writes them. The node verifies against its own `JSON.stringify` of the `$tx` it parsed, so a payload such as `{'b': 1, '2': 2}` was signed in an order the node never sees and refused as 1220 "Signature Incorrect". Checked against the new `vectors/key-order-vectors.json`.

### Added

- `Connection` has a `timeout` field and constructor parameter (`Connection.defaultTimeout` is 30 seconds).
- `labelledTransaction` takes `expire` (`$tx.$expire`), `leader` (`$tx.$leader`) and `territoriality` (`$territoriality` on the envelope, unsigned). `Transaction` has a `territoriality` field.

### Documentation

- The README no longer says there is no read API: it points to the node's `POST /a/stream` and `GET /a/status`.

## 1.1.0

### Changed behaviour

- **A reply is committed only if it is a 2xx JSON object with a `$summary` object whose `errors` are absent or empty.** A `{}` body or any body without `$summary` is not committed, and `commit > 0` is no longer required. A ledger rejection delivered as HTTP 200 still reports not committed. A 2xx body that is not JSON now throws `ActiveledgerException` instead of `FormatException`. What to do: catch `ActiveledgerException` where you caught `FormatException` around `sendTransaction`.
- **`onboardKey` throws `OnboardException` when the reply did not commit**, even if a stream id is present, matching the JavaScript, PHP and Swift SDKs. The identity is left unset. What to do: handle the exception, or check the ledger errors it carries.
- **`Key.fromJson` and `importKey` check that the public key belongs to the private key** (secp256k1: the public key derived from the scalar; ml-dsa-65: a sign and verify round trip). A mismatch throws `FormatException`. What to do: re-export key files that were assembled by hand.
- **secp256k1 public keys are validated as points** (coordinates below p, on the curve, not infinity). Off-curve points that were accepted before are rejected by `fromPublic`, `fromKeys` and `verify`.

### Fixed

- A valid base64 post-quantum key whose text begins `0x` (about 1 in 4096 ML-DSA and Falcon keys) was rejected as hex. Base64 is now tried first.
- `LedgerResponse` accessors (`umid`, `responses`, summary numbers, stream references) threw a cast error on wrongly typed fields; they now return null or empty.

### Tests and CI

- Unit tests for responses, the connection against an in-process loopback server, envelopes, key files, DER and the Falcon add-on boundary.
- `scripts/smoke.dart` (a throwaway consumer package using path dependencies) runs in CI.
- The README links to the hosted documentation.

## 1.0.0

- Initial release.
- Port of the JavaScript SDK 2.5: `KeyHandler`, `TransactionHandler`,
  `PayloadHandler`, `Connection` and `Recovery`. No events client: events
  are served on the node's host only.
- secp256k1 (RFC 6979, low-S), ML-DSA-65 in pure Dart, and legacy RSA / PEM
  keys for signing and verifying.
- Falcon-512 via the `activeledger_falcon` add-on and the `PostQuantum`
  registry; `KeyType.preferredPostQuantum` picks the best available.
- `canonicalJson` reproduces JavaScript's `JSON.stringify` byte for byte.
- Tested against the JavaScript SDK's cross-language vectors and a live
  four-node network.
