// Creating a passkey through the in-package channel (aodex#1811). Unlike an
// assertion, a registration signs nobody in, so the app may carry it to its
// own server; that is why this class is exported and the authenticator is not.
//
// TEST LIST:
//   C1  the creation options cross the channel as the five frozen keys
//   C2  a full reply becomes the WebAuthn registration JSON, bytes untouched
//   C3  a reply missing any field is `failed`
//   C4  every error code maps to the closed reasons; no OS text survives
//   C5  options missing rp id, challenge, user id or user name never reach the
//       channel
//   C6  Android and web answer unsupported without a call
//   C7  an app without the native half answers unsupported
//   C8  the device's biometry is named from a closed set; anything else,
//       another platform or no native half is none
//   C9  the passkeys the account has cross as ids; an empty or absent list
//       sends no key; a malformed list never reaches the channel
//
// Telling the device a passkey is gone (aodex#1837, iOS 26):
//   R1  the relying party and credential id cross as `reportUnknownCredential`
//       with exactly those two keys, the id untouched
//   R2  the native half's answer is reported; any error code, or no native
//       half, is not reported, and nothing throws
//   R3  an empty relying party or credential id never reaches the channel
//   R4  Android and web answer not reported without a call
//
// Every fixture is hand-written; the values carry `-` and `_` so a wrong
// alphabet or a padding "fix" fails C2.

import 'dart:convert';

import 'package:eden_platform_flutter/eden_platform.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('eden_platform_flutter/aoid_passkey');
const _onIos = AoidPasskeyCreator(isWeb: false, platform: TargetPlatform.iOS);

Map<String, dynamic> _options() => <String, dynamic>{
  'rp': {'id': 'auth.aocyber.ai', 'name': 'AOCyber'},
  'challenge': 'Y3JlYXRlLW1l-_w',
  'user': {
    'id': 'dXNlci1oYW5kbGUtXy0_-w',
    'name': 'ada@fake-aoid.test',
    'displayName': 'ada@fake-aoid.test',
  },
  'authenticatorSelection': {
    'residentKey': 'required',
    'userVerification': 'preferred',
  },
  'timeout': 300000,
};

const _reply = <String, Object?>{
  'credentialId': 'AQID-_cred_ID-4',
  'clientDataJSON': 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0-_A',
  'attestationObject': 'o2NmbXRkbm9uZWdhdHRTdG10-_g',
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final calls = <MethodCall>[];
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  void native(Future<Object?> Function(MethodCall) handler) =>
      messenger.setMockMethodCallHandler(_channel, (call) {
        calls.add(call);
        return handler(call);
      });

  setUp(calls.clear);
  tearDown(() => messenger.setMockMethodCallHandler(_channel, null));

  test('C1 the options cross as the frozen keys', () async {
    native((_) async => _reply);
    await _onIos.create(_options());
    expect(calls.single.method, 'createCredential');
    expect(calls.single.arguments, {
      'rpId': 'auth.aocyber.ai',
      'challenge': 'Y3JlYXRlLW1l-_w',
      'userId': 'dXNlci1oYW5kbGUtXy0_-w',
      'userName': 'ada@fake-aoid.test',
      'userVerification': 'preferred',
    });
  });

  test('C9 the passkeys the account has are excluded', () async {
    native((_) async => _reply);
    await _onIos.create(
      _options()
        ..['excludeCredentials'] = [
          {'type': 'public-key', 'id': 'dHdvLXN0ZXA-_w'},
          {
            'type': 'public-key',
            'id': 'b3RoZXI',
            'transports': ['usb'],
          },
        ],
    );
    expect((calls.single.arguments as Map)['excludedCredentialIds'], [
      'dHdvLXN0ZXA-_w',
      'b3RoZXI',
    ]);

    for (final none in <Object?>[null, <Object?>[]]) {
      calls.clear();
      await _onIos.create(_options()..['excludeCredentials'] = none);
      expect(
        calls.single.arguments as Map,
        isNot(contains('excludedCredentialIds')),
      );
    }

    // Dropping an entry could overwrite the passkey it names.
    calls.clear();
    for (final bad in <Object?>[
      'dHdv',
      [7],
      [
        {'type': 'public-key'},
      ],
      [
        {'id': 'dHdv'},
        {'id': ''},
      ],
    ]) {
      expect(
        await _reason(_onIos, _options()..['excludeCredentials'] = bad),
        AoidPasskeyCreationFailure.failed,
        reason: '$bad',
      );
    }
    expect(calls, isEmpty);
  });

  test('C2 the reply becomes the registration JSON, bytes untouched', () async {
    native((_) async => _reply);
    final created = await _onIos.create(_options()) as AoidPasskeyCreated;
    expect(jsonDecode(created.registrationJson), {
      'id': 'AQID-_cred_ID-4',
      'rawId': 'AQID-_cred_ID-4',
      'type': 'public-key',
      'authenticatorAttachment': 'platform',
      'response': {
        'clientDataJSON': 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0-_A',
        'attestationObject': 'o2NmbXRkbm9uZWdhdHRTdG10-_g',
        'transports': ['internal'],
      },
      'clientExtensionResults': <String, Object?>{},
    });
    expect('$created', isNot(contains('o2Nm')), reason: 'nothing to log');
  });

  test('C3 a reply missing any field is failed', () async {
    for (final key in _reply.keys) {
      for (final bad in <Object?>[null, '', 7]) {
        native((_) async => {..._reply, key: bad});
        expect(
          await _reason(_onIos, _options()),
          AoidPasskeyCreationFailure.failed,
          reason: '$key=$bad',
        );
      }
    }
    native((_) async => null);
    expect(
      await _reason(_onIos, _options()),
      AoidPasskeyCreationFailure.failed,
    );
  });

  test('C4 error codes map to the closed reasons', () async {
    const table = {
      'cancelled': AoidPasskeyCreationFailure.cancelled,
      'not_associated': AoidPasskeyCreationFailure.notAssociated,
      'unsupported': AoidPasskeyCreationFailure.unsupported,
      'already_exists': AoidPasskeyCreationFailure.alreadyExists,
      'busy': AoidPasskeyCreationFailure.failed,
      'no_window': AoidPasskeyCreationFailure.failed,
      'invented_later': AoidPasskeyCreationFailure.failed,
    };
    for (final MapEntry(key: code, value: want) in table.entries) {
      native(
        (_) async => throw PlatformException(code: code, message: 'OS text'),
      );
      expect(await _reason(_onIos, _options()), want, reason: code);
    }
  });

  test('C5 incomplete options never reach the channel', () async {
    native((_) async => _reply);
    final broken = [
      _options()..remove('rp'),
      _options()..['rp'] = {'id': ''},
      _options()..remove('challenge'),
      _options()..remove('user'),
      _options()..['user'] = {'id': 'dQ'},
      _options()..['user'] = {'name': 'ada'},
    ];
    for (final options in broken) {
      expect(await _reason(_onIos, options), AoidPasskeyCreationFailure.failed);
    }
    expect(calls, isEmpty);
  });

  test('C6 Android and web are unsupported without a call', () async {
    native((_) async => _reply);
    for (final creator in const [
      AoidPasskeyCreator(isWeb: false, platform: TargetPlatform.android),
      AoidPasskeyCreator(isWeb: true, platform: TargetPlatform.iOS),
    ]) {
      expect(await creator.isSupported(), isFalse);
      expect(
        await _reason(creator, _options()),
        AoidPasskeyCreationFailure.unsupported,
      );
    }
    expect(calls, isEmpty);
  });

  test('C8 the biometry is a closed set', () async {
    const table = <Object?, AoidBiometry>{
      'faceID': AoidBiometry.faceId,
      'touchID': AoidBiometry.touchId,
      'opticID': AoidBiometry.opticId,
      'none': AoidBiometry.none,
      'invented_later': AoidBiometry.none,
      null: AoidBiometry.none,
    };
    for (final MapEntry(key: reply, value: want) in table.entries) {
      native((_) async => reply);
      expect(await _onIos.biometry(), want, reason: '$reply');
    }
    native((_) async => throw PlatformException(code: 'failed'));
    expect(await _onIos.biometry(), AoidBiometry.none);
    messenger.setMockMethodCallHandler(_channel, null);
    expect(await _onIos.biometry(), AoidBiometry.none);
    calls.clear();
    native((_) async => 'faceID');
    const android = AoidPasskeyCreator(
      isWeb: false,
      platform: TargetPlatform.android,
    );
    expect(await android.biometry(), AoidBiometry.none);
    expect(calls, isEmpty);
  });

  test('R1 a removed passkey crosses as rpId and credentialId', () async {
    native((_) async => true);
    await _onIos.reportRemoved(
      rpId: 'auth.aocyber.ai',
      credentialId: 'AQID-_cred_ID-4',
    );
    expect(calls.single.method, 'reportUnknownCredential');
    expect(calls.single.arguments, {
      'rpId': 'auth.aocyber.ai',
      'credentialId': 'AQID-_cred_ID-4',
    });
  });

  test(
    'R2 the answer is reported; an error or no native half is not',
    () async {
      native((_) async => true);
      expect(
        await _onIos.reportRemoved(rpId: 'auth.aocyber.ai', credentialId: 'AQ'),
        isTrue,
      );
      for (final code in ['unsupported', 'failed', 'invalid_options']) {
        native(
          (_) async => throw PlatformException(code: code, message: 'OS text'),
        );
        expect(
          await _onIos.reportRemoved(
            rpId: 'auth.aocyber.ai',
            credentialId: 'AQ',
          ),
          isFalse,
          reason: code,
        );
      }
      native((_) async => null);
      expect(
        await _onIos.reportRemoved(rpId: 'auth.aocyber.ai', credentialId: 'AQ'),
        isFalse,
      );
      messenger.setMockMethodCallHandler(_channel, null);
      expect(
        await _onIos.reportRemoved(rpId: 'auth.aocyber.ai', credentialId: 'AQ'),
        isFalse,
      );
    },
  );

  test(
    'R3 an empty rp id or credential id never reaches the channel',
    () async {
      native((_) async => true);
      expect(await _onIos.reportRemoved(rpId: '', credentialId: 'AQ'), isFalse);
      expect(
        await _onIos.reportRemoved(rpId: 'auth.aocyber.ai', credentialId: ''),
        isFalse,
      );
      expect(calls, isEmpty);
    },
  );

  test('R4 Android and web are not reported without a call', () async {
    native((_) async => true);
    for (final creator in const [
      AoidPasskeyCreator(isWeb: false, platform: TargetPlatform.android),
      AoidPasskeyCreator(isWeb: true, platform: TargetPlatform.iOS),
    ]) {
      expect(
        await creator.reportRemoved(
          rpId: 'auth.aocyber.ai',
          credentialId: 'AQ',
        ),
        isFalse,
      );
    }
    expect(calls, isEmpty);
  });

  test('C7 no native half linked is unsupported', () async {
    expect(await _onIos.isSupported(), isFalse);
    expect(
      await _reason(_onIos, _options()),
      AoidPasskeyCreationFailure.unsupported,
    );
  });
}

Future<AoidPasskeyCreationFailure> _reason(
  AoidPasskeyCreator creator,
  Map<String, dynamic> options,
) async => (await creator.create(options) as AoidPasskeyNotCreated).reason;
