// Creating a passkey on this device for the signed-in user.
//
// EXPORTED, unlike lib/src/aoid/passkey/. An ASSERTION signs somebody in, so it
// never enters app code. A REGISTRATION signs nobody in: it is a public key and
// proof that this device holds the private one, and only the account that asked
// for it can use it. The app carries it to its own server, which relays it to
// AOID (`POST /account/mfa/passkeys/{id}/finish`).

import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../passkey/aoid_platform_passkey_authenticator.dart';

/// Why no passkey was created. Closed, and free of OS text.
enum AoidPasskeyCreationFailure {
  /// The user dismissed the system sheet.
  cancelled,

  /// The app is not associated with the relying party's domain.
  notAssociated,

  /// No platform passkeys here: web, Android, an OS below iOS 16 / macOS 13,
  /// or the native half is not linked. Also iOS before 17.4 / macOS before 13.5
  /// when the account already has a passkey: those cannot be told not to
  /// overwrite it.
  unsupported,

  /// This device already holds one of the account's passkeys; it was left
  /// alone. iOS 18 / macOS 15 and later say so; earlier ones answer [failed].
  alreadyExists,

  /// Anything else.
  failed,
}

/// What the device unlocks a passkey with, so an app can name it correctly.
/// [none] covers no biometry, none enrolled and unknown: say "passkey".
enum AoidBiometry { faceId, touchId, opticId, none }

/// What [AoidPasskeyCreator.create] answers.
sealed class AoidPasskeyCreation {
  const AoidPasskeyCreation();
}

/// The passkey exists on the device. It signs nobody in until AOID accepts
/// [registrationJson].
final class AoidPasskeyCreated extends AoidPasskeyCreation {
  const AoidPasskeyCreated(this.registrationJson);

  /// The WebAuthn registration response (`navigator.credentials.create()` JSON).
  final String registrationJson;

  @override
  String toString() => 'AoidPasskeyCreated';
}

final class AoidPasskeyNotCreated extends AoidPasskeyCreation {
  const AoidPasskeyNotCreated(this.reason);

  final AoidPasskeyCreationFailure reason;

  @override
  String toString() => 'AoidPasskeyNotCreated(${reason.name})';
}

/// Creates platform passkeys over the in-package iOS/macOS channel.
///
/// The bytes the OS produced are placed into the JSON verbatim: never decoded
/// or re-encoded (see [AoidPlatformPasskeyAuthenticator]).
class AoidPasskeyCreator {
  /// All parameters are test seams; production code passes none.
  const AoidPasskeyCreator({bool isWeb = kIsWeb, TargetPlatform? platform})
    : _onWeb = isWeb,
      _platformOverride = platform;

  static const _channel = MethodChannel('eden_platform_flutter/aoid_passkey');

  final bool _onWeb;
  final TargetPlatform? _platformOverride;

  bool get _reachesNative {
    final platform = _platformOverride ?? defaultTargetPlatform;
    return !_onWeb &&
        (platform == TargetPlatform.iOS || platform == TargetPlatform.macOS);
  }

  /// The biometry set up on this device. Never prompts.
  Future<AoidBiometry> biometry() async {
    if (!_reachesNative) return AoidBiometry.none;
    try {
      return switch (await _channel.invokeMethod<Object?>('biometry')) {
        'faceID' => AoidBiometry.faceId,
        'touchID' => AoidBiometry.touchId,
        'opticID' => AoidBiometry.opticId,
        _ => AoidBiometry.none,
      };
    } on MissingPluginException {
      return AoidBiometry.none;
    } on PlatformException {
      return AoidBiometry.none;
    }
  }

  /// Whether this device can create a passkey. Offer nothing when false.
  Future<bool> isSupported() => AoidPlatformPasskeyAuthenticator(
    isWeb: _onWeb,
    platform: _platformOverride,
  ).isSupported();

  /// Shows the system sheet for [publicKey], the
  /// `PublicKeyCredentialCreationOptions` AOID's begin call returned.
  ///
  /// `excludeCredentials` is honoured or nothing is created: the OS keeps one
  /// passkey per relying party and user, so dropping it could overwrite the
  /// user's two-step passkey.
  Future<AoidPasskeyCreation> create(Map<String, dynamic> publicKey) async {
    if (!_reachesNative) {
      return _not(AoidPasskeyCreationFailure.unsupported);
    }
    final rpId = _text(publicKey['rp'], 'id');
    final challenge = _text(publicKey, 'challenge');
    final userId = _text(publicKey['user'], 'id');
    final userName = _text(publicKey['user'], 'name');
    final excluded = _excluded(publicKey['excludeCredentials']);
    if (rpId == null ||
        challenge == null ||
        userId == null ||
        userName == null ||
        excluded == null) {
      return _not(AoidPasskeyCreationFailure.failed);
    }
    final verification = _text(
      publicKey['authenticatorSelection'],
      'userVerification',
    );

    final Object? reply;
    try {
      reply = await _channel.invokeMethod<Object?>('createCredential', {
        'rpId': rpId,
        'challenge': challenge,
        'userId': userId,
        'userName': userName,
        'userVerification': ?verification,
        if (excluded.isNotEmpty) 'excludedCredentialIds': excluded,
      });
    } on PlatformException catch (error) {
      return _not(switch (error.code) {
        'cancelled' => AoidPasskeyCreationFailure.cancelled,
        'not_associated' => AoidPasskeyCreationFailure.notAssociated,
        'unsupported' => AoidPasskeyCreationFailure.unsupported,
        'already_exists' => AoidPasskeyCreationFailure.alreadyExists,
        _ => AoidPasskeyCreationFailure.failed,
      });
    } on MissingPluginException {
      return _not(AoidPasskeyCreationFailure.unsupported);
    }

    final credentialId = _text(reply, 'credentialId');
    final clientDataJSON = _text(reply, 'clientDataJSON');
    final attestationObject = _text(reply, 'attestationObject');
    if (credentialId == null ||
        clientDataJSON == null ||
        attestationObject == null) {
      return _not(AoidPasskeyCreationFailure.failed);
    }
    return AoidPasskeyCreated(
      jsonEncode(<String, Object?>{
        'id': credentialId,
        'rawId': credentialId,
        'type': 'public-key',
        'authenticatorAttachment': 'platform',
        'response': <String, Object?>{
          'clientDataJSON': clientDataJSON,
          'attestationObject': attestationObject,
          'transports': ['internal'],
        },
        'clientExtensionResults': <String, Object?>{},
      }),
    );
  }

  /// Tells the device that the passkey [credentialId] for [rpId] is gone, so
  /// it stops offering it (aodex#1837). iOS 26 / macOS 26 and later delete or
  /// hide it; anything older, Android, web or a missing native half answers
  /// false without asking. Never throws.
  ///
  /// Call it only after the server removed the passkey, and only with an id
  /// this app kept when it made the passkey here: never one read from a list
  /// the server sent.
  Future<bool> reportRemoved({
    required String rpId,
    required String credentialId,
  }) async {
    if (!_reachesNative || rpId.isEmpty || credentialId.isEmpty) return false;
    try {
      final reply = await _channel.invokeMethod<Object?>(
        'reportUnknownCredential',
        {'rpId': rpId, 'credentialId': credentialId},
      );
      return reply == true;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  /// The ids in [list]; null when any entry cannot be read.
  static List<String>? _excluded(Object? list) {
    if (list == null) return const [];
    if (list is! List) return null;
    final ids = [for (final entry in list) ?_text(entry, 'id')];
    return ids.length == list.length ? ids : null;
  }

  static String? _text(Object? map, String key) {
    final value = map is Map ? map[key] : null;
    return value is String && value.isNotEmpty ? value : null;
  }

  static AoidPasskeyNotCreated _not(AoidPasskeyCreationFailure reason) =>
      AoidPasskeyNotCreated(reason);
}
