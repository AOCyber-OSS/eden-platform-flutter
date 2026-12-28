## Unreleased

* Added `AoidPasskeyCreator.reportRemoved(rpId:, credentialId:)`: tells the device that a passkey
  this app made was removed on the server, so iOS 26 / macOS 26 and later stop offering it
  (`ASCredentialUpdater.reportUnknownPublicKeyCredential`). Older systems, Android, web and an app
  without the native half answer false without a call. It never throws and shows no UI. Pass only a
  credential id the app kept when it made the passkey on this device (aodex#1837).

## 0.4.0

Tag v0.3.0 was cut with `version: 0.2.0` in the pubspec, so 0.3.0 has no section here. From this
release the pubspec version and the tag agree.

* `eden_ui_flutter` is now a version range (`^2.2.2`, resolved over its `v*` tags) instead of one
  pinned ref. To drop your `dependency_overrides` entry, declare `eden_ui_flutter` with the same
  `url` and `tag_pattern: v{{version}}` plus a `version:`. A consumer that still uses `ref:` needs
  to keep its override.

* Added `AoidNativeFlow.signInWithDevicePasskey()`: the discoverable passkey sign-in with the
  SDK's own authenticator, for an app screen outside the sealed login form. The authenticator
  stays unexported, so an app still cannot supply or replace one.
* Added `AoidPasskeyCreator`: creates a platform passkey on iOS 16+ and macOS 13+ from the options
  AOID's `POST /account/mfa/passkeys` returns, and answers the WebAuthn registration JSON to send
  back. Needs the same Associated Domains entitlement as passkey sign-in. It honours
  `excludeCredentials`, and creates nothing on an OS that cannot (iOS before 17.4, macOS before
  13.5) when the list is not empty, so it never overwrites a passkey the account already has.
* Added `AoidLoginTheme.passkeyPlacement` and `passkeyIcon`: the passkey control can be a small
  square button beside the submit. The default is unchanged.
* Added `AoidLoginTheme.pasteCodeLabel`: with `AoidCodeEntry.segmented`, a small "Paste code"
  button under the six digit boxes reads the clipboard into the form's own code field and submits
  as if typed, but only when the clipboard holds exactly one standalone six-digit code ("123456",
  "123 456", "123-456"). A phone number, a longer number or two codes shows a notice and leaves
  the field alone, so no MFA attempt is spent on a guess. Null (the default) draws no button, and
  no callback hands the code to the app. Test key: `kAoidMfaPasteCodeKey`.

## 0.2.0

* Added passkey sign-in to the sealed `AoidLoginForm` on iOS 16+ and macOS 13+. When the AOID
  server advertises `webauthn_discoverable`, the form shows "Sign in with a passkey" and runs the
  discoverable ceremony through the operating system's passkey sheet. The assertion goes from the OS
  straight to AOID and never enters app code. The form's constructor is unchanged.
* New public API: `AoidNativeFlow.canUsePasskey`, `AoidNativeFlow.signInWithPasskey` (called by the
  form; the authenticator type it takes is not exported), the closed `AoidPasskeyOutcome` enum, and
  `AoidLoginTheme.passkeyLabel`.
* The package is now a Flutter plugin for iOS and macOS. One Swift source under `darwin/` links only
  Apple's `AuthenticationServices` framework and builds down to iOS 13 and macOS 10.15. After
  upgrading, run `pod install` in `ios/` and `macos/`, or let Swift Package Manager resolve the
  package. Web, Android, Windows and Linux builds are unchanged, and no package was added to the
  dependency graph.
* Consumer prerequisites (the Associated Domains entitlement `webcredentials:<your AOID host>` on iOS
  and macOS, an `apple-app-site-association` file on the AOID host listing `<TeamID>.<bundle id>`,
  and a provisioning profile on macOS) are in `lib/src/aoid/README.md`, under "Passkey sign-in (iOS
  and macOS)".
* `AoidMfaForm`: the `webauthn_discoverable` factor is labelled "Passkey" instead of "Security key",
  and the source comment no longer claims that an in-app path completes WebAuthn at the second-factor
  step. Behaviour is unchanged: choosing either WebAuthn factor still shows "Use your security key to
  continue."
* Not provided: passkeys on web (sign in through the hosted page), Android, hardware security keys,
  and security keys at the second-factor step. The passkey button is omitted on each of these.

## 0.0.1

* TODO: Describe initial release.
