// Presentation inputs for the sealed AOID forms.
//
// EVERY FIELD ON THIS STRUCT IS AN INPUT. There is deliberately no field of a
// function type — no builder, no callback, nothing that could RETURN user
// input — and none may be added. A presentation struct that can hand a value
// back is a credential tap wearing a data structure's clothes, and it is the
// most plausible way this design decays: nobody adds `String Function()
// revealPassword`, they add a "small" builder for one piece of chrome, and the
// builder grows a `value` argument six months later.
//
// Gate: test/aoid/widgets/sealed_form_no_leak_test.dart, test 6, which reads
// the declared type of every `final` field here and fails on any that names a
// function type. Its positive control plants `String Function() reveal;` and
// proves the predicate fires.
//
// COLOURS AND FONTS ARE NOT HERE, ON PURPOSE. Flutter theming already flows
// down through an InheritedWidget, so the forms read `Theme.of(context)` and
// inherit whatever EdenTheme the host app installed — AOCyber gold
// (`EdenTheme.brandColor` defaults to `EdenColors.gold`) unless the host says
// otherwise. Adding colour parameters here would both grow the surface and let
// an embedding app drift away from its own brand.

import 'package:flutter/widgets.dart';

/// Copy and chrome for [AoidLoginForm] and [AoidMfaForm].
///
/// Only strings, flags and one pre-built [Widget]. See the file header for why
/// that restriction is the point rather than an accident.
@immutable
class AoidLoginTheme {
  const AoidLoginTheme({
    this.headline = 'Sign in',
    this.relyingPartyName = '',
    this.brandMark,
    this.showGoldAccentRule = true,
    this.submitLabel = 'Sign in',
    this.emailLabel = 'Email',
    this.passwordLabel = 'Password',
    this.passkeyLabel = 'Sign in with a passkey',
    this.passkeyPlacement = AoidPasskeyPlacement.belowSubmit,
    this.passkeyIcon,
    this.mfaHeadline = 'Two-factor authentication',
    this.showMfaHeadline = true,
    this.otpLabel = 'Authentication code',
    this.mfaSubmitLabel = 'Verify',
    this.mfaCodeEntry = AoidCodeEntry.single,
    this.useBackupCodeLabel = 'Use a backup code',
    this.useAuthenticatorLabel = 'Use your authenticator app',
    this.backupCodeLabel = 'Backup code',
    this.mfaInstruction = '',
    this.backupInstruction = '',
    this.mfaRejectedMessage = 'That code was not accepted. Try again.',
    this.pasteCodeLabel,
  });

  /// Title above the password step.
  final String headline;

  /// The application the user is signing in TO. Rendered as
  /// `to continue to <name>` beneath [headline]; omitted entirely when empty,
  /// because "to continue to " with nothing after it looks like a bug.
  final String relyingPartyName;

  /// An already-constructed logo widget, placed above the headline.
  ///
  /// A [Widget] and NOT a builder, deliberately. The app builds this BEFORE the
  /// form exists, so it can close over nothing the form knows — it cannot see a
  /// text controller, a field value or any state the form later acquires. A
  /// builder would instead run inside the form's own `build`, which is safe
  /// today and is exactly the parameter that later grows a `value` argument.
  final Widget? brandMark;

  /// Whether to draw the short gold rule above the headline.
  ///
  /// This is the AOCyber editorial device — a ~140x3 bar in the brand accent
  /// sitting directly above a title. The colour is read from the ambient theme
  /// (`colorScheme.primary`), never hardcoded, so a host that has rebranded
  /// EdenTheme gets its own accent rather than AOCyber gold.
  final bool showGoldAccentRule;

  /// Label on the password step's submit control.
  final String submitLabel;

  /// Label for the identifier field.
  final String emailLabel;

  /// Label for the password field.
  final String passwordLabel;

  /// Label on the password step's passkey control.
  ///
  /// The control itself is not configurable: [AoidLoginForm] renders it only
  /// where a platform passkey assertion can actually run (iOS 16+ and macOS
  /// 13+ with the native half linked) and the issuer advertised
  /// `webauthn_discoverable`. Everywhere else it is absent and this label is
  /// unused.
  final String passkeyLabel;

  /// Where the passkey control sits. Presentation only.
  final AoidPasskeyPlacement passkeyPlacement;

  /// [AoidPasskeyPlacement.besideSubmit] only: the mark in the small button.
  /// An already-built widget for the reason [brandMark] gives. It is
  /// decoration: the control is announced by [passkeyLabel].
  final Widget? passkeyIcon;

  /// Title above the second-factor step.
  final String mfaHeadline;

  /// Whether [AoidMfaForm] draws [mfaHeadline] (and the space under it).
  ///
  /// Off for a host that already titles the screen itself, so the step is not
  /// headed twice. Default on: today's form.
  final bool showMfaHeadline;

  /// How [AoidMfaForm] collects an authenticator code. Opt-in; the default,
  /// [AoidCodeEntry.single], is the one text field every app has today.
  final AoidCodeEntry mfaCodeEntry;

  /// [AoidCodeEntry.segmented] only: the control that swaps the digit boxes
  /// for one field taking a backup code.
  final String useBackupCodeLabel;

  /// [AoidCodeEntry.segmented] only: the control that swaps back.
  final String useAuthenticatorLabel;

  /// [AoidCodeEntry.segmented] only: the label on the backup-code field.
  final String backupCodeLabel;

  /// [AoidCodeEntry.segmented] only: one centred line above the digit boxes.
  /// Not drawn when empty (the default).
  final String mfaInstruction;

  /// [AoidCodeEntry.segmented] only: the line shown instead of
  /// [mfaInstruction] while the backup-code field is up. Not drawn when empty.
  final String backupInstruction;

  /// [AoidCodeEntry.segmented] only: the banner copy for a refused code. The
  /// single field keeps its fixed line. Still a fixed string: a refused
  /// second factor is reported without a reason.
  final String mfaRejectedMessage;

  /// [AoidCodeEntry.segmented] only: the label on a small button under the
  /// digit boxes that reads a code from the clipboard into the boxes. Null
  /// (the default) draws no button.
  ///
  /// The form reads the clipboard into its OWN code field, as if the code had
  /// been typed: nothing is handed back to the app.
  final String? pasteCodeLabel;

  /// Label for the TOTP / backup-code field.
  final String otpLabel;

  /// Label on the second-factor step's submit control.
  final String mfaSubmitLabel;
}

/// Where [AoidLoginForm] puts the passkey control.
enum AoidPasskeyPlacement {
  /// A full-width labelled button under the submit (the default).
  belowSubmit,

  /// A small square button at the submit's right, showing
  /// [AoidLoginTheme.passkeyIcon] and announced by its label.
  besideSubmit,
}

/// How the sealed [AoidMfaForm] collects an authenticator code.
///
/// Presentation only. Either way the code is held by the form, never by the
/// app, and goes to the same `otp` field of the same request.
enum AoidCodeEntry {
  /// One text field taking an authenticator or a backup code (the default).
  single,

  /// Six digit boxes that submit on the sixth digit (a pasted code is cleaned
  /// to its digits), with a control switching to one field for a backup code.
  segmented,
}
