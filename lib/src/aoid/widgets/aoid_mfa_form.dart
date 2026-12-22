// AoidMfaForm — SEALED.
//
// The same rules as AoidLoginForm, for the same reason: a TOTP code is a
// credential and a backup code is a long-lived one. This widget owns its own
// text controller and posts the code DIRECTLY to the AOID issuer. There is no
// per-keystroke change callback, no value-bearing submit callback, no
// caller-supplied text controller, no caller-supplied focus node, no input
// formatters, no builder, no public State and no app-declarable key that could
// name one.
//
// A "convenience" API letting an app supply its own code field defeats
// The issuer containment guarantee and must not be built.
//
// Gate: test/aoid/widgets/sealed_form_no_leak_test.dart (tests 3, 4 and 5).
//
// THE PICKER MUST TOLERATE AN EMPTY LIST, AND USUALLY GETS ONE.
// `AoidFlowAwaitingFactor.availableMethods` is empty until a factor has already
// succeeded: the issuer refuses to emit a per-identity method list before that,
// because doing so turns the endpoint into an enumeration oracle — ask for any
// address and the response tells you whether the account exists and how it is
// protected. So "no methods offered" is the NORMAL early state, not a
// degradation, and rendering an empty picker (or throwing on one) would be a
// bug in the common path rather than an edge case.

import 'package:eden_ui_flutter/eden_ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../flow/aoid_native_flow.dart';
import 'aoid_login_theme.dart';

/// Human labels for AOID's factor identifiers.
///
/// Unlisted values fall through to the identifier itself rather than being
/// hidden: AOID is a first-party issuer, and silently dropping a method the
/// user actually holds is worse than showing its wire name.
///
/// `webauthn` is an email-pinned security key; `webauthn_discoverable` is a
/// passkey (a discoverable credential). They are different things to the
/// user, so they carry different labels.
const _methodLabels = <String, String>{
  'totp': 'Authenticator app',
  'backup_code': 'Backup code',
  'sms': 'Text message',
  'email': 'Email code',
  'webauthn': 'Security key',
  'webauthn_discoverable': 'Passkey',
};

/// Factors this form can actually collect — the ones that are a typed code.
///
/// AOID accepts a TOTP code and a backup code on the SAME `otp` field, so both
/// submit identically.
///
/// A security key or passkey at THIS step (`webauthn`,
/// `webauthn_discoverable`) is not a typed code, and it is NOT completed
/// in-app yet: nothing in the SDK runs the MFA-step WebAuthn ceremony, and
/// that is still an open question. Selecting one therefore shows a line of
/// text rather than a text box that cannot work — a dead end, honestly
/// labelled, not a working path. The passwordless passkey sign-in that DOES
/// exist is a different ceremony: AoidLoginForm's "Sign in with a passkey"
/// button, offered at the `started` stage before any password.
const _codeMethods = <String>{'totp', 'backup_code', 'sms', 'email', 'mfa'};

/// The sealed AOID second-factor step.
class AoidMfaForm extends StatefulWidget {
  const AoidMfaForm({
    super.key,
    required this.controller,
    this.theme = const AoidLoginTheme(),
  });

  /// Drives the ceremony. Exposes step / next / availableMethods / outcome —
  /// NEVER the credential. (See `AoidNativeFlow`.)
  final AoidNativeFlow controller;

  /// Copy and chrome. Input-only; carries no function-typed field.
  final AoidLoginTheme theme;

  @override
  State<AoidMfaForm> createState() => _AoidMfaFormState();
}

// PRIVATE for the same structural reason as _AoidLoginFormState: an unnameable
// type cannot be reached through an app-declared key.
class _AoidMfaFormState extends State<AoidMfaForm> {
  final _otpCtrl = TextEditingController();

  bool _submitting = false;
  String? _selected;

  /// [AoidCodeEntry.segmented]: the person chose "Use a backup code".
  bool _backup = false;

  bool get _segmented => widget.theme.mfaCodeEntry == AoidCodeEntry.segmented;

  /// Whether the code is being typed into the six digit boxes right now.
  bool get _boxes => _segmented && !_backup && _activeMethod != 'backup_code';

  @override
  void initState() {
    super.initState();
    // The form listens to ITS OWN controller; nothing outside sees an edit.
    _otpCtrl.addListener(_codeEdited);
  }

  /// Digit boxes only: keeps the code to at most six digits (a pasted
  /// "123 456" becomes "123456"), redraws the boxes, and submits on the
  /// sixth digit. Does nothing for the single field, which stays as it was.
  void _codeEdited() {
    if (!_boxes) return;
    final raw = _otpCtrl.text;
    final digits = String.fromCharCodes(
      raw.codeUnits.where((c) => c >= 0x30 && c <= 0x39),
    );
    final clean = digits.length > 6 ? digits.substring(0, 6) : digits;
    if (clean != raw) {
      // Runs this listener again with the clean value.
      _otpCtrl.value = TextEditingValue(
        text: clean,
        selection: TextSelection.collapsed(offset: clean.length),
      );
      return;
    }
    setState(() => _pasteMissed = false);
    if (clean.length == 6 && !_submitting) _submit();
  }

  /// Digit boxes only: switches between the boxes and the backup-code field.
  /// The code typed so far is dropped either way.
  void _toggleBackup() {
    _otpCtrl.clear();
    setState(() {
      _backup = !_backup;
      _pasteMissed = false;
    });
  }

  /// Whether the step can still take a code.
  bool get _awaiting => widget.controller.state is AoidFlowAwaitingFactor;

  /// A pasted code: six ASCII digits, optionally grouped 3+3 by ONE space or
  /// hyphen, with no digit — and no separator-then-digit — on either side. So
  /// "Your code: 123-456" and "123 456" match; "555-123-4567" and "12345678"
  /// do not.
  static final RegExp _pastedCode = RegExp(
    r'(?<![0-9])(?<![0-9][ -])([0-9]{3})[ -]?([0-9]{3})(?![ -]?[0-9])',
  );

  /// [AoidLoginTheme.pasteCodeLabel]: the last paste found no six-digit code.
  bool _pasteMissed = false;

  /// [AoidLoginTheme.pasteCodeLabel]: reads the clipboard into this form's OWN
  /// controller, so the code takes the typed path (the listener cleans it and
  /// submits on the sixth digit). The clipboard text is held only in this
  /// method's locals: it is not stored, logged or handed to the app.
  Future<void> _pasteCode() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (!mounted || !_boxes || _submitting || !_awaiting) return;
    final runs = _pastedCode.allMatches(data?.text ?? '').toList();
    // Exactly ONE standalone code, or nothing: a phone number, a longer
    // number or two candidate codes would otherwise spend an MFA attempt on
    // a guess.
    if (runs.length != 1) {
      setState(() => _pasteMissed = true);
      return;
    }
    final code = runs.single.group(1)! + runs.single.group(2)!;
    _otpCtrl.value = TextEditingValue(
      text: code,
      selection: TextSelection.collapsed(offset: code.length),
    );
  }

  List<String> get _methods {
    final state = widget.controller.state;
    return state is AoidFlowAwaitingFactor ? state.availableMethods : const [];
  }

  /// The method the user is currently entering a code for.
  ///
  /// Falls back to the first offered method, and to `'totp'` when NOTHING is
  /// offered — which is the usual case before a factor has succeeded. The form
  /// still works then: AOID knows which factor it is waiting for, and the code
  /// goes to the same field regardless.
  String get _activeMethod {
    if (_selected != null) return _selected!;
    final methods = _methods;
    return methods.isEmpty ? 'totp' : methods.first;
  }

  @override
  void dispose() {
    // BEST-EFFORT ONLY, exactly as in AoidLoginForm — Dart cannot zero a
    // String, so this drops a reference rather than scrubbing memory. Do not
    // describe it as erasure.
    _otpCtrl.removeListener(_codeEdited);
    _otpCtrl.clear();
    _otpCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_submitting || !_codeMethods.contains(_activeMethod)) return;
    // Segmented only (the default is unchanged): the sixth digit may already
    // have sent the code. Once the step is no longer awaiting a factor, a
    // Verify tap would submit into a finished ceremony and replace its outcome.
    if (_segmented && widget.controller.state is! AoidFlowAwaitingFactor) {
      return;
    }
    FocusScope.of(context).unfocus();
    setState(() => _submitting = true);
    try {
      // THE CONTAINMENT BOUNDARY, as in AoidLoginForm: the code lives in this
      // argument expression and in the request body, and nowhere else.
      await widget.controller.submitOtp(_otpCtrl.text);
    } finally {
      if (mounted) {
        setState(() => _submitting = false);
        // A refused code empties the boxes for the next attempt.
        final state = widget.controller.state;
        if (_boxes &&
            state is AoidFlowAwaitingFactor &&
            state.lastAttemptRejected) {
          _otpCtrl.clear();
        }
      }
    }
  }

  bool get _isRejected {
    final state = widget.controller.state;
    return state is AoidFlowAwaitingFactor && state.lastAttemptRejected;
  }

  /// Fixed copy from a closed vocabulary. See the note in AoidLoginForm: a
  /// rejected second factor is reported without a reason on purpose.
  String? _notice() {
    final state = widget.controller.state;
    if (state is AoidFlowAwaitingFactor && state.lastAttemptRejected) {
      return 'That code was not accepted. Try again.';
    }
    if (state is AoidFlowRestartRequired) {
      return 'This sign-in session has ended. Start again.';
    }
    if (state is AoidFlowUnavailable) {
      return 'Sign-in is temporarily unavailable. Try again in a moment.';
    }
    if (state is AoidFlowFailed) {
      return 'Sign-in could not be completed.';
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final copy = widget.theme;
    final methods = _methods;
    final active = _activeMethod;
    final canType = _codeMethods.contains(active);
    final notice = _notice();

    // `AutofillHints.oneTimeCode` below is inert without an enclosing
    // AutofillGroup — the group is what commits the scope to the platform, and
    // AoidLoginForm has had one since it was written. This form did not, so the
    // OTP field advertised a hint nothing ever acted on.
    //
    // NO-LEAK CONTRACT: AutofillGroup is contract-compatible. It takes no
    // callback, exposes no value to app Dart, and adds nothing to this widget's
    // public surface — it only scopes the OS autofill sink, exactly as it does
    // in AoidLoginForm. The code still reaches the issuer only via `_submit`.
    return AutofillGroup(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          if (copy.showGoldAccentRule) ...[
            // Ambient accent, as in AoidLoginForm — read from the theme, never
            // hardcoded.
            Container(
              key: kAoidMfaAccentRuleKey,
              width: 140,
              height: 3,
              color: colors.primary,
            ),
            const SizedBox(height: 16),
          ],
          if (copy.showMfaHeadline) ...[
            Text(copy.mfaHeadline, style: theme.textTheme.headlineSmall),
            const SizedBox(height: 24),
          ],

          // Only render a picker when there is a CHOICE to make. An empty list is
          // the normal early state, and a single offered method is not a
          // choice — showing either as a picker is chrome pretending to be a
          // decision.
          if (methods.length > 1) ...[
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (final method in methods)
                  ChoiceChip(
                    label: Text(_methodLabels[method] ?? method),
                    selected: method == active,
                    onSelected: _submitting
                        ? null
                        : (_) => setState(() => _selected = method),
                  ),
              ],
            ),
            const SizedBox(height: 24),
          ],

          if (canType && _segmented)
            if ((_boxes ? copy.mfaInstruction : copy.backupInstruction)
                case final line when line.isNotEmpty) ...[
              SizedBox(
                width: double.infinity,
                child: Text(
                  line,
                  key: kAoidMfaInstructionKey,
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: colors.onSurfaceVariant,
                  ),
                ),
              ),
              const SizedBox(height: 24),
            ],

          // Segmented: the notice is a banner ABOVE the code, as people
          // expect from the rest of the app; the single field keeps its line
          // below.
          if (_segmented && notice != null) ...[
            Semantics(
              liveRegion: true,
              child: EdenAlert(
                message: _isRejected ? copy.mfaRejectedMessage : notice,
                variant: EdenAlertVariant.danger,
              ),
            ),
            const SizedBox(height: 16),
          ] else if (_boxes && _pasteMissed) ...[
            Semantics(
              liveRegion: true,
              child: const EdenAlert(
                message: 'No 6-digit code on the clipboard',
                variant: EdenAlertVariant.warning,
              ),
            ),
            const SizedBox(height: 16),
          ],

          if (canType && _boxes) ...[
            _digitBoxes(theme, copy),
            if (copy.pasteCodeLabel case final label?) ...[
              const SizedBox(height: 8),
              Center(
                child: TextButton.icon(
                  key: kAoidMfaPasteCodeKey,
                  onPressed: _submitting || !_awaiting ? null : _pasteCode,
                  icon: const Icon(Icons.content_paste, size: 18),
                  label: Text(label),
                ),
              ),
            ],
          ] else if (canType && _segmented)
            TextField(
              key: kAoidMfaBackupFieldKey,
              controller: _otpCtrl,
              autofocus: true,
              enabled: !_submitting,
              textAlign: TextAlign.center,
              autofillHints: const [AutofillHints.oneTimeCode],
              decoration: InputDecoration(
                labelText: copy.backupCodeLabel,
                border: const OutlineInputBorder(),
              ),
              // Value DISCARDED — this only reports the return key.
              onSubmitted: (_) => _submit(),
            )
          else if (canType)
            EdenInput(
              controller: _otpCtrl,
              label: copy.otpLabel,
              keyboardType: TextInputType.number,
              // A one-time code is an OS autofill sink too, and on iOS this is
              // what lifts the code out of the incoming message.
              autofillHints: const [AutofillHints.oneTimeCode],
              enabled: !_submitting,
              // Value DISCARDED — this only reports the return key. See the same
              // note in AoidLoginForm.
              onSubmitted: (_) => _submit(),
            )
          else
            Text(
              'Use your security key to continue.',
              style: theme.textTheme.bodyMedium,
            ),

          if (!_segmented && notice != null) ...[
            const SizedBox(height: 16),
            Text(
              notice,
              style: theme.textTheme.bodySmall?.copyWith(color: colors.error),
            ),
          ],

          if (canType) ...[
            const SizedBox(height: 24),
            EdenButton(
              label: copy.mfaSubmitLabel,
              onPressed: _submitting ? null : _submit,
              loading: _submitting,
              fullWidth: true,
            ),
          ],

          // The backup switch, only where no method picker already offers
          // "Backup code".
          if (canType && _segmented && methods.length <= 1) ...[
            const SizedBox(height: 8),
            Center(
              child: TextButton(
                onPressed: _submitting ? null : _toggleBackup,
                child: Text(
                  _backup
                      ? copy.useAuthenticatorLabel
                      : copy.useBackupCodeLabel,
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  /// Six boxes drawing the code, over ONE transparent text field that holds
  /// it: typing, pasting and OS one-time-code autofill all land in that field,
  /// which is this form's own controller, as for the single field.
  Widget _digitBoxes(ThemeData theme, AoidLoginTheme copy) {
    final colors = theme.colorScheme;
    final code = _otpCtrl.text;
    return SizedBox(
      height: 56,
      child: Stack(
        children: [
          IgnorePointer(
            child: Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                for (var i = 0; i < 6; i++)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4),
                    child: Container(
                      key: kAoidMfaDigitBoxKey(i),
                      width: 48,
                      height: 56,
                      alignment: Alignment.center,
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: i == code.length && !_submitting
                              ? colors.primary
                              : colors.outline,
                          width: i == code.length && !_submitting ? 2 : 1,
                        ),
                      ),
                      child: Text(
                        i < code.length ? code[i] : '',
                        style: theme.textTheme.titleLarge?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
          Positioned.fill(
            child: Opacity(
              opacity: 0,
              child: TextField(
                key: kAoidMfaSegmentedFieldKey,
                controller: _otpCtrl,
                autofocus: true,
                enabled: !_submitting,
                keyboardType: TextInputType.number,
                autofillHints: const [AutofillHints.oneTimeCode],
                showCursor: false,
                decoration: InputDecoration.collapsed(hintText: copy.otpLabel),
                // Value DISCARDED — this only reports the return key.
                onSubmitted: (_) => _submit(),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Key on digit box [index] (0-5) of [AoidCodeEntry.segmented], so a test can
/// find what is drawn. A ValueKey: it names a box, never a State.
ValueKey<String> kAoidMfaDigitBoxKey(int index) =>
    ValueKey<String>('aoid.mfa.digit-box.$index');

/// Key on the segmented entry's backup-code field. A ValueKey: it names a
/// widget, never a State.
const kAoidMfaBackupFieldKey = ValueKey<String>('aoid.mfa.backup-field');

/// Key on the segmented entry's instruction line.
const kAoidMfaInstructionKey = ValueKey<String>('aoid.mfa.instruction');

/// Key on the transparent field the digit boxes draw, so a test can type
/// into it as a person would. A ValueKey: it names a widget, never a State.
const kAoidMfaSegmentedFieldKey = ValueKey<String>('aoid.mfa.segmented-field');

/// Key on the MFA step's accent rule, so a test can sample the ambient colour.
const kAoidMfaAccentRuleKey = ValueKey<String>('aoid.mfa.accent-rule');

/// Key on the segmented entry's opt-in paste button
/// ([AoidLoginTheme.pasteCodeLabel]). A ValueKey: it names a widget, never a
/// State.
const kAoidMfaPasteCodeKey = ValueKey<String>('aoid.mfa.paste-code');
