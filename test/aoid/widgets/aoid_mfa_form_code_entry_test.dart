// AoidMfaForm's OPT-IN segmented code entry (AoidLoginTheme.mfaCodeEntry) and
// its headline switch (AoidLoginTheme.showMfaHeadline).
//
// Test list:
//  D1 the default is today's form exactly: the headline, ONE text field
//     labelled otpLabel, no digit boxes, no backup toggle; the typed code is
//     submitted as `otp` on Verify
//  D2 showMfaHeadline: false drops the headline; the default keeps it
//  S1 segmented: six digit boxes and "Use a backup code"; no text field box
//  S2 five digits do not submit; the sixth submits `otp` on its own
//  S3 a pasted code with a space or dash is cleaned to its digits and
//     submits once
//  S4 "Use a backup code" swaps the boxes for one field labelled
//     backupCodeLabel; Verify submits it as `otp`; "Use your authenticator
//     app" brings the boxes back, emptied
//  S5 a refused code: the notice shows, the boxes empty, a new code submits
//  S6 after the sixth digit signed in, Verify sends nothing more (the
//     ceremony is over; a second submit would replace its outcome)
//  S7 the instruction line follows the mode: mfaInstruction over the boxes,
//     backupInstruction over the backup field; nothing when left empty
//  S8 the backup-code field is an outlined, rounded box with a centred value
//     (not the underlined EdenInput), labelled backupCodeLabel
//  S9 a refused code shows a danger EdenAlert banner ABOVE the boxes with
//     mfaRejectedMessage, no plain red line, and the boxes clear
//  D3 the default single field keeps today's plain notice text, no banner
//
// The value never leaves the widget: every assertion reads the REQUEST the
// fake issuer received, or what is drawn. Every value is a hand-written
// literal.

import 'package:eden_platform_flutter/eden_platform.dart';
import 'package:eden_ui_flutter/eden_ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../auth/fixtures/fake_aoid_endpoint.dart';

/// A flow whose password ADVANCED to the MFA step; [after] scripts what each
/// code submitted afterwards gets back.
Future<(AoidNativeFlow, FakeAoidEndpoint)> _flowAtMfa({
  List<FakeNativeStep> after = const [FakeNativeTerminal('code-1')],
}) async {
  final fake = FakeAoidEndpoint(issuer: kFakeAoidIssuer)
    ..scriptNativeCeremony([
      const FakeNativeAdvance(next: 'mfa', availableMethods: []),
      ...after,
    ]);
  final flow = AoidNativeFlow(
    client: AoidNativeClient(
      endpoints: AoidEndpoints.parse(kFakeAoidIssuer),
      httpClient: fake.client,
    ),
    clientId: kFakeNativeClientId,
    tenantId: kFakeTenantA,
    redirectUri: kFakeRedirectUri,
  );
  await flow.begin(codeChallenge: kFakeCodeChallenge);
  await flow.submitPassword(email: 'ada@fake-aoid.test', password: 'pw');
  return (flow, fake);
}

Future<void> _pump(
  WidgetTester tester,
  AoidNativeFlow flow, {
  AoidLoginTheme theme = const AoidLoginTheme(),
}) async {
  await tester.binding.setSurfaceSize(const Size(390, 844));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(
    MaterialApp(
      theme: EdenTheme.light(),
      home: Scaffold(
        body: SingleChildScrollView(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: AoidMfaForm(controller: flow, theme: theme),
          ),
        ),
      ),
    ),
  );
  await tester.pump();
}

const _segmented = AoidLoginTheme(mfaCodeEntry: AoidCodeEntry.segmented);

/// The codes the issuer received, in order.
List<String?> _otps(FakeAoidEndpoint fake) => [
  for (final r in fake.nativeRequests)
    if (r.fields.containsKey('otp')) r.fields['otp'],
];

Finder _box(int i) => find.byKey(kAoidMfaDigitBoxKey(i));

/// Drives the hidden code field the boxes draw (the user types into it).
Finder get _codeField => find.byKey(kAoidMfaSegmentedFieldKey);

Future<void> _settle(WidgetTester tester) async {
  await tester.runAsync(() => Future<void>.delayed(Duration.zero));
  for (var i = 0; i < 5; i++) {
    await tester.pump(const Duration(milliseconds: 20));
  }
}

String _drawn(WidgetTester tester) => [
  for (var i = 0; i < 6; i++)
    ...tester
        .widgetList<Text>(
          find.descendant(of: _box(i), matching: find.byType(Text)),
        )
        .map((t) => t.data ?? ''),
].join();

void main() {
  testWidgets('D1 the default is unchanged: headline, one field, Verify', (
    tester,
  ) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow);

    expect(find.text('Two-factor authentication'), findsOneWidget);
    expect(find.byType(EdenInput), findsOneWidget);
    expect(find.text('Authentication code'), findsOneWidget);
    expect(_box(0), findsNothing);
    expect(find.text('Use a backup code'), findsNothing);

    await tester.enterText(find.byType(EditableText), '123456');
    await tester.pump();
    expect(_otps(fake), isEmpty, reason: 'the default never auto-submits');
    await tester.tap(find.text('Verify'));
    await _settle(tester);
    expect(_otps(fake), ['123456']);
  });

  testWidgets('D2 showMfaHeadline: false drops the headline', (tester) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(
      tester,
      flow,
      theme: const AoidLoginTheme(
        mfaHeadline: 'Two-step verification',
        showMfaHeadline: false,
      ),
    );
    expect(find.text('Two-step verification'), findsNothing);
    expect(find.byType(EdenInput), findsOneWidget);
  });

  testWidgets('S1 segmented: six boxes and a backup toggle', (tester) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);
    for (var i = 0; i < 6; i++) {
      expect(_box(i), findsOneWidget);
    }
    expect(_box(6), findsNothing);
    expect(find.byType(EdenInput), findsNothing);
    expect(find.text('Use a backup code'), findsOneWidget);
    expect(find.text('Verify'), findsOneWidget);
  });

  testWidgets('S2 five digits wait; the sixth submits', (tester) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);

    await tester.enterText(_codeField, '12345');
    await _settle(tester);
    expect(_otps(fake), isEmpty);
    expect(_drawn(tester), '12345');

    await tester.enterText(_codeField, '123456');
    await _settle(tester);
    expect(_otps(fake), ['123456']);
  });

  for (final pasted in ['123 456', '123-456', ' 12a3456 ']) {
    testWidgets('S3 pasting "$pasted" submits its digits once', (tester) async {
      final (flow, fake) = await _flowAtMfa();
      await _pump(tester, flow, theme: _segmented);
      await tester.enterText(_codeField, pasted);
      await _settle(tester);
      expect(_otps(fake), ['123456']);
    });
  }

  testWidgets('S4 the backup toggle swaps to one field and back', (
    tester,
  ) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);
    await tester.enterText(_codeField, '12');
    await tester.pump();

    await tester.tap(find.text('Use a backup code'));
    await tester.pump();
    expect(_box(0), findsNothing);
    expect(find.byKey(kAoidMfaBackupFieldKey), findsOneWidget);
    expect(find.text('Backup code'), findsOneWidget);

    await tester.tap(find.text('Use your authenticator app'));
    await tester.pump();
    expect(_box(0), findsOneWidget);
    expect(_drawn(tester), '', reason: 'switching empties the code');

    await tester.tap(find.text('Use a backup code'));
    await tester.pump();
    await tester.enterText(find.byType(EditableText), 'k7d2-9xq4');
    await tester.pump();
    expect(_otps(fake), isEmpty, reason: 'a backup code waits for Verify');
    await tester.tap(find.text('Verify'));
    await _settle(tester);
    expect(_otps(fake), ['k7d2-9xq4']);
  });

  testWidgets('S5 a refused code: the notice, empty boxes, try again', (
    tester,
  ) async {
    final (flow, fake) = await _flowAtMfa(
      after: const [FakeNativeReject(), FakeNativeTerminal('code-1')],
    );
    await _pump(tester, flow, theme: _segmented);

    await tester.enterText(_codeField, '000000');
    await _settle(tester);
    expect(find.text('That code was not accepted. Try again.'), findsOneWidget);
    expect(_drawn(tester), '');

    await tester.enterText(_codeField, '123456');
    await _settle(tester);
    expect(_otps(fake), ['000000', '123456']);
  });

  testWidgets('S6 Verify after an auto-submitted code sends nothing more', (
    tester,
  ) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);
    await tester.enterText(_codeField, '123456');
    await _settle(tester);
    expect(flow.state, isA<AoidFlowComplete>());
    final sent = fake.nativeRequests.length;

    await tester.tap(find.text('Verify'));
    await _settle(tester);
    expect(fake.nativeRequests.length, sent);
    expect(flow.state, isA<AoidFlowComplete>());
  });

  testWidgets('S7 the instruction line follows the mode', (tester) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(
      tester,
      flow,
      theme: const AoidLoginTheme(
        mfaCodeEntry: AoidCodeEntry.segmented,
        mfaInstruction: 'Enter the 6-digit code from your authenticator app.',
        backupInstruction: 'Enter one of your backup codes.',
      ),
    );
    expect(
      find.text('Enter the 6-digit code from your authenticator app.'),
      findsOneWidget,
    );
    expect(find.text('Enter one of your backup codes.'), findsNothing);

    await tester.tap(find.text('Use a backup code'));
    await tester.pump();
    expect(find.text('Enter one of your backup codes.'), findsOneWidget);
    expect(
      find.text('Enter the 6-digit code from your authenticator app.'),
      findsNothing,
    );
  });

  testWidgets('S7b no instruction line unless one is given', (tester) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);
    expect(find.byKey(kAoidMfaInstructionKey), findsNothing);
  });

  testWidgets('S8 the backup field is an outlined, rounded box', (
    tester,
  ) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);
    await tester.tap(find.text('Use a backup code'));
    await tester.pump();

    expect(find.byType(EdenInput), findsNothing);
    final field = tester.widget<TextField>(find.byKey(kAoidMfaBackupFieldKey));
    expect(field.decoration?.border, isA<OutlineInputBorder>());
    expect(field.decoration?.labelText, 'Backup code');
    expect(field.textAlign, TextAlign.center);
  });

  testWidgets('S9 a refused code: a banner above the boxes, boxes cleared', (
    tester,
  ) async {
    final (flow, _) = await _flowAtMfa(
      after: const [FakeNativeReject(), FakeNativeTerminal('code-1')],
    );
    await _pump(
      tester,
      flow,
      theme: const AoidLoginTheme(
        mfaCodeEntry: AoidCodeEntry.segmented,
        mfaRejectedMessage: "That code didn't work. Try again.",
      ),
    );
    await tester.enterText(_codeField, '000000');
    await _settle(tester);

    final alert = find.byType(EdenAlert);
    expect(alert, findsOneWidget);
    final banner = tester.widget<EdenAlert>(alert);
    expect(banner.message, "That code didn't work. Try again.");
    expect(banner.variant, EdenAlertVariant.danger);
    expect(
      find.text('That code was not accepted. Try again.'),
      findsNothing,
      reason: 'the banner replaces the plain line',
    );
    expect(
      tester.getRect(alert).bottom,
      lessThanOrEqualTo(tester.getRect(_box(0)).top),
      reason: 'above the boxes',
    );
    expect(_drawn(tester), '');
  });

  testWidgets('D3 the default keeps its plain notice, no banner', (
    tester,
  ) async {
    final (flow, _) = await _flowAtMfa(
      after: const [FakeNativeReject(), FakeNativeTerminal('code-1')],
    );
    await _pump(tester, flow);
    await tester.enterText(find.byType(EditableText), '000000');
    await tester.tap(find.text('Verify'));
    await _settle(tester);
    expect(find.text('That code was not accepted. Try again.'), findsOneWidget);
    expect(find.byType(EdenAlert), findsNothing);
  });
}
