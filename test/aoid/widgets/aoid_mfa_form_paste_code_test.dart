// AoidMfaForm's OPT-IN "Paste code" button (AoidLoginTheme.pasteCodeLabel).
//
// Test list:
//  P1 the default theme (no pasteCodeLabel) draws no paste button
//  P2 pasteCodeLabel set and the six boxes showing: a button with that label
//  P3 clipboard "Your code: 123-456": the boxes fill 123456 and the code is
//     submitted once, as `otp` 123456
//  P4 clipboard "12345": nothing is submitted, the boxes stay as they were,
//     and the "No 6-digit code on the clipboard" notice shows
//  P5 the backup field showing (after "Use a backup code"): no paste button
//  P6 clipboard with eight digits: NOT a code -> nothing submitted, notice
//  P7 a phone number "Call 555-123-4567": nothing submitted, notice (joining
//     every digit would send 555123 and burn an MFA attempt)
//  P8 "123 456" (space-grouped): submitted once as 123456
//  P9 two six-digit runs "123456 or 654321": ambiguous -> nothing submitted
//
// The rule: accept only when the clipboard holds exactly ONE standalone run
// of six digits, optionally grouped 3+3 by one space or hyphen, with no digit
// (or separator-then-digit) on either side.
//
// The value never leaves the widget: every assertion reads the REQUEST the
// fake issuer received, or what is drawn. The clipboard is a mocked platform
// channel. Every value is a hand-written literal.

import 'package:eden_platform_flutter/eden_platform.dart';
import 'package:eden_ui_flutter/eden_ui.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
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

/// Answers `Clipboard.getData` with [text] for the rest of the test.
void _clipboard(WidgetTester tester, String text) {
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
    if (call.method == 'Clipboard.getData') {
      return <String, Object?>{'text': text};
    }
    return null;
  });
  addTearDown(
    () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
  );
}

const _segmented = AoidLoginTheme(mfaCodeEntry: AoidCodeEntry.segmented);

const _withPaste = AoidLoginTheme(
  mfaCodeEntry: AoidCodeEntry.segmented,
  pasteCodeLabel: 'Paste code',
);

/// The codes the issuer received, in order.
List<String?> _otps(FakeAoidEndpoint fake) => [
  for (final r in fake.nativeRequests)
    if (r.fields.containsKey('otp')) r.fields['otp'],
];

Finder _box(int i) => find.byKey(kAoidMfaDigitBoxKey(i));

Finder get _paste => find.byKey(kAoidMfaPasteCodeKey);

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
  testWidgets('P1 the default theme draws no paste button', (tester) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(tester, flow, theme: _segmented);
    expect(_box(0), findsOneWidget);
    expect(_paste, findsNothing);
  });

  testWidgets('P2 a label and the six boxes: a button with that label', (
    tester,
  ) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(tester, flow, theme: _withPaste);
    expect(_paste, findsOneWidget);
    expect(
      find.descendant(of: _paste, matching: find.text('Paste code')),
      findsOneWidget,
    );
  });

  testWidgets('P3 "Your code: 123-456" fills the boxes and submits once', (
    tester,
  ) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _withPaste);
    _clipboard(tester, 'Your code: 123-456');

    await tester.tap(_paste);
    await _settle(tester);
    expect(_drawn(tester), '123456');
    expect(_otps(fake), ['123456']);
  });

  testWidgets('P4 "12345" submits nothing and shows the notice', (
    tester,
  ) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _withPaste);
    await tester.enterText(find.byKey(kAoidMfaSegmentedFieldKey), '98');
    await tester.pump();
    _clipboard(tester, '12345');

    await tester.tap(_paste);
    await _settle(tester);
    expect(_otps(fake), isEmpty);
    expect(_drawn(tester), '98', reason: 'the field is left as it was');
    expect(find.text('No 6-digit code on the clipboard'), findsOneWidget);
    expect(find.byType(EdenAlert), findsOneWidget);
  });

  testWidgets('P5 the backup field: no paste button', (tester) async {
    final (flow, _) = await _flowAtMfa();
    await _pump(tester, flow, theme: _withPaste);
    expect(_paste, findsOneWidget);

    await tester.tap(find.text('Use a backup code'));
    await tester.pump();
    expect(find.byKey(kAoidMfaBackupFieldKey), findsOneWidget);
    expect(_paste, findsNothing);
  });

  Future<void> rejects(WidgetTester tester, String clip) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _withPaste);
    _clipboard(tester, clip);

    await tester.tap(_paste);
    await _settle(tester);
    expect(_otps(fake), isEmpty, reason: clip);
    expect(_drawn(tester), '', reason: clip);
    expect(find.text('No 6-digit code on the clipboard'), findsOneWidget);
  }

  testWidgets('P6 eight digits are not a code: nothing submitted', (
    tester,
  ) async {
    await rejects(tester, '12345678');
  });

  testWidgets('P7 a phone number is not a code: nothing submitted', (
    tester,
  ) async {
    await rejects(tester, 'Call 555-123-4567');
  });

  testWidgets('P8 "123 456" fills the boxes and submits once', (tester) async {
    final (flow, fake) = await _flowAtMfa();
    await _pump(tester, flow, theme: _withPaste);
    _clipboard(tester, '123 456');

    await tester.tap(_paste);
    await _settle(tester);
    expect(_drawn(tester), '123456');
    expect(_otps(fake), ['123456']);
  });

  testWidgets('P9 two six-digit runs are ambiguous: nothing submitted', (
    tester,
  ) async {
    await rejects(tester, '123456 or 654321');
  });
}
