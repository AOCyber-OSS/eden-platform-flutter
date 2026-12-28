// The native half of the AOID passkey channel.
//
// WHY AN IN-PACKAGE CHANNEL, NOT THE `passkeys` PUB PLUGIN:
// eden_platform_flutter is consumed by ~18 apps on every platform. The
// `passkeys` plugin's web half calls `window.close()` in any web app that has
// not loaded a third-party CDN script, and its Android half adds Play Services
// and minSdk 23 to every Android consumer. This file is the whole native
// surface instead: iOS + macOS only (pubspec `sharedDarwinSource`), the
// AuthenticationServices system framework only, no third-party dependency.
//
// THE CONTRACT IS FROZEN — the Dart half (lib/src/aoid/passkey/
// aoid_platform_passkey_authenticator.dart) carries an identical
// copy. Methods `isSupported` -> Bool and `getAssertion` {rpId, challenge,
// userVerification?, timeoutMs?} -> {credentialId, clientDataJSON,
// authenticatorData, signature, userHandle}, and `createCredential` {rpId,
// challenge, userId, userName, userVerification?, excludedCredentialIds?} ->
// {credentialId, clientDataJSON, attestationObject}, and `biometry` -> faceID |
// touchID | opticID | none, and `reportUnknownCredential` {rpId, credentialId}
// -> Bool (aodex#1837: true once the OS took the report); error codes cancelled, not_associated, unsupported,
// invalid_options, busy, no_window, already_exists, failed. A
// rename on either side fails only at runtime.
//
// WHY RAW BYTES: AOID verifies a signature over
// authenticatorData || SHA-256(clientDataJSON) — the exact bytes the OS
// produced. Every returned field is unpadded base64url of the OS's `Data`,
// as-is. clientDataJSON is never parsed into an object or a String and
// re-serialised; the Dart half never decodes the strings either.
//
// WHY CANCEL AND NO-CREDENTIAL ARE ONE CODE: in the modal flow Apple reports
// "the user dismissed the sheet" and "there is no passkey for this relying
// party" as the same `ASAuthorizationError.canceled`. Telling them apart needs
// the prefer-immediately-available-credentials request option, which also
// hides the cross-device (QR) sheet. Both readings are non-enumerating, so
// both map to `cancelled`.
//
// WHY ONLY THE PLATFORM PROVIDER, MODALLY: the goal is the platform
// authenticator (synced passkeys). Hardware security keys are out of scope,
// so the security-key credential provider is not used. The
// sealed form starts sign-in from a button, so the request is modal
// (`performRequests()`); the server's `mediation: "conditional"` is a browser
// autofill hint and the autofill-assisted request is not used either.
//
// NO OS TEXT CROSSES THE CHANNEL: every FlutterError carries one fixed,
// generic message. The OS error text is read in exactly one place — to choose
// `not_associated` — and is never forwarded.
//
// `timeoutMs` has no equivalent on a platform assertion request; it is
// accepted and ignored (no timer is invented).

#if os(iOS)
import Flutter
import UIKit
#elseif os(macOS)
import FlutterMacOS
import AppKit
#endif
import AuthenticationServices
import LocalAuthentication

public final class AoidPasskeyPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    #if os(iOS)
    let messenger = registrar.messenger()
    #else
    let messenger = registrar.messenger
    #endif
    let channel = FlutterMethodChannel(
      name: "eden_platform_flutter/aoid_passkey",
      binaryMessenger: messenger
    )
    registrar.addMethodCallDelegate(AoidPasskeyPlugin(), channel: channel)
  }

  /// Strong reference to the in-flight `AoidAuthorizationRequest` for the
  /// request's whole lifetime. ASAuthorizationController holds its delegate
  /// weakly: without this the delegate is deallocated, the completion never
  /// arrives, and the Dart future hangs forever. Typed `AnyObject` because the
  /// request class only exists on iOS 16 / macOS 13.
  private var inFlight: AnyObject?

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "isSupported":
      if #available(iOS 16.0, macOS 13.0, *) {
        result(true)
      } else {
        result(false)
      }
    case "getAssertion":
      getAssertion(call.arguments, reply: AoidOnceResult(result))
    case "biometry":
      result(AoidPasskeyPlugin.biometry())
    case "createCredential":
      createCredential(call.arguments, reply: AoidOnceResult(result))
    case "reportUnknownCredential":
      reportUnknownCredential(call.arguments, reply: AoidOnceResult(result))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  /// The enrolled biometry's name. `canEvaluatePolicy` only asks; it never
  /// shows a prompt, so no usage description is involved.
  static func biometry() -> String {
    let context = LAContext()
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
      return "none"
    }
    if #available(iOS 17.0, macOS 14.0, *), context.biometryType == .opticID { return "opticID" }
    switch context.biometryType {
    case .faceID: return "faceID"
    case .touchID: return "touchID"
    default: return "none"
    }
  }

  private func getAssertion(_ arguments: Any?, reply: AoidOnceResult) {
    guard
      let args = arguments as? [String: Any],
      let rpId = args["rpId"] as? String, !rpId.isEmpty,
      let challengeText = args["challenge"] as? String,
      let challenge = Data(aoidBase64URL: challengeText), !challenge.isEmpty
    else {
      reply.error("invalid_options")
      return
    }
    let userVerification = args["userVerification"] as? String
    // args["timeoutMs"]: accepted and ignored (see the header).

    guard #available(iOS 16.0, macOS 13.0, *) else {
      reply.error("unsupported")
      return
    }
    if inFlight != nil {
      reply.error("busy")
      return
    }
    guard let anchor = AoidPasskeyPlugin.presentationAnchor() else {
      reply.error("no_window")
      return
    }

    let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
      relyingPartyIdentifier: rpId
    )
    // allowedCredentials stays EMPTY: the discoverable flow lets the user
    // pick any passkey for this relying party.
    let assertion = provider.createCredentialAssertionRequest(challenge: challenge)
    if let preference = AoidAuthorizationRequest.preference(userVerification) {
      assertion.userVerificationPreference = preference
    }
    run(assertion, anchor: anchor, reply: reply)
  }

  /// Creates a platform passkey for the user AOID named in its options.
  private func createCredential(_ arguments: Any?, reply: AoidOnceResult) {
    guard
      let args = arguments as? [String: Any],
      let rpId = args["rpId"] as? String, !rpId.isEmpty,
      let challengeText = args["challenge"] as? String,
      let challenge = Data(aoidBase64URL: challengeText), !challenge.isEmpty,
      let userIdText = args["userId"] as? String,
      let userId = Data(aoidBase64URL: userIdText), !userId.isEmpty,
      let userName = args["userName"] as? String, !userName.isEmpty,
      let excluded = AoidPasskeyPlugin.credentialIDs(args["excludedCredentialIds"])
    else {
      reply.error("invalid_options")
      return
    }
    guard #available(iOS 16.0, macOS 13.0, *) else {
      reply.error("unsupported")
      return
    }
    if inFlight != nil {
      reply.error("busy")
      return
    }
    guard let anchor = AoidPasskeyPlugin.presentationAnchor() else {
      reply.error("no_window")
      return
    }
    let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
      relyingPartyIdentifier: rpId
    )
    let registration = provider.createCredentialRegistrationRequest(
      challenge: challenge, name: userName, userID: userId
    )
    if let preference = AoidAuthorizationRequest.preference(args["userVerification"] as? String) {
      registration.userVerificationPreference = preference
    }
    if !excluded.isEmpty {
      // The OS keeps one passkey per relying party and user id, and AOID uses
      // one user id per account: an OS that cannot take this list would
      // overwrite the passkey it names. Create nothing there.
      guard #available(iOS 17.4, macOS 13.5, *) else {
        reply.error("unsupported")
        return
      }
      registration.excludedCredentials = excluded.map {
        ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
      }
    }
    run(registration, anchor: anchor, reply: reply)
  }

  /// Tells the OS that a passkey of this app's relying party no longer exists
  /// on the server, so it deletes or hides it (aodex#1837). iOS 26 / macOS 26
  /// and later; older systems answer `unsupported`. Never shows UI.
  ///
  /// The app calls this only after its server removed the passkey, with the
  /// credential id it kept when the passkey was made on this device.
  private func reportUnknownCredential(_ arguments: Any?, reply: AoidOnceResult) {
    guard
      let args = arguments as? [String: Any],
      let rpId = args["rpId"] as? String, !rpId.isEmpty,
      let idText = args["credentialId"] as? String,
      let credentialId = Data(aoidBase64URL: idText), !credentialId.isEmpty
    else {
      reply.error("invalid_options")
      return
    }
    guard #available(iOS 26.0, macOS 26.0, *) else {
      reply.error("unsupported")
      return
    }
    Task {
      do {
        try await ASCredentialUpdater().reportUnknownPublicKeyCredential(
          relyingPartyIdentifier: rpId, credentialID: credentialId
        )
        reply.success(true)
      } catch {
        // NO OS TEXT CROSSES THE CHANNEL.
        reply.error("failed")
      }
    }
  }

  /// The decoded ids; empty when absent, nil when any entry is malformed.
  static func credentialIDs(_ value: Any?) -> [Data]? {
    guard let value = value else { return [] }
    guard let texts = value as? [String] else { return nil }
    let ids = texts.compactMap { Data(aoidBase64URL: $0) }.filter { !$0.isEmpty }
    return ids.count == texts.count ? ids : nil
  }

  @available(iOS 16.0, macOS 13.0, *)
  private func run(
    _ authorization: ASAuthorizationRequest, anchor: ASPresentationAnchor, reply: AoidOnceResult
  ) {
    let request = AoidAuthorizationRequest(authorization, anchor: anchor) { [weak self] outcome in
      self?.inFlight = nil
      switch outcome {
      case .completed(let fields):
        reply.success(fields)
      case .notCompleted(let code):
        reply.error(code)
      }
    }
    inFlight = request
    request.perform()
  }

  /// Where the system sheet is presented. Never force-unwrapped: no window
  /// means `no_window`, not a crash.
  static func presentationAnchor() -> ASPresentationAnchor? {
    #if os(iOS)
    let scene = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .first { $0.activationState == .foregroundActive }
    guard let windows = scene?.windows else { return nil }
    return windows.first { $0.isKeyWindow } ?? windows.first
    #else
    return NSApplication.shared.keyWindow ?? NSApplication.shared.mainWindow
    #endif
  }

  /// The one way an error leaves this plugin: a contract code and a FIXED
  /// generic message. Never OS text, never details.
  static func flutterError(_ code: String) -> FlutterError {
    return FlutterError(code: code, message: "Passkey sign-in did not complete.", details: nil)
  }
}

/// The closed error table: ONE switch from an authorization error to a
/// contract code. Everything not named here is `failed`.
enum AoidPasskeyErrorTable {
  static func code(for error: Error) -> String {
    guard let authorizationError = error as? ASAuthorizationError else {
      return "failed"
    }
    if #available(iOS 18.0, macOS 15.0, *),
      authorizationError.code == .matchedExcludedCredential
    {
      return "already_exists"
    }
    switch authorizationError.code {
    case .canceled:
      // Dismissed OR no credential — Apple does not distinguish them here.
      return "cancelled"
    case .failed
    where authorizationError.localizedDescription.contains("is not associated with domain"):
      // Matched ONLY to choose the code; the text itself is never forwarded.
      // Locale-dependent by nature (Apple exposes no dedicated code for it).
      return "not_associated"
    default:
      return "failed"
    }
  }
}

/// A FlutterResult that can be invoked exactly once. A second invocation
/// crashes the engine, so later calls are dropped. Always delivers on the
/// main (platform) thread.
final class AoidOnceResult {
  private var result: FlutterResult?

  init(_ result: @escaping FlutterResult) {
    self.result = result
  }

  func success(_ value: Any?) {
    guard let deliver = result else { return }
    result = nil
    if Thread.isMainThread {
      deliver(value)
    } else {
      DispatchQueue.main.async { deliver(value) }
    }
  }

  func error(_ code: String) {
    success(AoidPasskeyPlugin.flutterError(code))
  }
}

enum AoidAuthorizationOutcome {
  case completed([String: String])
  case notCompleted(String)
}

/// One modal platform-passkey request, an assertion or a registration. Lives (held by the plugin's
/// `inFlight`) until the controller calls back exactly once.
@available(iOS 16.0, macOS 13.0, *)
final class AoidAuthorizationRequest: NSObject, ASAuthorizationControllerDelegate,
  ASAuthorizationControllerPresentationContextProviding
{
  private let controller: ASAuthorizationController
  private let anchor: ASPresentationAnchor
  private var completion: ((AoidAuthorizationOutcome) -> Void)?

  init(
    _ request: ASAuthorizationRequest,
    anchor: ASPresentationAnchor,
    completion: @escaping (AoidAuthorizationOutcome) -> Void
  ) {
    self.controller = ASAuthorizationController(authorizationRequests: [request])
    self.anchor = anchor
    self.completion = completion
    super.init()
    controller.delegate = self
    controller.presentationContextProvider = self
  }

  func perform() {
    controller.performRequests()
  }

  func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
    return anchor
  }

  func authorizationController(
    controller: ASAuthorizationController,
    didCompleteWithAuthorization authorization: ASAuthorization
  ) {
    if let registration = authorization.credential
      as? ASAuthorizationPlatformPublicKeyCredentialRegistration
    {
      guard
        let credentialId = AoidAuthorizationRequest.encoded(registration.credentialID),
        let clientDataJSON = AoidAuthorizationRequest.encoded(registration.rawClientDataJSON),
        let attestationObject = AoidAuthorizationRequest.encoded(registration.rawAttestationObject)
      else {
        finish(.notCompleted("failed"))
        return
      }
      finish(.completed([
        "credentialId": credentialId,
        "clientDataJSON": clientDataJSON,
        "attestationObject": attestationObject,
      ]))
      return
    }
    guard
      let assertion = authorization.credential
        as? ASAuthorizationPlatformPublicKeyCredentialAssertion,
      let credentialId = AoidAuthorizationRequest.encoded(assertion.credentialID),
      let clientDataJSON = AoidAuthorizationRequest.encoded(assertion.rawClientDataJSON),
      let authenticatorData = AoidAuthorizationRequest.encoded(assertion.rawAuthenticatorData),
      let signature = AoidAuthorizationRequest.encoded(assertion.signature),
      // REQUIRED: AOID's discoverable finish resolves the account from the
      // user handle. A nil or empty userID is `failed`, never an empty field.
      let userHandle = AoidAuthorizationRequest.encoded(assertion.userID)
    else {
      finish(.notCompleted("failed"))
      return
    }
    finish(.completed([
      "credentialId": credentialId,
      "clientDataJSON": clientDataJSON,
      "authenticatorData": authenticatorData,
      "signature": signature,
      "userHandle": userHandle,
    ]))
  }

  func authorizationController(
    controller: ASAuthorizationController,
    didCompleteWithError error: Error
  ) {
    finish(.notCompleted(AoidPasskeyErrorTable.code(for: error)))
  }

  private func finish(_ outcome: AoidAuthorizationOutcome) {
    guard let complete = completion else { return }
    completion = nil
    complete(outcome)
  }

  /// Unpadded base64url of the OS's bytes, as-is; nil when absent or empty.
  /// Takes `Data?` so it accepts the SDK's property whether it is imported as
  /// optional or not.
  static func encoded(_ data: Data?) -> String? {
    guard let data = data, !data.isEmpty else { return nil }
    return data.aoidBase64URLString()
  }

  static func preference(_ value: String?)
    -> ASAuthorizationPublicKeyCredentialUserVerificationPreference?
  {
    switch value {
    case "required": return .required
    case "preferred": return .preferred
    case "discouraged": return .discouraged
    default: return nil  // absent or unknown: keep the OS default
    }
  }
}

extension Data {
  /// Decodes base64url, padded or not (go-webauthn emits it unpadded).
  init?(aoidBase64URL text: String) {
    var base64 = text
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    while base64.hasSuffix("=") { base64.removeLast() }
    switch base64.count % 4 {
    case 1: return nil
    case 2: base64 += "=="
    case 3: base64 += "="
    default: break
    }
    self.init(base64Encoded: base64)
  }

  /// Unpadded base64url of these exact bytes.
  func aoidBase64URLString() -> String {
    return base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}
