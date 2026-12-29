import CryptoKit
import ExpoModulesCore
import Foundation
import LocalAuthentication
import Photos
import Security
import UIKit

/// Photo Vault 96 native key protection (iOS).
///
/// Preferred path: an EC P-256 key generated inside the Secure Enclave,
/// access-controlled with `.biometryCurrentSet`, so decrypting (unwrapping
/// the vault KEK) requires Face ID / Touch ID and a newly enrolled biometric
/// cannot unwrap old blobs. The KEK is wrapped with ECIES
/// (X9.63 SHA-256 + AES-GCM) to the Enclave public key; the private key
/// never leaves the Enclave.
///
/// Fallback path (Simulator, or Enclave key creation refused): a random
/// AES-256 key stored as a Keychain item with the same biometric access
/// control, used with CryptoKit AES-GCM. `getSecurityLevel()` always states
/// which path is actually in use — the fallback is never reported as
/// Secure Enclave.
///
/// Honest limits: the unwrapped KEK crosses the bridge as base64 because the
/// existing JS layer encrypts .pv96 files with it. This protects the KEK at
/// rest and gates its release on biometrics; it does not make a compromised
/// JS runtime safe. iOS has no FLAG_SECURE equivalent, so screen privacy is
/// a blur overlay, not screenshot blocking.
public class Vault96NativeModule: Module {
  private static let keyTag = Data("com.msr4096.photovault96.vault96-kek-wrap-v1".utf8)
  private static let fallbackService = "com.msr4096.photovault96.vault96"
  private static let fallbackAccount = "kek-wrap-aes-v1"
  private static let eciesAlgorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
  private static let blurTag = 9601

  public func definition() -> ModuleDefinition {
    Name("Vault96Native")

    Function("getSecurityLevel") { () -> [String: Any] in
      self.securityReport()
    }

    AsyncFunction("ensureKey") { (promise: Promise) in
      do {
        try self.ensureKey()
        promise.resolve(self.securityReport())
      } catch {
        promise.reject("ERR_VAULT96_KEY", "Could not create the vault key: \(error.localizedDescription)")
      }
    }

    AsyncFunction("wrapKek") { (kekBase64: String, promise: Promise) in
      guard let kek = Data(base64Encoded: kekBase64) else {
        promise.reject("ERR_VAULT96_BASE64", "Invalid base64 input")
        return
      }
      guard kek.count == 32 else {
        promise.reject("ERR_VAULT96_KEK", "KEK must be 32 bytes, got \(kek.count)")
        return
      }
      do {
        try self.ensureKey()
        if let privateKey = self.secureEnclaveKey(context: nil),
           let publicKey = SecKeyCopyPublicKey(privateKey) {
          var error: Unmanaged<CFError>?
          guard let ciphertext = SecKeyCreateEncryptedData(
            publicKey, Self.eciesAlgorithm, kek as CFData, &error
          ) as Data? else {
            throw Self.cfError(error, fallback: "Secure Enclave wrap failed")
          }
          promise.resolve([
            "v": 1,
            "platform": "ios",
            "alg": "ecies-p256-sha256-aesgcm+secure-enclave",
            "ciphertext": ciphertext.base64EncodedString(),
            "iv": "",
            "level": "secure-enclave"
          ])
        } else {
          // Fallback: retrieving the Keychain AES key prompts for biometrics.
          let key = try self.fallbackKey(reason: "Protect your vault key")
          let sealed = try AES.GCM.seal(kek, using: SymmetricKey(data: key))
          guard let combined = sealed.combined else {
            promise.reject("ERR_VAULT96_CRYPTO", "AES-GCM seal produced no combined box")
            return
          }
          promise.resolve([
            "v": 1,
            "platform": "ios",
            "alg": "aes-256-gcm+keychain",
            "ciphertext": combined.base64EncodedString(),
            "iv": "",
            "level": "keychain"
          ])
        }
      } catch {
        promise.reject("ERR_VAULT96_CRYPTO", "Wrap failed: \(error.localizedDescription)")
      }
    }

    AsyncFunction("unwrapKek") { (ciphertextBase64: String, _ivBase64: String, promise: Promise) in
      guard let ciphertext = Data(base64Encoded: ciphertextBase64) else {
        promise.reject("ERR_VAULT96_BASE64", "Invalid base64 input")
        return
      }
      do {
        if self.secureEnclaveKey(context: nil) != nil {
          // Fetching with an LAContext makes the Enclave operation prompt
          // with our reason; the private-key use itself enforces biometrics.
          let context = LAContext()
          context.localizedReason = "Unlock your vault"
          guard let privateKey = self.secureEnclaveKey(context: context) else {
            promise.reject("ERR_VAULT96_KEY", "Secure Enclave key not found")
            return
          }
          var error: Unmanaged<CFError>?
          guard let kek = SecKeyCreateDecryptedData(
            privateKey, Self.eciesAlgorithm, ciphertext as CFData, &error
          ) as Data? else {
            throw Self.cfError(error, fallback: "Secure Enclave unwrap failed (biometric cancelled or key invalidated)")
          }
          promise.resolve(kek.base64EncodedString())
        } else {
          let key = try self.fallbackKey(reason: "Unlock your vault")
          let box = try AES.GCM.SealedBox(combined: ciphertext)
          let kek = try AES.GCM.open(box, using: SymmetricKey(data: key))
          promise.resolve(kek.base64EncodedString())
        }
      } catch {
        promise.reject("ERR_VAULT96_CRYPTO", "Unwrap failed: \(error.localizedDescription)")
      }
    }

    Function("deleteKey") { () -> Bool in
      var deleted = false
      let enclaveQuery: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: Self.keyTag,
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
      ]
      if SecItemDelete(enclaveQuery as CFDictionary) == errSecSuccess { deleted = true }
      let fallbackQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: Self.fallbackService,
        kSecAttrAccount as String: Self.fallbackAccount
      ]
      if SecItemDelete(fallbackQuery as CFDictionary) == errSecSuccess { deleted = true }
      return deleted
    }

    // Asks Photos to delete originals after the encrypted copy is committed.
    // iOS shows its own confirmation; `confirmed` reflects the Photos result.
    // Input is PHAsset localIdentifiers (what expo-media-library exposes as
    // the asset id on iOS).
    AsyncFunction("requestDeleteOriginals") { (localIdentifiers: [String], promise: Promise) in
      guard !localIdentifiers.isEmpty else {
        promise.reject("ERR_VAULT96_URI", "No photo identifiers supplied")
        return
      }
      let requestDelete = {
        let assets = PHAsset.fetchAssets(withLocalIdentifiers: localIdentifiers, options: nil)
        guard assets.count > 0 else {
          promise.reject("ERR_VAULT96_DELETE", "None of the supplied photos were found")
          return
        }
        PHPhotoLibrary.shared().performChanges({
          PHAssetChangeRequest.deleteAssets(assets)
        }) { success, error in
          if success {
            promise.resolve([
              "requested": true,
              "confirmed": true,
              "count": assets.count,
              "detail": "Photos confirmed the deletion."
            ] as [String: Any])
          } else if let error = error {
            // User tapping Cancel in the Photos dialog lands here too.
            promise.resolve([
              "requested": true,
              "confirmed": false,
              "count": 0,
              "detail": "Photos did not delete: \(error.localizedDescription)"
            ] as [String: Any])
          } else {
            promise.resolve([
              "requested": true,
              "confirmed": false,
              "count": 0,
              "detail": "Photos did not confirm the deletion."
            ] as [String: Any])
          }
        }
      }
      let status = PHPhotoLibrary.authorizationStatus(for: .readWrite)
      switch status {
      case .authorized, .limited:
        requestDelete()
      case .notDetermined:
        PHPhotoLibrary.requestAuthorization(for: .readWrite) { newStatus in
          if newStatus == .authorized || newStatus == .limited {
            requestDelete()
          } else {
            promise.reject("ERR_VAULT96_PERMISSION", "Photo library access was not granted")
          }
        }
      default:
        promise.reject("ERR_VAULT96_PERMISSION", "Photo library access is denied or restricted")
      }
    }

    // Privacy blur overlay. iOS cannot block screenshots; this covers the
    // app content (including the app-switcher snapshot taken while it is on)
    // until JS turns it off. Enable it when the vault locks/backgrounds.
    Function("setSecureScreen") { (enabled: Bool) -> Bool in
      var applied = false
      let apply = {
        guard let window = UIApplication.shared.connectedScenes
          .compactMap({ $0 as? UIWindowScene })
          .flatMap({ $0.windows })
          .first(where: { $0.isKeyWindow }) else { return }
        if enabled {
          if window.viewWithTag(Self.blurTag) == nil {
            let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterialDark))
            blur.tag = Self.blurTag
            blur.frame = window.bounds
            blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            window.addSubview(blur)
          }
        } else {
          window.viewWithTag(Self.blurTag)?.removeFromSuperview()
        }
        applied = true
      }
      if Thread.isMainThread {
        apply()
      } else {
        DispatchQueue.main.sync(execute: apply)
      }
      return applied
    }
  }

  // MARK: - Keys

  private func ensureKey() throws {
    if secureEnclaveKey(context: nil) != nil || fallbackKeyExists() {
      return
    }
    if createSecureEnclaveKey() {
      return
    }
    try createFallbackKey()
  }

  private func secureEnclaveKey(context: LAContext?) -> SecKey? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: Self.keyTag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true
    ]
    if let context = context {
      query[kSecUseAuthenticationContext as String] = context
    }
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
          let key = item else {
      return nil
    }
    // SecItemCopyMatching with kSecReturnRef returns a SecKey for kSecClassKey.
    return (key as! SecKey)
  }

  private func createSecureEnclaveKey() -> Bool {
    #if targetEnvironment(simulator)
      return false // No Secure Enclave in the Simulator; fallback is used and reported.
    #else
      var accessError: Unmanaged<CFError>?
      // biometryCurrentSet: a newly enrolled Face ID / fingerprint cannot
      // use this key. If biometrics are not enrolled, creation can still
      // succeed but use will fail until enrolment; the PIN-wrapped KEK copy
      // in JS is the recovery path.
      guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet],
        &accessError
      ) else {
        return false
      }
      let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: [
          kSecAttrIsPermanent as String: true,
          kSecAttrApplicationTag as String: Self.keyTag,
          kSecAttrAccessControl as String: access
        ]
      ]
      var error: Unmanaged<CFError>?
      return SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil
    #endif
  }

  private func fallbackKeyExists() -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.fallbackService,
      kSecAttrAccount as String: Self.fallbackAccount,
      kSecReturnAttributes as String: true
    ]
    return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
  }

  private func createFallbackKey() throws {
    var accessError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      [.biometryCurrentSet],
      &accessError
    ) else {
      throw Self.cfError(accessError, fallback: "Could not create Keychain access control")
    }
    var keyBytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes) == errSecSuccess else {
      throw NSError(domain: "Vault96Native", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Secure random generation failed"])
    }
    let attributes: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.fallbackService,
      kSecAttrAccount as String: Self.fallbackAccount,
      kSecAttrAccessControl as String: access,
      kSecValueData as String: Data(keyBytes)
    ]
    let status = SecItemAdd(attributes as CFDictionary, nil)
    guard status == errSecSuccess || status == errSecDuplicateItem else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                    userInfo: [NSLocalizedDescriptionKey: "Keychain add failed (\(status))"])
    }
  }

  /// Retrieving the fallback key triggers the biometric prompt via its
  /// access control; the LAContext supplies the prompt reason.
  private func fallbackKey(reason: String) throws -> Data {
    let context = LAContext()
    context.localizedReason = reason
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.fallbackService,
      kSecAttrAccount as String: Self.fallbackAccount,
      kSecReturnData as String: true,
      kSecUseAuthenticationContext as String: context
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data, data.count == 32 else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                    userInfo: [NSLocalizedDescriptionKey: "Keychain key unavailable (\(status)); biometric may have been cancelled or not enrolled"])
    }
    return data
  }

  // MARK: - Reporting

  private func securityReport() -> [String: Any] {
    let enclave = secureEnclaveKey(context: nil) != nil
    let fallback = !enclave && fallbackKeyExists()
    let level = enclave ? "secure-enclave" : (fallback ? "keychain" : "unavailable")
    let context = LAContext()
    var authError: NSError?
    let biometricAvailable = context.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics, error: &authError
    )
    return [
      "platform": "ios",
      "available": true,
      "keyExists": enclave || fallback,
      "level": level,
      "hardwareBacked": enclave,
      "strongBox": false,
      "secureEnclave": enclave,
      "biometricBound": enclave || fallback,
      "biometricAvailable": biometricAvailable,
      "detail": enclave
        ? "EC P-256 key in Secure Enclave, Face ID / Touch ID required to unwrap."
        : (fallback
          ? "WARNING: no Secure Enclave key; AES-256 key in Keychain with biometric access control."
          : "No vault key yet; call ensureKey().")
    ]
  }

  private static func cfError(_ error: Unmanaged<CFError>?, fallback: String) -> Error {
    if let error = error?.takeRetainedValue() {
      return error as Error
    }
    return NSError(domain: "Vault96Native", code: 2,
                   userInfo: [NSLocalizedDescriptionKey: fallback])
  }
}
