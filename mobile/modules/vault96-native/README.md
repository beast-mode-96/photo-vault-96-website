# vault96-native — Photo Vault 96 native key protection

Local Expo module (SDK 54). JS entry point: `mobile/src/native96.ts`.
No `app.json` plugin entry is needed: Expo autolinking discovers local
modules under `mobile/modules/` automatically. A **new native build**
(dev client / EAS build) is required — this code does not exist in Expo Go
or in binaries built before it was added, and the JS bridge reports that
honestly instead of pretending protection is on.

## What it does

The vault KEK is never stored in the Keystore/Enclave. A device key wraps
it; JS stores only the wrapped blob, next to the existing PIN-wrapped copy
(`mobile/src/security.ts`), which remains the recovery path.

| Capability | Android (Kotlin) | iOS (Swift) |
|---|---|---|
| Device key | AES-256-GCM in Android Keystore, StrongBox tried first, TEE fallback | EC P-256 in Secure Enclave; AES-256 Keychain key fallback (Simulator / Enclave refused) |
| Wrap KEK | AES-GCM encrypt, biometric `CryptoObject` | ECIES (X9.63 SHA-256 + AES-GCM) to Enclave public key; fallback AES-GCM |
| Unwrap KEK | AES-GCM decrypt, biometric `CryptoObject` per use | Enclave private-key decrypt with `LAContext`; fallback Keychain read |
| Biometric binding | `AUTH_BIOMETRIC_STRONG`, per-use auth, invalidated by new enrolment | `.biometryCurrentSet` access control |
| Delete originals | `MediaStore.createDeleteRequest` consent dialog (Android 11+); direct delete before | `PHPhotoLibrary` delete request with system confirmation |
| Screen privacy | `FLAG_SECURE` toggle | Blur overlay toggle (iOS cannot block screenshots) |
| Security report | Real level from `KeyInfo`: `strongbox` / `tee` / `software` | `secure-enclave` / `keychain` / `unavailable` |

## API (via `src/native96.ts`)

- `native96Available` — false in Expo Go / web / old binaries.
- `getNativeSecurityReport96()` — never throws; absent module reports
  `level: "unavailable"`, `hardwareBacked: false`.
- `ensureNativeKey96()` — create the device key if absent, report the level
  actually achieved (never assumed).
- `wrapKek96(kek)` / `unwrapKek96(wrapped)` — biometric-gated; KEK is
  32 bytes. Store the returned blob; on unwrap failure (cancel, or key
  invalidated by a new fingerprint/face enrolment) fall back to the
  PIN-wrapped copy, then `deleteNativeKey96()` + `ensureNativeKey96()` +
  `wrapKek96()` to rebind.
- `requestDeleteOriginals96(ids)` — call only after the encrypted copy is
  committed and verified (journal `committed`). Android takes `content://`
  MediaStore URIs, iOS takes PHAsset localIdentifiers. On Android 11+
  `confirmed` is `null` (system dialog result not observed): re-check each
  asset is actually gone before reporting the original deleted.
- `setSecureScreen96(enabled)` — Android `FLAG_SECURE`; iOS blur overlay.
  Returns `false` when unavailable.

## Honest limits

- The unwrapped KEK crosses the JS bridge as base64 because the existing JS
  layer encrypts `.pv96` files with it. This module protects the KEK at
  rest and gates its release on biometrics; it does not make a compromised
  JS runtime safe.
- A software-backed Android key or the iOS Keychain fallback is reported as
  such in the security report — check `level`/`hardwareBacked` in the UI
  instead of claiming hardware protection everywhere.
- iOS blur does not block screenshots or screen recording; it covers the
  content and the app-switcher snapshot while enabled.
- Not yet wired into `App.tsx`, and not compiled or device-tested in this
  change. First native build must verify: StrongBox/TEE level on Sultan's
  phone, biometric wrap/unwrap round trip, enrolment-invalidation fallback
  to PIN, delete-original dialog, and `FLAG_SECURE` behaviour.
