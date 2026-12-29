// Bridge to the local Expo module `vault96-native`
// (mobile/modules/vault96-native). It protects the vault KEK at rest:
// Android Keystore (StrongBox when present, TEE otherwise) or iOS Secure
// Enclave (Keychain fallback), with biometric-bound key use for every
// wrap/unwrap. JS stores only the wrapped KEK blob next to the existing
// PIN-wrapped copy (src/security.ts), which stays the recovery path when
// biometrics change and the native key is invalidated.
//
// Honest fallback: in Expo Go, on web, or in any build made before this
// module existed, the native module is absent. Every function then reports
// unavailable or throws — it never pretends hardware protection exists.
// The app must keep working on the PIN path in that case.
import { requireOptionalNativeModule } from 'expo-modules-core';

export type NativeSecurityLevel =
  | 'strongbox'
  | 'tee'
  | 'software'
  | 'secure-enclave'
  | 'keychain'
  | 'unknown'
  | 'unavailable';

export type NativeSecurityReport = {
  platform: 'android' | 'ios' | 'unavailable';
  /** True only when the native module is present in this build. */
  available: boolean;
  keyExists: boolean;
  level: NativeSecurityLevel;
  hardwareBacked: boolean;
  strongBox: boolean;
  secureEnclave: boolean;
  biometricBound: boolean;
  biometricAvailable: boolean;
  detail: string;
};

export type WrappedKek96 = {
  v: 1;
  platform: 'android' | 'ios';
  alg: string;
  /** Base64 wrapped KEK. Store this; it is useless without the device key. */
  ciphertext: string;
  /** Base64 IV on Android; empty on iOS (ECIES / combined AES-GCM box). */
  iv: string;
  level: NativeSecurityLevel;
};

export type DeleteOriginalsResult = {
  requested: boolean;
  /**
   * true/false when the platform confirmed the outcome (iOS, old Android),
   * null on Android 11+ where the system dialog result is not observed —
   * the caller must re-check each asset before reporting it deleted.
   */
  confirmed: boolean | null;
  count: number;
  detail: string;
};

type Vault96NativeModule = {
  getSecurityLevel(): NativeSecurityReport;
  ensureKey(): Promise<NativeSecurityReport>;
  wrapKek(kekBase64: string): Promise<WrappedKek96>;
  unwrapKek(ciphertextBase64: string, ivBase64: string): Promise<string>;
  deleteKey(): boolean;
  requestDeleteOriginals(ids: string[]): Promise<DeleteOriginalsResult>;
  setSecureScreen(enabled: boolean): boolean;
};

const native = requireOptionalNativeModule<Vault96NativeModule>('Vault96Native');

export const native96Available = native !== null;

const UNAVAILABLE_REPORT: NativeSecurityReport = {
  platform: 'unavailable',
  available: false,
  keyExists: false,
  level: 'unavailable',
  hardwareBacked: false,
  strongBox: false,
  secureEnclave: false,
  biometricBound: false,
  biometricAvailable: false,
  detail:
    'Vault96Native is not in this build (Expo Go, web, or an older binary). ' +
    'KEK protection is the PIN-wrapped copy only; rebuild the app to enable ' +
    'Keystore / Secure Enclave protection.',
};

function requireNative(): Vault96NativeModule {
  if (!native) throw new Error(UNAVAILABLE_REPORT.detail);
  return native;
}

/** Never throws: an absent module reports level "unavailable". */
export function getNativeSecurityReport96(): NativeSecurityReport {
  if (!native) return UNAVAILABLE_REPORT;
  try {
    return native.getSecurityLevel();
  } catch {
    return UNAVAILABLE_REPORT;
  }
}

/** Creates the device key if absent and reports the level actually achieved. */
export async function ensureNativeKey96(): Promise<NativeSecurityReport> {
  return requireNative().ensureKey();
}

/**
 * Wraps the 32-byte vault KEK under the device key. Prompts for biometrics
 * (Android per-use CryptoObject; iOS fallback Keychain access — Secure
 * Enclave public-key wrap itself needs no prompt, unwrap does).
 */
export async function wrapKek96(kek: Uint8Array): Promise<WrappedKek96> {
  if (kek.length !== 32) throw new Error(`KEK must be 32 bytes, got ${kek.length}`);
  return requireNative().wrapKek(bytesToBase64(kek));
}

/**
 * Unwraps a blob from wrapKek96 after biometric authentication.
 * Throws on cancel, on a key invalidated by a new biometric enrolment
 * (fall back to the PIN-wrapped copy, then re-wrap), or when unavailable.
 */
export async function unwrapKek96(wrapped: WrappedKek96): Promise<Uint8Array> {
  if (wrapped.v !== 1) throw new Error(`Unsupported wrapped KEK version ${wrapped.v}`);
  const kek = base64ToBytes(await requireNative().unwrapKek(wrapped.ciphertext, wrapped.iv));
  if (kek.length !== 32) throw new Error('Unwrapped KEK has the wrong length');
  return kek;
}

/** Deletes the device key. Wrapped blobs become permanently unopenable. */
export function deleteNativeKey96(): boolean {
  return requireNative().deleteKey();
}

/**
 * Requests deletion of originals. Call ONLY after the encrypted copy is
 * committed and verified (journal state 'committed' in src/security.ts).
 * Android takes content:// MediaStore URIs; iOS takes PHAsset
 * localIdentifiers (the expo-media-library asset id). See `confirmed`.
 */
export async function requestDeleteOriginals96(ids: string[]): Promise<DeleteOriginalsResult> {
  if (ids.length === 0) throw new Error('No originals supplied for deletion');
  return requireNative().requestDeleteOriginals(ids);
}

/**
 * Android: FLAG_SECURE (blocks screenshots/recording/recents thumbnail).
 * iOS: blur overlay (iOS cannot block screenshots). Returns false when the
 * native module or a window is unavailable — never fakes protection.
 */
export function setSecureScreen96(enabled: boolean): boolean {
  if (!native) return false;
  try {
    return native.setSecureScreen(enabled);
  } catch {
    return false;
  }
}

// Base64 without Buffer/btoa so it works in Hermes and tests alike.
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP: Record<string, number> = Object.fromEntries(
  [...B64].map((c, i) => [c, i]),
);

export function bytesToBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    out += i + 1 < bytes.length ? B64[(n >> 6) & 63] : '=';
    out += i + 2 < bytes.length ? B64[n & 63] : '=';
  }
  return out;
}

export function base64ToBytes(text: string): Uint8Array {
  const clean = text.replace(/=+$/, '');
  const out = new Uint8Array(Math.floor((clean.length * 6) / 8));
  let bits = 0;
  let value = 0;
  let pos = 0;
  for (const c of clean) {
    const digit = B64_LOOKUP[c];
    if (digit === undefined) throw new Error('Invalid base64 input');
    value = (value << 6) | digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = (value >> bits) & 255;
    }
  }
  return out.slice(0, pos);
}
