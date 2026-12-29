package com.msr4096.photovault96.vault96native

import android.app.Activity
import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.view.WindowManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.KeyFactory
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Photo Vault 96 native key protection (Android).
 *
 * The vault KEK itself never lives in the Keystore. A non-exportable
 * AES-256-GCM key is generated inside Android Keystore (StrongBox when the
 * device offers it, TEE otherwise), bound to strong biometrics with
 * per-use authentication: every wrap/unwrap must pass a BiometricPrompt
 * whose CryptoObject carries the cipher, so the cipher is unusable until
 * the user authenticates. JS stores only the wrapped KEK blob.
 *
 * Honest limits: the unwrapped KEK crosses the bridge as base64 because the
 * existing JS layer encrypts .pv96 files with it. This module protects the
 * KEK at rest and gates its release on biometrics; it does not make a
 * compromised JS runtime safe.
 */
class Vault96NativeModule : Module() {

  private companion object {
    const val KEY_ALIAS = "vault96-kek-wrap-v1"
    const val KEYSTORE = "AndroidKeyStore"
    const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val GCM_TAG_BITS = 128
    const val DELETE_REQUEST_CODE = 9601
  }

  override fun definition() = ModuleDefinition {
    Name("Vault96Native")

    Function("getSecurityLevel") { securityReport() }

    AsyncFunction("ensureKey") { promise: Promise ->
      try {
        ensureKey()
        promise.resolve(securityReport())
      } catch (e: Exception) {
        promise.reject("ERR_VAULT96_KEY", "Could not create the vault key: ${e.message}", e)
      }
    }

    AsyncFunction("wrapKek") { kekBase64: String, promise: Promise ->
      val kek = decodeBase64(kekBase64, promise) ?: return@AsyncFunction
      if (kek.size != 32) {
        promise.reject("ERR_VAULT96_KEK", "KEK must be 32 bytes, got ${kek.size}", null)
        return@AsyncFunction
      }
      authenticateCipher(Cipher.ENCRYPT_MODE, null, "Protect your vault key", promise) { cipher ->
        val ciphertext = cipher.doFinal(kek)
        mapOf(
          "v" to 1,
          "platform" to "android",
          "alg" to "aes-256-gcm+keystore",
          "ciphertext" to Base64.encodeToString(ciphertext, Base64.NO_WRAP),
          "iv" to Base64.encodeToString(cipher.iv, Base64.NO_WRAP),
          "level" to levelName()
        )
      }
    }

    AsyncFunction("unwrapKek") { ciphertextBase64: String, ivBase64: String, promise: Promise ->
      val ciphertext = decodeBase64(ciphertextBase64, promise) ?: return@AsyncFunction
      val iv = decodeBase64(ivBase64, promise) ?: return@AsyncFunction
      authenticateCipher(Cipher.DECRYPT_MODE, iv, "Unlock your vault", promise) { cipher ->
        Base64.encodeToString(cipher.doFinal(ciphertext), Base64.NO_WRAP)
      }
    }

    Function("deleteKey") {
      val ks = keyStore()
      if (ks.containsAlias(KEY_ALIAS)) {
        ks.deleteEntry(KEY_ALIAS)
        true
      } else {
        false
      }
    }

    // Asks the system to delete originals after the encrypted copy is
    // committed. Android 11+ shows the system consent dialog
    // (MediaStore.createDeleteRequest); the result is NOT observed here, so
    // `confirmed` stays null and JS must re-check that each asset is gone
    // before reporting the original deleted. Pre-Android-11 falls back to a
    // direct delete, which only succeeds for media this app may delete.
    AsyncFunction("requestDeleteOriginals") { uris: List<String>, promise: Promise ->
      val context = appContext.reactContext
      val activity = appContext.currentActivity
      if (context == null || activity == null) {
        promise.reject("ERR_VAULT96_ACTIVITY", "No active Android activity", null)
        return@AsyncFunction
      }
      val parsed = uris.mapNotNull { runCatching { Uri.parse(it) }.getOrNull() }
        .filter { it.scheme == "content" }
      if (parsed.isEmpty()) {
        promise.reject("ERR_VAULT96_URI", "No content:// media URIs supplied", null)
        return@AsyncFunction
      }
      try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          val pendingIntent = MediaStore.createDeleteRequest(context.contentResolver, parsed)
          activity.startIntentSenderForResult(
            pendingIntent.intentSender, DELETE_REQUEST_CODE, null, 0, 0, 0
          )
          promise.resolve(
            mapOf<String, Any?>(
              "requested" to true,
              "confirmed" to null,
              "count" to parsed.size,
              "detail" to "System delete dialog shown; re-check each asset before reporting it deleted."
            )
          )
        } else {
          var deleted = 0
          for (uri in parsed) {
            deleted += runCatching { context.contentResolver.delete(uri, null, null) }.getOrDefault(0)
          }
          promise.resolve(
            mapOf<String, Any?>(
              "requested" to true,
              "confirmed" to (deleted == parsed.size),
              "count" to deleted,
              "detail" to "Direct delete on Android 10 or older; only media this app may delete is removed."
            )
          )
        }
      } catch (e: Exception) {
        promise.reject("ERR_VAULT96_DELETE", "Delete request failed: ${e.message}", e)
      }
    }

    // FLAG_SECURE: blocks screenshots, screen recording and the recents
    // thumbnail while enabled.
    Function("setSecureScreen") { enabled: Boolean ->
      val activity: Activity? = appContext.currentActivity
      if (activity == null) {
        false
      } else {
        activity.runOnUiThread {
          if (enabled) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
          } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
          }
        }
        true
      }
    }
  }

  private fun keyStore(): KeyStore =
    KeyStore.getInstance(KEYSTORE).apply { load(null) }

  private fun existingKey(): SecretKey? =
    keyStore().getKey(KEY_ALIAS, null) as? SecretKey

  private fun ensureKey(): SecretKey {
    existingKey()?.let { return it }
    // StrongBox first where the hardware exists; a device without it (or a
    // StrongBox that refuses) falls back to the TEE-backed Keystore. The
    // achieved level is reported, never assumed.
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        return generateKey(strongBox = true)
      } catch (_: StrongBoxUnavailableException) {
        // fall through to TEE
      } catch (_: Exception) {
        // Some devices throw a generic provider error for StrongBox; the
        // fallback below still produces a hardware-backed key on most
        // devices, and securityReport() states the real level.
      }
    }
    return generateKey(strongBox = false)
  }

  private fun generateKey(strongBox: Boolean): SecretKey {
    val builder = KeyGenParameterSpec.Builder(
      KEY_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setRandomizedEncryptionRequired(true)
      .setUserAuthenticationRequired(true)
      // A newly enrolled fingerprint/face invalidates the key, so an
      // attacker cannot enrol their own biometric and unwrap the KEK.
      // The PIN-wrapped KEK copy in JS is the recovery path then.
      .setInvalidatedByBiometricEnrollment(true)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      // 0 = authenticate for every single key use, strong biometrics only.
      builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    } else {
      @Suppress("DEPRECATION")
      builder.setUserAuthenticationValidityDurationSeconds(-1)
    }
    if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setIsStrongBoxBacked(true)
    }
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
    generator.init(builder.build())
    return generator.generateKey()
  }

  private fun keyInfo(): KeyInfo? {
    val key = existingKey() ?: return null
    return runCatching {
      KeyFactory.getInstance(key.algorithm, KEYSTORE)
        .getKeySpec(key, KeyInfo::class.java) as KeyInfo
    }.getOrNull()
  }

  private fun levelName(): String {
    val info = keyInfo() ?: return "unavailable"
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      return when (info.securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
        else -> "unknown"
      }
    }
    @Suppress("DEPRECATION")
    return if (info.isInsideSecureHardware) "tee" else "software"
  }

  private fun securityReport(): Map<String, Any?> {
    val context: Context? = appContext.reactContext
    val info = keyInfo()
    val level = levelName()
    val biometricStatus = context?.let {
      BiometricManager.from(it).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    }
    return mapOf(
      "platform" to "android",
      "available" to true,
      "keyExists" to (info != null),
      "level" to level,
      "hardwareBacked" to (level == "strongbox" || level == "tee"),
      "strongBox" to (level == "strongbox"),
      "secureEnclave" to false,
      "biometricBound" to (info?.isUserAuthenticationRequired ?: false),
      "biometricAvailable" to (biometricStatus == BiometricManager.BIOMETRIC_SUCCESS),
      "detail" to when {
        info == null -> "No vault key yet; call ensureKey()."
        level == "strongbox" -> "AES-256-GCM key in StrongBox, strong biometric required per use."
        level == "tee" -> "AES-256-GCM key in trusted execution environment, strong biometric required per use."
        level == "software" -> "WARNING: key is software-backed on this device; biometric gating still applies."
        else -> "Key present; security level could not be read on this Android version."
      }
    )
  }

  private fun decodeBase64(value: String, promise: Promise): ByteArray? =
    try {
      Base64.decode(value, Base64.NO_WRAP)
    } catch (e: IllegalArgumentException) {
      promise.reject("ERR_VAULT96_BASE64", "Invalid base64 input", e)
      null
    }

  /**
   * Runs [action] with a cipher that only becomes usable after a strong
   * biometric authentication (BiometricPrompt CryptoObject). Any failure
   * rejects the promise; the cipher is never used unauthenticated.
   */
  private fun authenticateCipher(
    mode: Int,
    iv: ByteArray?,
    title: String,
    promise: Promise,
    action: (Cipher) -> Any?
  ) {
    val activity = appContext.currentActivity as? FragmentActivity
    val context = appContext.reactContext
    if (activity == null || context == null) {
      promise.reject("ERR_VAULT96_ACTIVITY", "No active Android activity for the biometric prompt", null)
      return
    }
    when (BiometricManager.from(context)
      .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
      BiometricManager.BIOMETRIC_SUCCESS -> Unit
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
        promise.reject("ERR_VAULT96_NO_BIOMETRIC", "No fingerprint or face is enrolled on this device", null)
        return
      }
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
      BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> {
        promise.reject("ERR_VAULT96_NO_BIOMETRIC", "Strong biometric hardware is unavailable", null)
        return
      }
      else -> {
        promise.reject("ERR_VAULT96_NO_BIOMETRIC", "Strong biometric authentication is not available", null)
        return
      }
    }

    val cipher = try {
      val key = ensureKey()
      Cipher.getInstance(TRANSFORMATION).apply {
        if (mode == Cipher.ENCRYPT_MODE) {
          init(mode, key)
        } else {
          init(mode, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        }
      }
    } catch (e: Exception) {
      // Includes KeyPermanentlyInvalidatedException after a new biometric
      // enrolment: JS must fall back to the PIN-wrapped KEK copy and then
      // deleteKey() + ensureKey() + wrapKek() to rebind.
      promise.reject("ERR_VAULT96_KEY", "Vault key unusable: ${e.message}", e)
      return
    }

    val prompt = BiometricPrompt(
      activity,
      ContextCompat.getMainExecutor(context),
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val authedCipher = result.cryptoObject?.cipher
          if (authedCipher == null) {
            promise.reject("ERR_VAULT96_BIOMETRIC", "Authentication returned no cipher", null)
            return
          }
          try {
            promise.resolve(action(authedCipher))
          } catch (e: Exception) {
            promise.reject("ERR_VAULT96_CRYPTO", "Vault key operation failed: ${e.message}", e)
          }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          promise.reject("ERR_VAULT96_BIOMETRIC_$errorCode", errString.toString(), null)
        }

        override fun onAuthenticationFailed() {
          // Single failed attempt; the prompt stays open for a retry.
        }
      }
    )
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setSubtitle("Photo Vault 96")
      .setNegativeButtonText("Cancel")
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
      .build()
    activity.runOnUiThread {
      prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }
  }
}
