// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.KeyDerivation
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPrivateKeySpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * the device's own private key behind [OwnKey], in the Android Keystore.
 *
 * **API 31+ (Android 12+).** The provisioned scalar is imported as a non-exportable P-256 key
 * agreement key (`KeyProperties.PURPOSE_AGREE_KEY`) and the `KeyAgreement` is done by the
 * Keystore: the scalar is then nowhere in the app's memory or files. The import uses
 * `KeyStore.setEntry` with a [KeyProtection] and the self-signed certificate of
 * [SelfSignedCertificate] (the API requires a certificate chain; the certificate holds the public
 * key of the own registry entry); the import is checked at once by a second agreement with the
 * own registry public key, compared with the agreement of the provisioned scalar. An import the
 * phone refuses, or a `KeyAgreement` that does not give the same `Z`, falls back to the wrapped
 * scalar with a log line — never to a clear key.
 *
 * **API 26–30.** The 32-octet scalar is kept inside the provisioning record, sealed with the
 * non-exportable AES-256-GCM key of the Android Keystore (`ntl-provisioning`,
 * [KeystoreProvisioningCipher]). Each agreement opens the record, builds the software key, agrees
 * and overwrites the scalar array with zeros.
 *
 * **A failure is a refusal.** When the Keystore cannot create its key, cannot import or cannot
 * write the record, [AndroidProvisioning.ensure] returns a refusal with a line for the `NTL` log;
 * there is no fallback to a clear key.
 *
 * **What cannot be zeroed.** The hex text of the scalar and registry arrives as a `String` (the
 * intent extras of a debug build, `DemoCredentials`): a Java `String` is immutable and cannot be
 * overwritten. The `ECPrivateKey` of the wrapped-scalar path holds a `BigInteger` copy of the
 * scalar that the platform gives no way to clear. The `ByteArray`s the code owns (the parsed
 * scalar, the decoded record) are overwritten with zeros as soon as they are not needed.
 *
 * @param store the provisioning record (the sealed record of the Keystore AES-GCM key)
 * @param storage how the own key is held
 */
class KeystoreOwnKey(
    private val store: ProvisioningStore,
    private val storage: KeyStorage,
) : OwnKey {
    override fun agree(peerPublicKey: ByteArray): Decoded<ByteArray> {
        val peer =
            when (val parsed = KeyDerivation.publicKeyFromCompressed(peerPublicKey)) {
                is Decoded.Ok -> parsed.value
                is Decoded.Err -> return parsed
            }
        return when (storage) {
            KeyStorage.KEY_AGREEMENT_IN_KEYSTORE -> agreeWithKeystoreKey(peer)
            KeyStorage.WRAPPED_SCALAR -> agreeWithWrappedScalar(peer)
        }
    }

    private fun agreeWithKeystoreKey(peer: ECPublicKey): Decoded<ByteArray> {
        val key =
            try {
                val keyStore = KeyStore.getInstance(AndroidProvisioning.KEYSTORE).apply { load(null) }
                keyStore.getKey(AndroidProvisioning.KEY_ALIAS, null) as? PrivateKey
            } catch (e: GeneralSecurityException) {
                null
            } ?: return Decoded.Err(
                DecodeError.BAD_VALUE,
                "keystore: no own key (${AndroidProvisioning.KEY_ALIAS}); re-provisioning required",
            )
        return EcAgreement.agree(key, peer)
    }

    private fun agreeWithWrappedScalar(peer: ECPublicKey): Decoded<ByteArray> {
        val record =
            when (val loaded = store.load()) {
                null -> return Decoded.Err(DecodeError.MISSING_FIELD, "keystore: no provisioning record")
                is Decoded.Err -> return loaded
                is Decoded.Ok -> loaded.value
            }
        val scalar = record.scalar ?: return Decoded.Err(DecodeError.MISSING_FIELD, "keystore: the record has no scalar")
        try {
            val key =
                KeyFactory
                    .getInstance("EC")
                    .generatePrivate(ECPrivateKeySpec(BigInteger(1, scalar), KeyDerivation.parameterSpec())) as ECPrivateKey
            return KeyDerivation.agree(key, peer)
        } catch (e: GeneralSecurityException) {
            return Decoded.Err(DecodeError.BAD_VALUE, "the wrapped scalar is not a valid P-256 key")
        } finally {
            // the array the platform lets us overwrite is overwritten.
            Arrays.fill(scalar, 0)
        }
    }
}

/** The agreement of a `PrivateKey` that may be the Keystore's (the same checks as `KeyDerivation.agree`). */
internal object EcAgreement {
    /**
     * REQ-C-2: `Z = x([d]Q)`, 32 octets, with the checks of `KeyDerivation.agree`.
     *
     * @param ownPrivate the own private key (a Keystore key in the API 31+ path)
     * @param peerPublic the validated peer public key
     * @return `Z`, or the refusal
     */
    fun agree(
        ownPrivate: PrivateKey,
        peerPublic: ECPublicKey,
    ): Decoded<ByteArray> {
        if (!KeyDerivation.isValidPublicKey(peerPublic)) {
            return Decoded.Err(DecodeError.BAD_VALUE, "the peer public key is not a valid P-256 key (REQ-C-1)")
        }
        return try {
            val agreement = javax.crypto.KeyAgreement.getInstance("ECDH")
            agreement.init(ownPrivate)
            agreement.doPhase(peerPublic, true)
            val z = agreement.generateSecret()
            when {
                z.size != 32 -> Decoded.Err(DecodeError.BAD_FORMAT, "shared secret is ${z.size} octets, not 32")
                z.all { it == 0.toByte() } -> Decoded.Err(DecodeError.BAD_VALUE, "shared secret is all zero (REQ-C-2)")
                else -> Decoded.Ok(z)
            }
        } catch (e: GeneralSecurityException) {
            Decoded.Err(DecodeError.BAD_VALUE, "key agreement failed: ${e.message ?: e.javaClass.simpleName}")
        } catch (e: IllegalStateException) {
            Decoded.Err(DecodeError.BAD_VALUE, "key agreement failed: ${e.message ?: "illegal state"}")
        }
    }
}

/**
 * the AES-256-GCM key of the Android Keystore that seals the provisioning record
 * (`ntl-provisioning`). It is generated on first use, never leaves the Keystore (no export) and
 * needs no user authentication (the service runs in the background).
 *
 * The sealed value is `IV (12) || ciphertext || tag (16)`; the Keystore generates the random IV of
 * each `ENCRYPT_MODE` init (its randomized-encryption rule).
 */
class KeystoreProvisioningCipher : ProvisioningCipher {
    override fun seal(plaintext: ByteArray): ByteArray? =
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey())
            val iv = cipher.iv
            iv + cipher.doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: IllegalStateException) {
            null
        }

    override fun open(sealed: ByteArray): ByteArray? {
        if (sealed.size < IV_LENGTH + TAG_BYTES) {
            return null
        }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                secretKey(),
                GCMParameterSpec(TAG_BITS, sealed, 0, IV_LENGTH),
            )
            cipher.doFinal(sealed, IV_LENGTH, sealed.size - IV_LENGTH)
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: IllegalStateException) {
            null
        }
    }

    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(AndroidProvisioning.KEYSTORE).apply { load(null) }
        (keyStore.getKey(AndroidProvisioning.CIPHER_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, AndroidProvisioning.KEYSTORE)
        val builder =
            KeyGenParameterSpec.Builder(
                AndroidProvisioning.CIPHER_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
        val spec =
            builder
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(false)
                .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LENGTH = 12
        private const val TAG_BITS = 128
        private const val TAG_BYTES = TAG_BITS / 8
    }
}

/** The `ntl` `SharedPreferences` file behind [ProvisioningBackend]; `commit()` makes a write durable. */
class PrefsProvisioningBackend(
    private val prefs: SharedPreferences,
) : ProvisioningBackend {
    override fun get(key: String): String? = prefs.getString(key, null)

    override fun put(
        key: String,
        value: String?,
    ): Boolean {
        val editor = prefs.edit()
        if (value == null) {
            editor.remove(key)
        } else {
            editor.putString(key, value)
        }
        return editor.commit()
    }
}

/**
 * A device's provisioned identity as the services use it (REQ-A-1): the own device ID, the
 * decoded registry and the own private key by handle ([OwnKey]).
 *
 * @property deviceId the own device ID (DEF-3)
 * @property registry the decoded registry
 * @property ownKey the own private key, in the Android Keystore
 */
class DeviceProvisioning(
    val deviceId: UInt,
    val registry: RegistryV2,
    val ownKey: OwnKey,
    val platformPublicKey: ByteArray? = null,
)

/**
 * the provisioning of an Android device.
 *
 * [ensure] is the one entry point of the two services:
 *
 * 1. **Extra strings given** (the bench extras of a debug build, `NtlExtras`, or the debug
 *    `DemoCredentials`): the identity is provisioned — parsed, the own key imported into the
 *    Keystore (API 31+) or wrapped (API 26–30), the sealed record stored; the parsed scalar array
 *    is overwritten with zeros. This is also the migration path: a clear key that an earlier debug
 *    build gave the app is read once, sealed, and not read again.
 * 2. **Nothing given**: the stored record is opened; or, when there is none, the **clear record an
 *    earlier debug build left** in the `ntl` preferences (`ntl.deviceId`, `ntl.registry`,
 *    `ntl.privateKey`) is migrated into the sealed record and deleted.
 * 3. Otherwise a refusal: a device without a provisioning MUST NOT start a session (REQ-R-1,
 *    REQ-R-10).
 *
 * A Keystore failure is always a refusal with a line for the log — there is no clear fallback.
 */
object AndroidProvisioning {
    /** The `AndroidKeyStore` provider name. */
    const val KEYSTORE: String = "AndroidKeyStore"

    /** The alias of the imported P-256 key agreement key (API 31+). */
    const val KEY_ALIAS: String = "ntl-own-key"

    /** The alias of the AES-256-GCM key that seals the provisioning record. */
    const val CIPHER_ALIAS: String = "ntl-provisioning"

    /** The `SharedPreferences` file (the durable store of §2.4 and the provisioning record). */
    const val PREFS_NAME: String = "ntl"

    private const val SECONDS_PER_DAY = 86400L
    private const val VALIDITY_DAYS = 3650L

    /**
     * REQ-R-18: stores the registry of an applied signed change in the sealed provisioning record
     * of [context], in one commit (the record holds the registry file and nothing else beside the
     * device ID and the key material).
     *
     * @param context the app context
     * @param registry the new registry file (its header carries the new version)
     * @return true when the record is durable
     */
    fun updateRegistry(
        context: Context,
        registry: ByteArray,
    ): Boolean {
        val store = store(context)
        val loaded = store.load()
        if (loaded !is Decoded.Ok) {
            return false
        }
        val record = loaded.value
        return store.save(
            StoredProvisioning(record.deviceId, registry, record.keyStorage, record.scalar, record.platformPublicKey),
        )
    }

    /**
     * The provisioning store of [context].
     *
     * @param context the app context
     * @return the store over the `ntl` preferences and the Keystore AES-GCM cipher
     */

    fun store(context: Context): ProvisioningStore =
        ProvisioningStore(
            PrefsProvisioningBackend(context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)),
            KeystoreProvisioningCipher(),
        )

    /**
     * The device's provisioning: from [deviceIdText], [registryHex], [privateScalarHex] when they
     * are given, else from the stored record.
     *
     * @param context the app context
     * @param role the role of the own registry entry
     * @param deviceIdText the own device ID (decimal), or null
     * @param registryHex the registry file (hex), or null
     * @param privateScalarHex the own private scalar (hex), or null
     * @param platformKeyHex the platform's public key (REQ-R-14, 33 octets compressed, hex), or
     *   null: it is kept in the record so that a restarted
     *   app without extras still applies a signed change
     * @param log the `NTL` log
     * @param preferStored true when the stored record wins over the given credentials: a debug
     *   build passes its demo credentials on every start; the explicit bench extras pass false
     * @return the provisioning, or the reason it is refused
     */
    fun ensure(
        context: Context,
        role: Role,
        deviceIdText: String?,
        registryHex: String?,
        privateScalarHex: String?,
        platformKeyHex: String? = null,
        log: (String) -> Unit,
        preferStored: Boolean = true,
    ): Decoded<DeviceProvisioning> {
        val store = store(context)
        val given = deviceIdText != null || registryHex != null || privateScalarHex != null
        val platformKey =
            platformKeyHex?.takeIf { it.isNotBlank() }?.let { text ->
                when (val decoded = NtlProvisioning.hexToBytes(text)) {
                    is Decoded.Ok -> decoded.value
                    is Decoded.Err -> return Decoded.Err(decoded.error, "platform key: ${decoded.detail}")
                }
            }
        if (given && !preferStored) {
            return provision(store, deviceIdText, registryHex, privateScalarHex, role, platformKey, log)
        }
        if (given) {
            val stored = store.load()
            if (stored is Decoded.Ok) {
                // REQ-R-14: the key of an explicit provisioning replaces the one of the record; a
                // start without a key keeps the one the record holds.
                val record = stored.value
                if (platformKey != null && (record.platformPublicKey == null || !record.platformPublicKey.contentEquals(platformKey))) {
                    val updated =
                        StoredProvisioning(
                            record.deviceId,
                            record.registry,
                            record.keyStorage,
                            record.scalar,
                            platformKey,
                        )
                    if (store.save(updated)) {
                        log(NtlLog.note("provisioning: platform key kept (33 octets)"))
                        return open(store, updated, role, log)
                    }
                }
                return open(store, record, role, log)
            }
            return provision(store, deviceIdText, registryHex, privateScalarHex, role, platformKey, log)
        }
        when (val loaded = store.load()) {
            is Decoded.Ok -> {
                val record = loaded.value
                // REQ-R-14: a record that holds no platform key (encoding version 1) and a start
                // that gives one: the key is added to the record.
                if (platformKey != null && record.platformPublicKey == null) {
                    val updated =
                        StoredProvisioning(record.deviceId, record.registry, record.keyStorage, record.scalar, platformKey)
                    if (store.save(updated)) {
                        log(NtlLog.note("provisioning: platform key kept (33 octets)"))
                        return open(store, updated, role, log)
                    }
                }
                return open(store, record, role, log)
            }
            is Decoded.Err -> return loaded
            null -> Unit
        }
        return Decoded.Err(DecodeError.MISSING_FIELD, "no provisioning: no record and no credentials")
    }

    private fun provision(
        store: ProvisioningStore,
        deviceIdText: String?,
        registryHex: String?,
        privateScalarHex: String?,
        role: Role,
        platformKey: ByteArray?,
        log: (String) -> Unit,
    ): Decoded<DeviceProvisioning> {
        val parsed =
            when (val result = NtlProvisioning.parse(deviceIdText, registryHex, privateScalarHex, role)) {
                is Decoded.Ok -> result.value
                is Decoded.Err -> return result
            }
        val scalar = parsed.privateScalar
        val registryBytes =
            when (val encoded = parsed.registry.encode()) {
                is Decoded.Ok -> encoded.value
                is Decoded.Err -> {
                    Arrays.fill(scalar, 0)
                    return Decoded.Err(encoded.error, "registry: ${encoded.detail}")
                }
            }
        val ownEntry =
            parsed.registry.lookup(parsed.deviceId, role) ?: run {
                Arrays.fill(scalar, 0)
                return Decoded.Err(DecodeError.BAD_VALUE, "registry: no entry for the own device role")
            }
        val ownPublic =
            when (val key = KeyDerivation.publicKeyFromCompressed(ownEntry.publicKey)) {
                is Decoded.Ok -> key.value
                is Decoded.Err -> {
                    Arrays.fill(scalar, 0)
                    return key
                }
            }
        val storage =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && importKeyAgreementKey(scalar, ownPublic, log)) {
                KeyStorage.KEY_AGREEMENT_IN_KEYSTORE
            } else {
                KeyStorage.WRAPPED_SCALAR
            }
        val record =
            StoredProvisioning(
                deviceId = parsed.deviceId,
                registry = registryBytes,
                keyStorage = storage,
                scalar = if (storage == KeyStorage.WRAPPED_SCALAR) scalar.copyOf() else null,
                platformPublicKey = platformKey,
            )
        val saved = store.save(record)
        record.scalar?.let { Arrays.fill(it, 0) }
        Arrays.fill(scalar, 0)
        if (!saved) {
            return Decoded.Err(DecodeError.BAD_VALUE, "keystore: the provisioning record could not be stored")
        }
        log(NtlLog.note("provisioning: own=${parsed.deviceId} key=${keyName(storage)}"))
        log(NtlLog.note("provisioning: platform key kept=${platformKey != null}"))
        return Decoded.Ok(DeviceProvisioning(parsed.deviceId, parsed.registry, KeystoreOwnKey(store, storage), platformKey))
    }

    private fun open(
        store: ProvisioningStore,
        record: StoredProvisioning,
        role: Role,
        log: (String) -> Unit,
    ): Decoded<DeviceProvisioning> {
        val registry =
            when (val decoded = RegistryV2.decode(record.registry)) {
                is Decoded.Ok -> decoded.value
                is Decoded.Err -> return Decoded.Err(decoded.error, "registry: ${decoded.detail}")
            }
        if (registry.lookup(record.deviceId, role) == null) {
            return Decoded.Err(
                DecodeError.BAD_VALUE,
                "registry: device ${record.deviceId} is not a ${role.name.lowercase()} entry (REQ-R-13)",
            )
        }
        if (record.keyStorage == KeyStorage.KEY_AGREEMENT_IN_KEYSTORE) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                return Decoded.Err(DecodeError.BAD_VALUE, "keystore: a key agreement key needs API 31")
            }
            val present =
                try {
                    val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
                    keyStore.getKey(KEY_ALIAS, null) != null
                } catch (e: GeneralSecurityException) {
                    false
                }
            if (!present) {
                return Decoded.Err(
                    DecodeError.MISSING_FIELD,
                    "keystore: the own key is missing; re-provisioning required",
                )
            }
        }
        log(NtlLog.note("provisioning: own=${record.deviceId} key=${keyName(record.keyStorage)} (stored)"))
        log(NtlLog.note("provisioning: platform key kept=${record.platformPublicKey != null}"))
        return Decoded.Ok(
            DeviceProvisioning(record.deviceId, registry, KeystoreOwnKey(store, record.keyStorage), record.platformPublicKey),
        )
    }

    /**
     * imports the scalar as a non-exportable key agreement key of the Android
     * Keystore (API 31+) and checks it.
     *
     * @param scalar the own private scalar, 32 octets (not modified)
     * @param ownPublic the public key of the own registry entry
     * @param log the `NTL` log
     * @return true when the imported key is in the Keystore and agrees to the same `Z` as [scalar]
     */
    private fun importKeyAgreementKey(
        scalar: ByteArray,
        ownPublic: ECPublicKey,
        log: (String) -> Unit,
    ): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            // KeyProperties.PURPOSE_AGREE_KEY is API 31 (Android 12): below it the scalar is wrapped.
            return false
        }
        return try {
            val factory = KeyFactory.getInstance("EC")
            val ownPrivate =
                factory.generatePrivate(ECPrivateKeySpec(BigInteger(1, scalar), KeyDerivation.parameterSpec())) as ECPrivateKey
            val nowSeconds = System.currentTimeMillis() / 1000L
            val certificate =
                SelfSignedCertificate.certificate(
                    ownPrivate,
                    ownPublic.encoded,
                    nowSeconds - SECONDS_PER_DAY,
                    nowSeconds + VALIDITY_DAYS * SECONDS_PER_DAY,
                )
            val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            keyStore.deleteEntry(KEY_ALIAS)
            keyStore.setEntry(
                KEY_ALIAS,
                KeyStore.PrivateKeyEntry(ownPrivate, arrayOf<Certificate>(certificate)),
                KeyProtection
                    .Builder(KeyProperties.PURPOSE_AGREE_KEY)
                    .setUserAuthenticationRequired(false)
                    .build(),
            )
            val imported = keyStore.getKey(KEY_ALIAS, null) as? PrivateKey
            if (imported == null) {
                log(NtlLog.note("keystore: import refused (no key after setEntry); using the wrapped scalar"))
                keyStore.deleteEntry(KEY_ALIAS)
                return false
            }
            val expected = KeyDerivation.agree(ownPrivate, ownPublic)
            val actual = EcAgreement.agree(imported, ownPublic)
            val same = expected is Decoded.Ok && actual is Decoded.Ok && expected.value.contentEquals(actual.value)
            if (!same) {
                log(NtlLog.note("keystore: the imported key does not agree like the scalar; using the wrapped scalar"))
                keyStore.deleteEntry(KEY_ALIAS)
            }
            same
        } catch (e: GeneralSecurityException) {
            log(NtlLog.note("keystore: import refused (${e.javaClass.simpleName}); using the wrapped scalar"))
            deleteQuietly()
            false
        } catch (e: IllegalStateException) {
            log(NtlLog.note("keystore: import refused (${e.javaClass.simpleName}); using the wrapped scalar"))
            deleteQuietly()
            false
        }
    }

    private fun keyName(storage: KeyStorage): String =
        if (storage == KeyStorage.KEY_AGREEMENT_IN_KEYSTORE) "key-agreement-in-keystore" else "wrapped-scalar"

    private fun deleteQuietly() {
        try {
            KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(KEY_ALIAS)
        } catch (e: GeneralSecurityException) {
            // nothing to delete
        }
    }
}
