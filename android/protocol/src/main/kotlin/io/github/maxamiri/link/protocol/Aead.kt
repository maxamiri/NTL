// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The authenticated envelope (REQ-C-7 … REQ-C-10): AES-128-GCM with a 96-bit nonce, a 128-bit
 * tag appended to the ciphertext and the associated data of spec 1.0.0's §2.5:
 *
 * - data: `0x01 || u32le(batteryId) || registry version(2) || u32be(wiredId) || W || length(2)`,
 *   21 octets ([DataMessage.aad]);
 * - ACK: `0x02 || u32le(wiredId) || W || SHA-256(data) || message number(2)`, 47 octets
 *   ([AckMessage.aad]);
 * - fetched data: `0x03 || u32le(wiredId) || u32le(batteryId) || B || message number(2) ||
 *   length(2)`, 25 octets ([FetchedData.aad]);
 * - last ACK: `0x05 || u32le(batteryId) || B || SHA-256(fetched data)`, 49 octets ([LastAck.aad]);
 * - ACK without a download: `0x06 || u32le(batteryId) || B || message number(2)`, 19 octets
 *   ([HeldAck.aad]).
 */
object Aead {
    /** The length of the AES key, 16 octets (AES-128, DEF-C-1). */
    const val KEY_LENGTH = 16

    /** The length of a nonce, 12 octets (96-bit, DEF-N-1). */
    const val NONCE_LENGTH = 12

    /** The length of the tag, 16 octets, never truncated (REQ-C-7). */
    const val TAG_LENGTH = 16

    /** The tag length in bits for [GCMParameterSpec]. */
    private const val TAG_BITS = TAG_LENGTH * 8

    /** The JCA transformation (DEF-C-1: AES-128-GCM). */
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    /** The hash of the payload (DEF-C-1: SHA-256). */
    private const val HASH = "SHA-256"

    /**
     * REQ-C-7: seals [plaintext] with [key], [nonce] and the associated data [aad].
     *
     * @param key the 16-octet AES-128 key
     * @param nonce the 12-octet nonce
     * @param aad the associated data
     * @param plaintext the plaintext, `n` octets, not padded
     * @return the `n + 16` octets `ciphertext ‖ tag`, or a refusal if a length is wrong
     */
    fun seal(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): Decoded<ByteArray> {
        checkLengths(key, nonce).valueOr { return it }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            Decoded.Ok(cipher.doFinal(plaintext))
        } catch (e: GeneralSecurityException) {
            Decoded.Err(DecodeError.BAD_VALUE, "AES-GCM seal failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    /**
     * REQ-C-9: opens `ciphertext ‖ tag` with [key], [nonce] and [aad] and verifies the tag.
     *
     * @param key the 16-octet AES-128 key
     * @param nonce the 12-octet nonce
     * @param aad the associated data
     * @param value `ciphertext ‖ tag`
     * @return the plaintext, or [DecodeError.BAD_TAG] if the tag does not verify
     */
    fun open(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        value: ByteArray,
    ): Decoded<ByteArray> {
        checkLengths(key, nonce).valueOr { return it }
        if (value.size < TAG_LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "ciphertext and tag are ${value.size} octets, under $TAG_LENGTH",
            )
        }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            Decoded.Ok(cipher.doFinal(value))
        } catch (e: AEADBadTagException) {
            Decoded.Err(DecodeError.BAD_TAG, "the GCM tag does not verify (REQ-C-9)")
        } catch (e: GeneralSecurityException) {
            Decoded.Err(DecodeError.BAD_VALUE, "AES-GCM open failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    /**
     * REQ-C-10: `SHA-256(data)` over the octets exactly as submitted (the empty payload is
     * `e3b0c442…b855`).
     *
     * @param data the octets
     * @return the 32 octets of the hash
     */
    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance(HASH).digest(data)

    /**
     * REQ-M-19: the data message of [payload] under `K_BW`.
     *
     * @param key `K_BW`, the battery → wired key
     * @param nonce the 12-octet `B` of this message
     * @param batteryId the battery device's ID
     * @param registryVersion the battery's registry version
     * @param wiredId the wired device's ID of the exchange
     * @param challenge the challenge `W` of the nonce message of the exchange
     * @param payload the payload, 0 to 65 535 octets
     * @return the data message, or a refusal
     */
    fun sealData(
        key: ByteArray,
        nonce: ByteArray,
        batteryId: UInt,
        registryVersion: Int,
        wiredId: UInt,
        challenge: ByteArray,
        payload: ByteArray,
    ): Decoded<DataMessage> {
        if (payload.size > Constants.MAX_PAYLOAD) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "payload is ${payload.size} octets, over ${Constants.MAX_PAYLOAD} (REQ-M-42)",
            )
        }
        val aad = DataMessage.aad(batteryId, registryVersion, wiredId, challenge, payload.size)
        val sealed = seal(key, nonce, aad, payload).valueOr { return it }
        return Decoded.Ok(
            DataMessage(
                batteryId,
                registryVersion,
                nonce,
                sealed.copyOfRange(0, sealed.size - TAG_LENGTH),
                sealed.copyOfRange(sealed.size - TAG_LENGTH, sealed.size),
            ),
        )
    }

    /**
     * REQ-M-21 step 4: opens a data message with `K_BW` of the sender, the `B` the message
     * carries and the AAD of REQ-M-19 built from the message's own fields and the outstanding `W`.
     *
     * @param key `K_BW` of the sender's registry entry
     * @param message the decoded message
     * @param wiredId the wired device's own ID
     * @param challenge the challenge `W` outstanding in the exchange
     * @return the payload, or [DecodeError.BAD_TAG] if the tag does not verify
     */
    fun openData(
        key: ByteArray,
        message: DataMessage,
        wiredId: UInt,
        challenge: ByteArray,
    ): Decoded<ByteArray> {
        val aad =
            DataMessage.aad(
                message.senderId,
                message.registryVersion,
                wiredId,
                challenge,
                message.payloadLength,
            )
        return open(key, message.nonce, aad, message.ciphertext + message.tag)
    }

    /**
     * REQ-M-32: the ACK of [payload] with message number [messageNumber], under `K_WB`.
     *
     * @param key `K_WB`, the wired → battery key
     * @param nonce the 12 octets `B` of the data message it acknowledges
     * @param wiredId the wired device's ID
     * @param challenge the challenge `W` of the exchange
     * @param payload the payload of the data message
     * @param messageNumber the message number of the ACK (REQ-M-33)
     * @return the ACK, or a refusal
     */
    fun sealAck(
        key: ByteArray,
        nonce: ByteArray,
        wiredId: UInt,
        challenge: ByteArray,
        payload: ByteArray,
        messageNumber: Int,
    ): Decoded<AckMessage> {
        val aad = AckMessage.aad(wiredId, challenge, sha256(payload), messageNumber)
        val sealed = seal(key, nonce, aad, ByteArray(0)).valueOr { return it }
        if (sealed.size != TAG_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "an ACK tag is $TAG_LENGTH octets")
        }
        return Decoded.Ok(AckMessage(messageNumber, sealed))
    }

    /**
     * REQ-M-34: whether [ack] verifies under `K_WB` with the `B` of the data message, the `W` of
     * the exchange, the hash of the payload and the message number the message carries.
     *
     * @param key `K_WB` of the wired device
     * @param nonce the 12 octets `B` this exchange used for its data message
     * @param wiredId the wired device's ID
     * @param challenge the challenge `W` the battery accepted in the nonce message
     * @param payload the payload the battery submitted
     * @param ack the ACK message
     * @return true when the tag verifies
     */
    fun verifyAck(
        key: ByteArray,
        nonce: ByteArray,
        wiredId: UInt,
        challenge: ByteArray,
        payload: ByteArray,
        ack: AckMessage,
    ): Boolean {
        val aad = AckMessage.aad(wiredId, challenge, sha256(payload), ack.messageNumber)
        return when (Aead.open(key, nonce, aad, ack.tag)) {
            is Decoded.Ok -> true
            is Decoded.Err -> false
        }
    }

    /**
     * REQ-M-53: the fetched-data message of [payload] (or "not ready" when [payload] has 0
     * octets) under `K_WB`, with the nonce `N` drawn for it.
     *
     * @param key `K_WB`, the wired → battery key
     * @param nonce the 12-octet `N` of this message
     * @param wiredId the wired device's own ID
     * @param batteryId the sender ID of the data message of the exchange
     * @param batteryNonce the `B` of that data message
     * @param messageNumber the message number the ACK carried
     * @param payload the fetched payload, `0` octets for "not ready"
     * @return the fetched-data message, or a refusal
     */
    fun sealFetched(
        key: ByteArray,
        nonce: ByteArray,
        wiredId: UInt,
        batteryId: UInt,
        batteryNonce: ByteArray,
        messageNumber: Int,
        payload: ByteArray,
    ): Decoded<FetchedData> {
        val aad = FetchedData.aad(wiredId, batteryId, batteryNonce, messageNumber, payload.size)
        val sealed = seal(key, nonce, aad, payload).valueOr { return it }
        return Decoded.Ok(
            FetchedData(
                nonce,
                sealed.copyOfRange(0, sealed.size - TAG_LENGTH),
                sealed.copyOfRange(sealed.size - TAG_LENGTH, sealed.size),
            ),
        )
    }

    /**
     * REQ-M-55: opens a fetched-data message with `K_WB`, the `N` of offset 0 and the AAD of
     * REQ-M-53 built from the `B` of the data message, the message number of the ACK and the
     * length `n`.
     *
     * @param key `K_WB` of the wired device
     * @param message the decoded fetched-data message
     * @param wiredId the wired device's ID
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of its data message
     * @param messageNumber the message number the ACK carried
     * @return the payload (0 octets for "not ready"), or [DecodeError.BAD_TAG]
     */
    fun openFetched(
        key: ByteArray,
        message: FetchedData,
        wiredId: UInt,
        batteryId: UInt,
        batteryNonce: ByteArray,
        messageNumber: Int,
    ): Decoded<ByteArray> {
        val aad = FetchedData.aad(wiredId, batteryId, batteryNonce, messageNumber, message.payloadLength)
        return open(key, message.nonce, aad, message.ciphertext + message.tag)
    }

    /**
     * Whether [a] and [b] are the same octets, without stopping at the first difference.
     *
     * @param a the first octet string
     * @param b the second octet string
     * @return true if they have the same length and the same octets
     */
    internal fun constantTimeEquals(
        a: ByteArray,
        b: ByteArray,
    ): Boolean {
        if (a.size != b.size) {
            return false
        }
        var difference = 0
        for (index in a.indices) {
            difference = difference or (a[index].toInt() xor b[index].toInt())
        }
        return difference == 0
    }

    /** The 16-octet key and the 12-octet nonce of the suite, or the refusal of a wrong length. */
    private fun checkLengths(
        key: ByteArray,
        nonce: ByteArray,
    ): Decoded<Unit> {
        if (key.size != KEY_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "AES-128 key is $KEY_LENGTH octets, not ${key.size}")
        }
        if (nonce.size != NONCE_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "nonce is $NONCE_LENGTH octets, not ${nonce.size}")
        }
        return Decoded.Ok(Unit)
    }
}
