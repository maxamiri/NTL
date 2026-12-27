// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.io.File
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec

/** The bytes of a lower-case hex string (even number of digits). */
internal fun hex(text: String): ByteArray {
    val out = ByteArray(text.length / 2)
    for (index in out.indices) {
        out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
    return out
}

/** Lower-case hex of [this] octets (tests only). */
internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

/** The value of a `Decoded.Ok`: fails the test on an error (the err text is the message). */
internal fun <T> Decoded<T>.ok(): T =
    when (this) {
        is Decoded.Ok -> value
        is Decoded.Err -> throw AssertionError("expected Ok, got $error: $detail")
    }

/** The error of a `Decoded.Err`: fails the test on a value. */
internal fun Decoded<*>.err(): DecodeError =
    when (this) {
        is Decoded.Ok -> throw AssertionError("expected Err, got a value")
        is Decoded.Err -> error
    }

/** An EC private key on P-256 from the scalar (32 octets). */
internal fun privateKeyOf(scalar: ByteArray): ECPrivateKey {
    val params = KeyDerivation.parameterSpec()
    val spec = ECPrivateKeySpec(BigInteger(1, scalar), params)
    return KeyFactory.getInstance("EC").generatePrivate(spec) as ECPrivateKey
}

/** A P-256 public key from its affine coordinates x and y. */
internal fun publicKeyAt(
    x: ByteArray,
    y: ByteArray,
): ECPublicKey {
    val params = KeyDerivation.parameterSpec()
    val point = ECPoint(BigInteger(1, x), BigInteger(1, y))
    val spec = ECPublicKeySpec(point, params)
    return KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
}

/** The generator G of P-256. */
internal fun generatorPoint(): ECPublicKey {
    val params = KeyDerivation.parameterSpec()
    val spec = ECPublicKeySpec(params.generator, params)
    return KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
}

/** The named curve's parameters (e.g. `secp384r1` for the negative cases of REQ-C-1). */
internal fun parametersOf(curveName: String): ECParameterSpec =
    AlgorithmParameters
        .getInstance("EC")
        .also { it.init(ECGenParameterSpec(curveName)) }
        .getParameterSpec(ECParameterSpec::class.java)

/** A file of the repository, relative to its root (the directory holding `settings.gradle.kts`). */
internal fun repoFile(relativePath: String): File {
    var dir: File? = File(System.getProperty("user.dir")).absoluteFile
    while (dir != null) {
        if (File(dir, "settings.gradle.kts").isFile) {
            return File(dir, relativePath)
        }
        dir = dir.parentFile
    }
    throw IllegalStateException("no settings.gradle.kts above ${System.getProperty("user.dir")}")
}

/** The 134-octet demo registry of spec 1.0.0 (version 5), hex (vectors file, `registry`). */
internal const val DEMO_REGISTRY_HEX: String =
    "4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee84954" +
        "8c982529a17187ef4144828db1154f2400112233445566778899aabbccddeeff" +
        "00112233445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe" +
        "8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000" +
        "000000000000"

/** The text of a test resource (e.g. `ntl-vectors.json`). */
internal fun resourceText(name: String): String {
    val stream =
        object {}.javaClass.getResourceAsStream(name)
            ?: throw IllegalStateException("missing test resource $name")
    return stream.use { it.readBytes().decodeToString() }
}
