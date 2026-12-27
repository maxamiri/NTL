// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long

/**
 * The test vectors of spec 1.0.0 (`spec/scripts/ntl-vectors.json`, copied unchanged into the
 * test resources), read here and never retyped.
 */
internal object Vectors {
    private val root: JsonObject = load()

    /** The version string of the file, `1.0.0`. */
    val spec: String get() = root.getValue("spec").jsonPrimitive.content

    /** The protocol version octet string, `01`. */
    val protocolVersion: String get() = root.getValue("protocolVersion").jsonPrimitive.content

    /** The demo wired device ID, 101. */
    val wiredId: UInt get() =
        root
            .getValue("demo")
            .jsonObject
            .getValue("wiredId")
            .jsonPrimitive.content
            .toUInt()

    /** The demo battery device ID, 202. */
    val batteryId: UInt get() =
        root
            .getValue("demo")
            .jsonObject
            .getValue("batteryId")
            .jsonPrimitive.content
            .toUInt()

    /** The time of the demo broadcast, 1767225600. */
    val time: UInt get() =
        root
            .getValue("demo")
            .jsonObject
            .getValue("time")
            .jsonPrimitive.content
            .toUInt()

    /** The E4 latitude of the demo broadcast. */
    val latitudeE4: Int get() =
        root
            .getValue("demo")
            .jsonObject
            .getValue("latitudeE4")
            .jsonPrimitive.content
            .toInt()

    /** The E4 longitude of the demo broadcast. */
    val longitudeE4: Int get() =
        root
            .getValue("demo")
            .jsonObject
            .getValue("longitudeE4")
            .jsonPrimitive.content
            .toInt()

    /** `Z`, the shared secret of the demo pair. */
    val z: ByteArray get() = hex(keys("Z"))

    /** `PRK` of the demo pair. */
    val prk: ByteArray get() = hex(keys("PRK"))

    /** `K_BW` of the demo pair. */
    val kBw: ByteArray get() = hex(keys("K_BW"))

    /** `K_WB` of the demo pair. */
    val kWb: ByteArray get() = hex(keys("K_WB"))

    /** `K_bc` of the demo wired entry. */
    val kBc: ByteArray get() = hex(keys("K_bc"))

    /** The demo wired device's private scalar. */
    val wiredPrivate: ByteArray get() = hex(keys("d_wired"))

    /** The demo battery device's private scalar. */
    val batteryPrivate: ByteArray get() = hex(keys("d_battery"))

    /** The platform's private scalar. */
    val platformPrivate: ByteArray get() = hex(keys("d_platform"))

    /** The platform's 33-octet compressed public key. */
    val platformPublicKey: ByteArray get() = hex(demo("platformPublicKey"))

    /** The wired device's compressed public key. */
    val wiredPublicKey: ByteArray get() = hex(demo("wiredPublicKey"))

    /** The battery device's compressed public key. */
    val batteryPublicKey: ByteArray get() = hex(demo("batteryPublicKey"))

    /** One change of a vector as the file gives it (`changes` of V6 and V7). */
    class Change(
        val from: Int,
        val to: Int,
        val count: Int,
        val change: ByteArray,
        val sigInput: ByteArray,
        val signature: ByteArray,
        val signed: ByteArray,
    )

    /** One vector of the file. */
    class Vector(
        val name: String,
        val broadcast: ByteArray,
        val w: ByteArray,
        val nonceMessage: ByteArray,
        val nonceCodeInput: ByteArray,
        val b: ByteArray,
        val registryVersion: Int,
        val pushPayload: ByteArray,
        val dataAad: ByteArray,
        val data: ByteArray,
        val messageNumber: Int,
        val fetchedPayload: ByteArray,
        val ackAad: ByteArray,
        val ack: ByteArray,
        val n: ByteArray?,
        val fetchedAad: ByteArray?,
        val fetchedMessage: ByteArray?,
        val ack8Aad: ByteArray?,
        val ack8: ByteArray?,
        val h: ByteArray?,
        val heldAad: ByteArray?,
        val held: ByteArray?,
        val pieces: List<ByteArray>,
        val pieceSize: Int?,
        val changes: List<Change>,
        val registryBefore: ByteArray?,
        val registryAfter: ByteArray?,
    )

    /** The names of the vectors, V1 … V7. */
    val names: List<String> get() =
        root
            .getValue("vectors")
            .jsonObject.keys
            .toList()

    /** The vector named [name]. */
    fun vector(name: String): Vector {
        val v =
            root
                .getValue("vectors")
                .jsonObject
                .getValue(name)
                .jsonObject

        fun text(key: String): String = v[key]?.jsonPrimitive?.content ?: ""

        fun optionalHex(key: String): ByteArray? = v[key]?.jsonPrimitive?.content?.let { if (it.isEmpty()) null else hex(it) }
        return Vector(
            name = text("name"),
            broadcast = hex(text("broadcast")),
            w = hex(text("W")),
            nonceMessage = hex(text("nonceMessage")),
            nonceCodeInput = hex(text("nonceCodeInput")),
            b = hex(text("B")),
            registryVersion =
                v
                    .getValue("registryVersion")
                    .jsonPrimitive.content
                    .toInt(),
            pushPayload = hex(text("pushPayload")),
            dataAad = hex(text("dataAad")),
            data = hex(text("data")),
            messageNumber =
                v
                    .getValue("messageNumber")
                    .jsonPrimitive.content
                    .toInt(),
            fetchedPayload = hex(text("fetchedPayload")),
            ackAad = hex(text("ackAad")),
            ack = hex(text("ack")),
            n = optionalHex("N"),
            fetchedAad = optionalHex("fetchedAad"),
            fetchedMessage = optionalHex("fetchedMessage"),
            ack8Aad = optionalHex("ack8Aad"),
            ack8 = optionalHex("ack8"),
            h = optionalHex("H"),
            heldAad = optionalHex("heldAad"),
            held = optionalHex("held"),
            pieces = v["pieces"]?.jsonArray?.map { hex(it.jsonPrimitive.content) } ?: emptyList(),
            pieceSize = v["pieceSize"]?.let { it.jsonPrimitive.content.toInt() },
            changes =
                v["changes"]?.jsonArray?.map { element ->
                    val obj = element.jsonObject
                    Change(
                        from =
                            obj
                                .getValue("from")
                                .jsonPrimitive.content
                                .toInt(),
                        to =
                            obj
                                .getValue("to")
                                .jsonPrimitive.content
                                .toInt(),
                        count =
                            obj
                                .getValue("count")
                                .jsonPrimitive.content
                                .toInt(),
                        change = hex(obj.getValue("change").jsonPrimitive.content),
                        sigInput = hex(obj.getValue("sigInput").jsonPrimitive.content),
                        signature = hex(obj.getValue("signature").jsonPrimitive.content),
                        signed = hex(obj.getValue("signed").jsonPrimitive.content),
                    )
                } ?: emptyList(),
            registryBefore = optionalHex("registryBefore"),
            registryAfter = optionalHex("registryAfter"),
        )
    }

    /** One negative case of the file (§2.3 of `conformance.md`). */
    class Negative(
        val case: String,
        val message: String,
        val field: String,
        val octet: Int,
        val changed: ByteArray,
        val messageLength: Int,
        val check: String,
        val expected: String,
    )

    /** Every negative case of the file, in the order of the file. */
    val negatives: List<Negative> by lazy {
        root.getValue("negatives").jsonArray.map { element ->
            val obj = element.jsonObject
            Negative(
                case = obj.getValue("case").jsonPrimitive.content,
                message = obj.getValue("message").jsonPrimitive.content,
                field = obj.getValue("field").jsonPrimitive.content,
                octet =
                    obj
                        .getValue("octet")
                        .jsonPrimitive.long
                        .toInt(),
                changed = hex(obj.getValue("changed").jsonPrimitive.content),
                messageLength =
                    obj
                        .getValue("messageLength")
                        .jsonPrimitive.long
                        .toInt(),
                check = obj.getValue("check").jsonPrimitive.content,
                expected = obj.getValue("expected").jsonPrimitive.content,
            )
        }
    }

    /** One negative case of the change of V7 (`negativesV7`, TC-108). */
    class NegativeV7(
        val case: String,
        val rule: String,
        val change: ByteArray,
        val sigInput: ByteArray,
        val signature: ByteArray,
        val signatureVerifies: Boolean,
        val signed: ByteArray,
        val expected: String,
        val registryVersionAfter: Int,
    )

    /**
     * The negative cases of the change of V7 (`negativesV7`), in the order of the file: the
     * signature, the count too small, too large and 0, the entries out of order, the same device
     * twice and an operation that is not possible. Every one of them except the signature case is
     * signed correctly (TC-108).
     */
    val negativesV7: List<NegativeV7> by lazy {
        root.getValue("negativesV7").jsonArray.map { element ->
            val obj = element.jsonObject
            NegativeV7(
                case = obj.getValue("case").jsonPrimitive.content,
                rule = obj.getValue("rule").jsonPrimitive.content,
                change = hex(obj.getValue("change").jsonPrimitive.content),
                sigInput = hex(obj.getValue("sigInput").jsonPrimitive.content),
                signature = hex(obj.getValue("signature").jsonPrimitive.content),
                signatureVerifies =
                    obj
                        .getValue("signatureVerifies")
                        .jsonPrimitive.content
                        .toBoolean(),
                signed = hex(obj.getValue("signed").jsonPrimitive.content),
                expected = obj.getValue("expected").jsonPrimitive.content,
                registryVersionAfter =
                    obj
                        .getValue("registryVersionAfter")
                        .jsonPrimitive.content
                        .toInt(),
            )
        }
    }

    private fun demo(key: String): String =
        root
            .getValue("demo")
            .jsonObject
            .getValue(key)
            .jsonPrimitive.content

    private fun keys(key: String): String =
        root
            .getValue("keys")
            .jsonObject
            .getValue(key)
            .jsonPrimitive.content

    private fun load(): JsonObject {
        val stream =
            object {}.javaClass.getResourceAsStream("/ntl-vectors.json")
                ?: throw IllegalStateException("missing test resource /ntl-vectors.json")
        val text = stream.use { it.readBytes().toString(Charsets.UTF_8) }
        return Json.parseToJsonElement(text).jsonObject
    }
}
