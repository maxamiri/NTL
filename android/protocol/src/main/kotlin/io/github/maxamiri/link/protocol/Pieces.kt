// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The result of appending a piece to a message in progress (REQ-B-10, REQ-M-47, REQ-M-55).
 *
 * @param T the complete message
 */
sealed interface AssemblyResult<out T> {
    /**
     * The message is not complete yet.
     *
     * @property have the octets collected so far
     * @property expected the octets the whole message has, or null while the length is unknown
     */
    data class NeedMore(
        val have: Int,
        val expected: Int?,
    ) : AssemblyResult<Nothing>

    /** The message is complete. */
    data class Complete<out T>(
        val value: T,
    ) : AssemblyResult<T>

    /** The piece would carry more octets than the message has (REQ-M-48). */
    data object Overrun : AssemblyResult<Nothing>
}

/**
 * REQ-B-3, REQ-M-46: cutting a message into pieces of at most `MAX_PIECE` and concatenating them.
 */
object Pieces {
    /**
     * Cuts [message] into consecutive pieces from octet 0, each of at most [maxPiece] octets; the
     * last piece carries the remainder. A message that fits is one piece.
     *
     * @param message the octets of the message
     * @param maxPiece the largest piece of the binding
     * @return the pieces in order
     */
    fun cut(
        message: ByteArray,
        maxPiece: Int,
    ): List<ByteArray> {
        require(maxPiece >= 1) { "maxPiece is $maxPiece" }
        if (message.isEmpty()) {
            return listOf(ByteArray(0))
        }
        val pieces = ArrayList<ByteArray>((message.size + maxPiece - 1) / maxPiece)
        var offset = 0
        while (offset < message.size) {
            val end = minOf(offset + maxPiece, message.size)
            pieces.add(message.copyOfRange(offset, end))
            offset = end
        }
        return pieces
    }

    /**
     * Concatenates pieces in the order received.
     *
     * @param pieces the pieces
     * @return the octets
     */
    fun join(pieces: List<ByteArray>): ByteArray {
        val out = ByteArray(pieces.sumOf { it.size })
        var offset = 0
        for (piece in pieces) {
            System.arraycopy(piece, 0, out, offset, piece.size)
            offset += piece.size
        }
        return out
    }
}
