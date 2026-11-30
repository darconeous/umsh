package com.voria.umsh.models

/**
 * Bytes compared by content.
 *
 * The core's records hold `ByteArray`s, whose `equals` is identity, so two
 * reads of the same row never compare equal and every `StateFlow` write
 * would publish. Models hold these instead.
 */
class Octets(bytes: ByteArray) {
    private val bytes = bytes.copyOf()

    val size: Int get() = bytes.size

    operator fun get(index: Int): Byte = bytes[index]

    fun toByteArray(): ByteArray = bytes.copyOf()

    /** Lowercase hex, two digits a byte. */
    fun hex(): String = hex(bytes)

    override fun equals(other: Any?): Boolean = other is Octets && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "x" + hex()
}

internal fun ByteArray.octets() = Octets(this)

/**
 * The app's one hex writer: two digits a byte, in ASCII whatever the
 * locale (hex is an identifier, never a number for the reader), lowercase
 * unless [uppercase], with [separator] between bytes ("02:55:4d" for a
 * MAC address).
 */
fun hex(bytes: ByteArray, uppercase: Boolean = false, separator: String = ""): String {
    val digits = if (uppercase) UPPER_DIGITS else LOWER_DIGITS
    val text = StringBuilder(bytes.size * (2 + separator.length))
    bytes.forEachIndexed { index, byte ->
        if (index > 0) text.append(separator)
        val value = byte.toInt() and 0xFF
        text.append(digits[value ushr 4]).append(digits[value and 0x0F])
    }
    return text.toString()
}

private const val LOWER_DIGITS = "0123456789abcdef"
private const val UPPER_DIGITS = "0123456789ABCDEF"
