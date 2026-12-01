package io.github.barksandbytes.leash.pairing

/** How the member confirms that both screens belong to the same pairing. Each app chooses. */
sealed interface CheckStyle {
    /** Four words from a 256-word list (32 bits). Same words and order as Project-planner. */
    data object Words : CheckStyle

    /** A decimal number of [digits] digits (4-9). */
    data class Number(val digits: Int = 6) : CheckStyle {
        init {
            require(digits in 4..9) { "Check number must have 4-9 digits" }
        }
    }

    /** No check. Anyone who photographs the QR code before it expires can pair. */
    data object None : CheckStyle
}

object CheckPhrase {
    val words: List<String> by lazy {
        val stream = CheckPhrase::class.java.getResourceAsStream("/io/github/barksandbytes/leash/words.txt")
            ?: error("Word list missing from the Leash jar")
        stream.bufferedReader().readLines().filter { it.isNotBlank() }.also {
            check(it.size == 256 && it.toSet().size == 256) { "Word list must hold 256 unique words" }
        }
    }

    /** The text both screens show, or null for [CheckStyle.None]. */
    fun from(handshakeHash: ByteArray, style: CheckStyle): String? {
        require(handshakeHash.size >= 4)
        return when (style) {
            CheckStyle.Words -> (0 until 4).joinToString(" - ") { words[handshakeHash[it].toInt() and 0xff] }
            is CheckStyle.Number -> {
                var v = 0L
                for (i in 0 until 4) v = (v shl 8) or (handshakeHash[i].toLong() and 0xff)
                var mod = 1L
                repeat(style.digits) { mod *= 10 }
                (v % mod).toString().padStart(style.digits, '0')
            }
            CheckStyle.None -> null
        }
    }
}
