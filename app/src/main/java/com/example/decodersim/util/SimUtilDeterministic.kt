package com.example.encodersim.util

import android.util.Base64
import android.util.Log
import com.example.decodersim.util.MsisdnCryptoPipeline
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import java.util.Locale
import java.util.zip.DeflaterOutputStream
import java.util.zip.InflaterInputStream

/**
 * Compact deterministic Sim util.
 *
 * Stored binary format (final bytes that go to applet):
 *   [ rawBalancesASCII ] 0x7C '|'   [ iv(12) || ciphertext||tag ] 0x7C '|' [ checksum2 ]
 *
 * - rawBalancesASCII = "$b1/$b2/$b3" (UTF-8), kept in clear so applet can read quickly
 * - inner payload (encrypted) = COMPRESS( revHex(msisdn) | b1HexAscii | b2HexAscii | b3HexAscii )
 * - Key derivation deterministic: PBKDF2WithHmacSHA256(secretBase64, salt=sha256("salt_"+msisdn))
 * - No external HMAC (we rely on AES-GCM tag + 2-byte checksum over outer body)
 *
 * This file aims to keep the final stored size << 200 bytes for typical numeric balances.
 */

object SimUtilDeterministic {
    private const val TAG = "SimUtilDeterministic"

    // single byte separator to save space
    private const val SEP: Byte = 0x7C // '|' ASCII
    private const val CHECKSUM_LEN = 2 // small sanity checksum
    private const val PBKDF2_ITER = 50000
    private const val AES_KEY_BITS = 256
    private val secureRandom = SecureRandom()

    // ---------------- Public API ----------------

    /**
     * Build final stored bytes (rawBalances | SEP | encryptedBlob | SEP | checksum2).
     * rawBalances kept as ASCII (not included in encrypted blob).
     */
    fun buildStoredBytes(msisdn: String, b1: String, b2: String, b3: String): ByteArray {
        require(msisdn.all { it.isDigit() }) { "msisdn must be digits" }
        require(b1.all { it.isDigit() } && b2.all { it.isDigit() } && b3.all { it.isDigit() })

        val rawBalances = "$b1/$b2/$b3".toByteArray(StandardCharsets.UTF_8)
        val encryptedBlob = encryptInnerPayload(msisdn, b1, b2, b3)

        // body = rawBalances || SEP || encryptedBlob || SEP
        val body = ByteArray(rawBalances.size + 1 + encryptedBlob.size + 1)
        var pos = 0
        System.arraycopy(rawBalances, 0, body, pos, rawBalances.size); pos += rawBalances.size
        body[pos++] = SEP
        System.arraycopy(encryptedBlob, 0, body, pos, encryptedBlob.size); pos += encryptedBlob.size
        body[pos++] = SEP

        val chk = MessageDigest.getInstance("SHA-256").digest(body).copyOfRange(0, CHECKSUM_LEN)
        val out = body + chk

        Log.d(TAG, "buildStoredBytes: final size=${out.size} (raw=${rawBalances.size}, enc=${encryptedBlob.size})")
        return out
    }

    /**
     * Quick extractor: return raw balances string from stored bytes (before first SEP).
     */
    fun decodeRawBalances(stored: ByteArray): String {
        val idx = stored.indexOf(SEP)
        if (idx <= 0) throw IllegalArgumentException("Malformed stored bytes: no raw balances")
        return String(stored.copyOfRange(0, idx), StandardCharsets.UTF_8)
    }


    fun decodeAndDecryptStoredBytes(stored: ByteArray, msisdn: String): Triple<String, String, String> {
        require(stored.size > CHECKSUM_LEN + 3) { "stored too small" }

        // split checksum
        val body = stored.copyOfRange(0, stored.size - CHECKSUM_LEN)
        val givenChk = stored.copyOfRange(stored.size - CHECKSUM_LEN, stored.size)
        val calcChk = MessageDigest.getInstance("SHA-256").digest(body).copyOfRange(0, CHECKSUM_LEN)
        if (!givenChk.contentEquals(calcChk)) throw SecurityException("Checksum mismatch")

        // split by SEP (rawBalances | encBlob | tail-empty)
        val firstSep = body.indexOf(SEP)
        if (firstSep <= 0) throw IllegalArgumentException("Missing SEP")
        val secondSep = body.indexOfFrom(SEP, firstSep + 1)
        if (secondSep == -1) throw IllegalArgumentException("Missing second SEP")

        val encBlob = body.copyOfRange(firstSep + 1, secondSep)
        val plain = decryptInnerBlob(encBlob, msisdn) // may throw AEADBadTagException (as SecurityException)

        // parse inner: revHex | SEP | b1HexAscii | SEP | b2HexAscii | SEP | b3HexAscii
        val parts = plain.splitByByte(SEP)
        if (parts.size != 4) throw SecurityException("Malformed inner payload parts=${parts.size}")

        val revHex = parts[0]
        val b1 = hexAsciiToLongString(parts[1])
        val b2 = hexAsciiToLongString(parts[2])
        val b3 = hexAsciiToLongString(parts[3])

        // optionally verify revHex maps back to msisdn (extra safety)
        val decodedMsisdn = decodeMsisdnFromRevHex(revHex)
        if (decodedMsisdn != msisdn) {
            Log.e(TAG, "MSISDN mismatch: decoded=$decodedMsisdn, expected=$msisdn")
            throw SecurityException("MSISDN mismatch after decrypt")
        }


        return Triple(b1, b2, b3)
    }

    // ---------------- inner payload creation / encryption ----------------

    private fun encryptInnerPayload(msisdn: String, b1: String, b2: String, b3: String): ByteArray {
        val revHex = revHexSecretFromMsisdn(msisdn)             // byte[] (small)
        val b1Raw = longTo8Bytes(b1.toLong()); val b2Raw = longTo8Bytes(b2.toLong()); val b3Raw = longTo8Bytes(b3.toLong())
        val b1HexAscii = bytesToHex(b1Raw).toByteArray(StandardCharsets.UTF_8)
        val b2HexAscii = bytesToHex(b2Raw).toByteArray(StandardCharsets.UTF_8)
        val b3HexAscii = bytesToHex(b3Raw).toByteArray(StandardCharsets.UTF_8)

        val innerLen = revHex.size + 1 + b1HexAscii.size + 1 + b2HexAscii.size + 1 + b3HexAscii.size
        val inner = ByteArray(innerLen)
        var p = 0
        System.arraycopy(revHex, 0, inner, p, revHex.size); p += revHex.size
        inner[p++] = SEP
        System.arraycopy(b1HexAscii, 0, inner, p, b1HexAscii.size); p += b1HexAscii.size
        inner[p++] = SEP
        System.arraycopy(b2HexAscii, 0, inner, p, b2HexAscii.size); p += b2HexAscii.size
        inner[p++] = SEP
        System.arraycopy(b3HexAscii, 0, inner, p, b3HexAscii.size)

        val compressed = compress(inner)

        // derive key
        val secret = revHexSecretFromMsisdn(msisdn)
        val salt = deriveDeterministicSaltForMsisdn(msisdn)
        val key = deriveAesKeyFromSecret(secret, salt)

        // AES-GCM encrypt with random IV (12 bytes recommended)
        val iv = ByteArray(12).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(msisdn.toByteArray(StandardCharsets.UTF_8))
        val ct = cipher.doFinal(compressed)

        return iv + ct // iv||ciphertext||tag
    }

    /**
     * Decrypts a compact AES-GCM blob (iv || ciphertext) using msisdn-derived key.
     * @param encBlob The encrypted payload (iv + ciphertext)
     * @param msisdn The phone number used to derive the encryption key deterministically
     * @return The decrypted and decompressed plaintext bytes
     */
    fun decryptInnerBlob(encBlob: ByteArray, msisdn: String): ByteArray {
        require(encBlob.size >= 12) { "Encrypted blob too short" }

        // Split IV + ciphertext
        val iv = encBlob.copyOfRange(0, 12)
        val ct = encBlob.copyOfRange(12, encBlob.size)

        // Recreate the deterministic key from msisdn
        val secret = revHexSecretFromMsisdn(msisdn)
        val salt = deriveDeterministicSaltForMsisdn(msisdn)
        val key = deriveAesKeyFromSecret(secret, salt)

        // AES-GCM decryption
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(msisdn.toByteArray(Charsets.UTF_8))

        val plain = cipher.doFinal(ct)

        // Try decompress (if compressed)
        return try {
            decompress(plain)
        } catch (e: Exception) {
            // if not compressed, just return raw
            plain
        }
    }

    // ---------------- KDF / key derivation ----------------

    fun deriveDeterministicSaltForMsisdn(msisdn: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(("salt_$msisdn").toByteArray(StandardCharsets.UTF_8))

    fun deriveAesKeyFromSecret(secret: ByteArray, salt: ByteArray): SecretKey {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = PBEKeySpec(
            Base64.encodeToString(secret, Base64.NO_WRAP).toCharArray(),
            salt,
            PBKDF2_ITER,
            AES_KEY_BITS
        )
        val keyBytes = factory.generateSecret(spec).encoded
        return SecretKeySpec(keyBytes, "AES")
    }

    // ---------------- revHex / mapping ----------------

    /**
     * Produce rev-hex secret: encode two-digit pairs -> mapped ascii (offset 33) -> swap nibbles -> reverse array
     * Keeps backward compatibility with prior experiments.
     */
    fun revHexSecretFromMsisdn(msisdn: String): ByteArray {
        val mapped = MsisdnCryptoPipeline.encodePairsToAsciiBytes(msisdn) // each byte = (pair + offset)
        val swapped = mapped.map { swapNibbles(it.toInt() and 0xFF).toByte() }.toByteArray()
        return swapped.reversedArray()
    }

    private fun swapNibbles(b: Int): Int = ((b and 0x0F) shl 4) or ((b and 0xF0) shr 4)

    fun decodeMsisdnFromRevHex(revHex: ByteArray): String {
        // inverse of revHexSecretFromMsisdn:
        // forward: encodePairsToAsciiBytes -> swapNibbles -> reverse
        // backward: reverse -> swapNibbles -> read encoded pairs
        val swappedBack = revHex
            .reversedArray()
            .map { swapNibbles(it.toInt() and 0xFF).toByte() }
            .toByteArray()

        // در مسیر رفت mapped همان خروجی MsisdnCryptoPipeline.encodePairsToAsciiBytes بود.
        // پس همین swappedBack همان mapped اصلی است. نیازی به هیچ reverse/additional transform دیگر نیست.
        val mapped = swappedBack

        val sb = StringBuilder(mapped.size * 2)
        for (b in mapped) {
            val num = (b.toInt() and 0xFF) - 33  // offset را برگردان
            // هر بایت نماینده یک "دو رقمی" بود
            if (num < 0 || num > 99) {
                // اگر اینجا خطا دیدی یعنی mapping/offset جای دیگری بهم ریخته
                throw IllegalStateException("Invalid mapped byte in MSISDN decoding: ${(b.toInt() and 0xFF)} -> num=$num")
            }
            sb.append(String.format(Locale.ROOT, "%02d", num))
        }

        // اگر padding عجیب داشته‌ای، این خط را می‌توانی نگه داری
        return if (sb.length % 2 == 1 && sb[0] == '0') sb.substring(1) else sb.toString()
    }


    // ---------------- utils: hex / long / split / compress ----------------

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private fun hexAsciiToLongString(hexAscii: ByteArray): String {
        val hexStr = String(hexAscii, StandardCharsets.UTF_8)
        require(hexStr.length == 16) { "expected 16 hex chars for 8 bytes" }
        val raw = ByteArray(8)
        for (i in 0 until 8) {
            val hi = Character.digit(hexStr[i * 2], 16)
            val lo = Character.digit(hexStr[i * 2 + 1], 16)
            raw[i] = ((hi shl 4) or lo).toByte()
        }
        val value = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN).long
        return value.toString()
    }

    private fun longTo8Bytes(value: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array()

    private fun ByteArray.indexOf(target: Byte): Int {
        for (i in indices) if (this[i] == target) return i
        return -1
    }

    private fun ByteArray.indexOfFrom(target: Byte, from: Int): Int {
        var i = from
        while (i < size) {
            if (this[i] == target) return i
            i++
        }
        return -1
    }

    private fun ByteArray.splitByByte(delim: Byte): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        var start = 0
        for (i in indices) {
            if (this[i] == delim) {
                out.add(this.copyOfRange(start, i))
                start = i + 1
            }
        }
        // remainder
        out.add(this.copyOfRange(start, size))
        return out
    }

    private fun compress(data: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream()
        DeflaterOutputStream(bos).use { it.write(data) }
        return bos.toByteArray()
    }

    fun decompress(data: ByteArray): ByteArray {
        val bis = ByteArrayInputStream(data)
        val bos = ByteArrayOutputStream()
        InflaterInputStream(bis).use { it.copyTo(bos) }
        return bos.toByteArray()
    }

    // concat helper
    private operator fun ByteArray.plus(other: ByteArray): ByteArray {
        val out = ByteArray(this.size + other.size)
        System.arraycopy(this, 0, out, 0, this.size)
        System.arraycopy(other, 0, out, this.size, other.size)
        return out
    }
    fun ByteArray.indexOfSequence(sequence: ByteArray): Int {
        if (sequence.isEmpty() || this.size < sequence.size) return -1
        outer@ for (i in 0..this.size - sequence.size) {
            for (j in sequence.indices) {
                if (this[i + j] != sequence[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun ByteArray.lastIndexOfByte(target: Byte): Int {
        for (i in this.size - 1 downTo 0) {
            if (this[i] == target) return i
        }
        return -1
    }

    fun decodeFromBinaryString(binaryString: String, msisdn: String) {
        val TAG = "SimUtilBinaryDecode"

        try {
            // 1) Binary ---> bytes
            val bits = binaryString.replace(" ", "")
            require(bits.length % 8 == 0) { "Invalid binary length" }

            val byteCount = bits.length / 8
            val storedBytes = ByteArray(byteCount)
            for (i in 0 until byteCount) {
                val byteStr = bits.substring(i * 8, (i + 1) * 8)
                storedBytes[i] = byteStr.toInt(2).toByte()
            }
            Log.i(TAG, "Binary decoded into ${storedBytes.size} bytes")

            val hexDump = storedBytes.joinToString(" ") { "%02X".format(it) }
            Log.i(TAG, "HEX DUMP:\n$hexDump")

            //  raw balances
            val rawBalances = decodeRawBalances(storedBytes)
            Log.i(TAG, "RAW balances (stage 1): $rawBalances")

            // decode main part
            val triple = decodeAndDecryptStoredBytes(storedBytes, msisdn)
            Log.i(TAG, "Decrypted balances (stage 2): ${triple.first}, ${triple.second}, ${triple.third}")


            val encodedFinal = Base64.encodeToString(storedBytes, Base64.NO_WRAP)
            Log.i(TAG, "Reconstructed Base64:\n$encodedFinal")

            // back check :)
            val decodedBack = Base64.decode(encodedFinal, Base64.NO_WRAP)
            require(decodedBack.contentEquals(storedBytes)) {
                "Base64 round-trip mismatch (this should never happen)"
            }
            Log.i(TAG, "✅ Base64 round-trip check: OK (${decodedBack.size} bytes)")

            // decode from base64 part
            val tripleFromBase64 = decodeAndDecryptStoredBytes(decodedBack, msisdn)
            Log.i(TAG, "Decrypted again from Base64 (stage 3): ${tripleFromBase64.first}, ${tripleFromBase64.second}, ${tripleFromBase64.third}")

        } catch (e: Exception) {
            Log.e(TAG, "❌ Decode failed: ${e.javaClass.simpleName} - ${e.message}", e)
        }
    }

    fun decodeMsisdnFromStoredBytes(stored: ByteArray, msisdnForKey: String): String {
        require(stored.size > CHECKSUM_LEN + 3) { "stored too small" }

        // seperate blob and checksum
        val body = stored.copyOfRange(0, stored.size - CHECKSUM_LEN)
        val firstSep = body.indexOf(SEP)
        val lastSep = body.lastIndexOfByte(SEP)
        if (firstSep <= 0 || lastSep <= firstSep)
            throw IllegalArgumentException("Malformed structure, separators not found")

        val encBlob = body.copyOfRange(firstSep + 1, lastSep)

        // dec
        val plain = decryptInnerBlob(encBlob, msisdnForKey)
        val parts = plain.splitByByte(SEP)
        if (parts.isEmpty()) throw SecurityException("Empty inner payload")

        val revHex = parts[0]
        return decodeMsisdnFromRevHex(revHex)
    }

}