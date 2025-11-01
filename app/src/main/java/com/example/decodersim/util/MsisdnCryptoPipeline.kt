package com.example.decodersim.util

import android.util.Log

object MsisdnCryptoPipeline {
    private val TAG = MsisdnCryptoPipeline::class.java.simpleName

    fun encodePairsToAsciiBytes(msisdn: String, asciiOffset: Int = 33): ByteArray {
        require(msisdn.all { it.isDigit() }) { "msisdn must be digits only" }
        val s = if (msisdn.length % 2 == 1) "0$msisdn" else msisdn
        val pairs = s.chunked(2)
        val out = ByteArray(pairs.size)
        for ((i, p) in pairs.withIndex()) {
            val num = p.toInt()
            val mapped = (num + asciiOffset) and 0xFF
            out[i] = mapped.toByte()
        }
        Log.d(TAG, "encodePairsToAsciiBytes: msisdn=$msisdn ; byteArraySize=${out.size}")
        return out
    }

    fun reverseBytes(input: ByteArray): ByteArray {
        val out = ByteArray(input.size)
        for (i in input.indices) out[i] = input[input.size - 1 - i]
        return out
    }
}
