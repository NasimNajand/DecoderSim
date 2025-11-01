package com.example.encodersim.util

object PriceToWord {
    fun numberToPersianWords(amount: Long): String {
        if (amount == 0L) return "صفر تومان"

        val ones = arrayOf(
            "", "یک", "دو", "سه", "چهار", "پنج",
            "شش", "هفت", "هشت", "نه", "ده",
            "یازده", "دوازده", "سیزده", "چهارده",
            "پانزده", "شانزده", "هفده", "هجده", "نوزده"
        )
        val tens = arrayOf(
            "", "", "بیست", "سی", "چهل",
            "پنجاه", "شصت", "هفتاد", "هشتاد", "نود"
        )
        val hundreds = arrayOf(
            "", "صد", "دویست", "سیصد", "چهارصد",
            "پانصد", "ششصد", "هفتصد", "هشتصد", "نهصد"
        )
        val groups = arrayOf("", "هزار", "میلیون", "میلیارد", "تریلیون")

        fun underThousand(num: Int): String {
            if (num == 0) return ""
            val sb = mutableListOf<String>()
            val h = num / 100
            val t = (num % 100) / 10
            val o = num % 10
            val rest = num % 100
            if (h > 0) sb += hundreds[h]
            if (rest in 1..19) {
                sb += ones[rest]
            } else {
                if (t > 0) sb += tens[t]
                if (o > 0) sb += ones[o]
            }
            return sb.filter { it.isNotEmpty() }.joinToString(" و ")
        }

        var num = amount
        var groupIndex = 0
        val parts = mutableListOf<String>()
        while (num > 0) {
            val chunk = (num % 1000).toInt()
            if (chunk > 0) {
                val chunkStr = underThousand(chunk)
                val unit = groups.getOrNull(groupIndex) ?: ""
                parts.add(0, listOf(chunkStr, unit).filter { it.isNotEmpty() }.joinToString(" "))
            }
            num /= 1000
            groupIndex++
        }
        return parts.joinToString(" و ") + " تومان"
    }

}