package com.example.decodersim

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.encodersim.util.SimUtilDeterministic
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.*

private val ALLOWED_PREFIXES = setOf(
    "910","911","912","913","914","915","916","917","918","919",
    "990","991","992","993","994","995","996"
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface {
                    DecoderScreen()
                }
            }
        }
    }
}

@Composable
fun DecoderScreen(modifier: Modifier = Modifier) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var msisdnInput by remember { mutableStateOf("") }
    var binaryInput by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }

    var decodedBalances by remember { mutableStateOf<Triple<String, String, String>?>(null) }
    var decodeStatus by remember { mutableStateOf<String?>(null) } // "success" یا "error"
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val normalizedMsisdn by remember(msisdnInput) {
        derivedStateOf {
            val s = msisdnInput.trim()
            when {
                s.startsWith("09") -> s.drop(1)
                s.startsWith("9") -> s
                else -> s
            }
        }
    }

    val msisdnValid by remember(normalizedMsisdn) {
        derivedStateOf {
            val s = normalizedMsisdn
            s.length == 10 && s.all { it.isDigit() } &&
                    ALLOWED_PREFIXES.contains(s.take(3))
        }
    }

    val allValid by remember(msisdnValid, binaryInput) {
        derivedStateOf {
            msisdnValid &&
                    binaryInput.replace(" ", "").matches(Regex("^[01]+$")) &&
                    binaryInput.length > 8
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {

            OutlinedTextField(
                value = msisdnInput,
                onValueChange = { if (it.length <= 11) msisdnInput = it.filter { ch -> ch.isDigit() } },
                label = { Text("شماره (09 یا 9 شروع شود)") },
                singleLine = true,
                isError = msisdnInput.isNotEmpty() && !msisdnValid,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = binaryInput,
                onValueChange = { binaryInput = it.filter { ch -> ch == '0' || ch == '1' || ch == ' ' } },
                label = { Text("باینری ورودی") },
                singleLine = false,
                minLines = 3,
                modifier = Modifier.fillMaxWidth()
            )

            Button(
                onClick = {
                    loading = true
                    decodedBalances = null
                    decodeStatus = null
                    errorMessage = null

                    scope.launch {
                        try {
                            val bits = binaryInput.replace(" ", "")
                            val byteCount = bits.length / 8
                            if (byteCount == 0 || bits.length % 8 != 0) {
                                decodeStatus = "error"
                                errorMessage = "داده باینری ناقص است."
                                return@launch
                            }

                            val storedBytes = ByteArray(byteCount) { i ->
                                bits.substring(i * 8, (i + 1) * 8).toInt(2).toByte()
                            }

                            val triple = withContext(Dispatchers.Default) {
                                SimUtilDeterministic.decodeAndDecryptStoredBytes(
                                    storedBytes,
                                    normalizedMsisdn
                                )
                            }

                            val b1 = triple.first.toLongOrNull() ?: 0L
                            val b2 = triple.second.toLongOrNull() ?: 0L
                            val b3 = triple.third.toLongOrNull() ?: 0L

                            if (b1 <= 0 || b2 <= 0 || b3 <= 0) {
                                decodeStatus = "error"
                                errorMessage = "داده دیکد شد اما نامعتبر است."
                            } else {
                                decodedBalances = triple
                                decodeStatus = "success"
                            }
                        } catch (e: Exception) {
                            decodeStatus = "error"
                            errorMessage = e.message ?: "خطای ناشناخته در دیکد"
                        } finally {
                            loading = false
                        }
                    }
                },
                enabled = allValid && !loading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
            ) {
                if (loading) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("در حال دیکد...")
                    }
                } else {
                    Text("دیکد و نمایش مقادیر")
                }
            }

            // ✅ نمایش نتیجه یا خطا در کارت پایین
            when (decodeStatus) {
                "success" -> {
                    decodedBalances?.let { triple ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceVariant
                            )
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text("✅ دیکد موفق", style = MaterialTheme.typography.titleMedium)
                                Text("شماره: $normalizedMsisdn")
                                Text("بالانس ۱: ${String.format("%,d تومان", triple.first.toLong())}")
                                Text("بالانس ۲: ${String.format("%,d تومان", triple.second.toLong())}")
                                Text("بالانس ۳: ${String.format("%,d تومان", triple.third.toLong())}")
                            }
                        }
                    }
                }

                "error" -> {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer
                        )
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                "❌ دیکد ناموفق",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                            Text(
                                errorMessage ?: "مشکلی در فرایند دیکد رخ داده است.",
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                        }
                    }
                }
            }
        }
    }
}

