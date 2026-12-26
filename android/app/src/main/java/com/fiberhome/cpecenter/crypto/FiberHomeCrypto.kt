package com.fiberhome.cpecenter.crypto

import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

object FiberHomeCrypto {
    private const val RSA_PRIVATE_KEY_B64 =
        "MIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQC3Ij9dkS9pmNeORIuDOFavCpO92Ieh/jglB8vAqxe3pA2VakZ" +
            "NNHN7caHvNb4DTCAMlRcFrRVf1K2CGHKdrgiyJGe0kwAnCwUTihCe9jkMzl+ZNKHYtWufUv7ISh+FZXfHi/huyl/MqIPzagIB3g" +
            "lpAJ4T7T7gWGT1+fklekZ8URfMqbTXUa/3QBCmwfKrdv4YiIOuPqpifxYK9BWeNYKUOyWbF+dKVi9Wns9mU55Tvw23yF1/jYpXm" +
            "zv9MTZnybgnIKnXdXmBSyGxxxj9hVqdvQuMyslForGxxHIIDaGS26vZTdqfJGeFoBCHHMXzGaNC/1uF0x87VA7au4jxuBORAgMB" +
            "AAECgf8CgPVc0h9T0kMgLs+5e4uz2PEsJ0mzbUZXO0QN3kj0ucl1wX40kAMELQmJu7JdWS0W/vLRoQwpwz6cCLmIbliwFs9UKK5" +
            "X2k63davEgJlHE4s7DP0peVF/XCMfmePUbw60K7W5zgqBQcyMB2b/n4mBZgDDRPsXFh5LPp+pY4KTMIK2TcWCTOi+7SeoNkKaOX" +
            "wfkprBCYSNdi6OociMVLUaVd16MHofseuaUKPXoTI8vaa7MbT4RGXEPiuXbwfN6G5j9Gi3zN8c+1Im9rLLcXUNnwxJCmt5cIsSd" +
            "KY/BwL5YbfzwWZSSfqnVIZmYZFfCFLy45EfNWf8tJNODy5QlQkCgYEA38XpPi2TPVkCRfOL4pjeWRW4C6fa0ziBgtJtN4Elx7o4" +
            "01BgUNNuOW4/NhTMSlf1Z9qEGi2M2Eyj1xT8ZMlH2+fILAwV+G2sQIY4NY9XMHsPGGCsDOIvYvw76yYXnBOcaOX1+jY+g2ING1Z" +
            "b+P0ymR8lXb/a3Y+gKhfeEYqbA+UCgYEA0YIKzX/pAYWyxJhgr+8ki5DkYCCZGb3H2v0APqb9CNbgFtkEEdgJTdcpRKuEgkmIp+" +
            "iR7i9TiwCy3rwHUn5wodn5cSnGq/nIRRa+YtGJc4qmjEo0TZJNcmx4U4vjKfTDc6wZkaQ9nzGF5Fww3xMh5u+0Rh+IfH74dktMN" +
            "3hxLj0CgYAwpU6SNMgocvwahtpnFUJo7V7IMeJRPpxw+xvBEDNNWv9VeMinaX8xvvTA5f6PPtXbkNZc9oAC2Y5YiHhh1Jvpg1ax" +
            "tKLmEbl7gXIgupuCr43Vh9Z/KoCQrTK9aNeDF4RODYfOsBIg76TXx4tQ8oIYZXvzCG0k8z8nR28AMziFvQKBgQC3YkG8cQruZy3" +
            "8gXiYZxYxCAmuzrnUW1cVq0FMlfSEiTkrJpg2WkiClyQrVIqvVFhGyP77YveYg2sOJb2vCrfiJB8AW9Xn8MLJHshVTR4oQaPYxp" +
            "cTk00xLBsC3j5gGjv/AxR6dC3wK3QMWFn62Q9iykyc2LsqZiVrvisfntBK7QKBgAJu8Z3zUHojUtOTsiziwiApOdNfYhHpkp8fU" +
            "YsskYaxb8DIdthYnZIV1hfh+0Qqly7zv8ykys3q+g0HFiBpd6L9VhE1BTgnvDf1dsag1nk6+/JFWYaOJVD0IGtDT0pRtiEPM9EY" +
            "p6H2gMnN8/CRt6ndUJwqeV9xjw6Sl0ftaKuF"

    private val AES_IV_BYTES = "opqrstuvwxyz{|}~".toByteArray(StandardCharsets.US_ASCII)
    private const val PREFIX_CHARS = "0123456789abcdefghijklmnopqrstuvwxyz"
    private val SECRET_POSITIONS = setOf(5, 7, 10, 11, 13)

    private val privateKey: PrivateKey by lazy {
        val decoded = Base64.getDecoder().decode(RSA_PRIVATE_KEY_B64)
        val spec = PKCS8EncodedKeySpec(decoded)
        KeyFactory.getInstance("RSA").generatePrivate(spec)
    }

    fun randomPrefix6(): String {
        val sb = StringBuilder(6)
        repeat(6) {
            sb.append(PREFIX_CHARS[Random.nextInt(PREFIX_CHARS.length)])
        }
        return sb.toString()
    }

    fun decryptSecret5(isEncryptData: String): String {
        require(isEncryptData.length > 6) { "Invalid is_encrypt payload" }
        val cipherBytes = Base64.getDecoder().decode(isEncryptData.substring(6).trim())
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.DECRYPT_MODE, privateKey)
        val plain = cipher.doFinal(cipherBytes)
        return String(plain, StandardCharsets.UTF_8)
    }

    fun deriveAesKey(sessionId: String, secret5: String): String {
        require(secret5.length >= 5) { "secret5 must have 5 chars" }
        require(sessionId.length >= 32) { "sessionId too short (expected >= 32 chars)" }
        val len = sessionId.length
        val offset = (sessionId[1].code % 3) - 1
        var secretIdx = 0
        val out = StringBuilder(16)
        for (i in 0 until 16) {
            val ch = when {
                i in SECRET_POSITIONS -> (secret5[secretIdx++].code + offset).toChar()
                len > i * 4 + 2 -> (sessionId[len - 2 - i * 4].code - 1).toChar()
                else -> (sessionId[i * 4 - 31].code + 1).toChar()
            }
            out.append(ch)
        }
        return out.toString()
    }

    fun encryptPayload(
        sessionId: String,
        secret5: String,
        plaintextJson: String,
        prefix: String = randomPrefix6()
    ): Pair<String, String> {
        val keyStr = deriveAesKey(sessionId, secret5)
        val keySpec = SecretKeySpec(keyStr.toByteArray(StandardCharsets.US_ASCII), "AES")
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, IvParameterSpec(AES_IV_BYTES))
        val encrypted = cipher.doFinal(plaintextJson.toByteArray(StandardCharsets.UTF_8))
        return keyStr to (prefix + bytesToHex(encrypted))
    }

    fun decryptPayload(keyStr: String, responseText: String): String {
        val trimmed = responseText.trim()
        require(trimmed.length > 6) { "Encrypted response too short" }
        val hex = trimmed.substring(6).trim()
        val cipherBytes = hexToBytes(hex)
        val keySpec = SecretKeySpec(keyStr.toByteArray(StandardCharsets.US_ASCII), "AES")
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, keySpec, IvParameterSpec(AES_IV_BYTES))
        val plain = cipher.doFinal(cipherBytes)
        return String(plain, StandardCharsets.UTF_8)
    }

    fun parseXmlNodeJs(jsSource: String): Map<String, String> {
        val map = LinkedHashMap<String, String>()
        val lineRegex = Regex("""^(?:var\s+)?([A-Za-z0-9_]+)\s*=\s*(.+)$""")
        val strRegex = Regex("""^["'](.*)["']$""")
        for (raw in jsSource.split(Regex("""\r?\n|;"""))) {
            val line = raw.trim()
            val match = lineRegex.matchEntire(line) ?: continue
            val name = match.groupValues[1]
            val rhs = match.groupValues[2]
            val parts = rhs.split('+').map { it.trim() }
            val sb = StringBuilder()
            var ok = true
            for (p in parts) {
                val sm = strRegex.matchEntire(p)
                if (sm != null) {
                    sb.append(sm.groupValues[1])
                } else if (map.containsKey(p)) {
                    sb.append(map[p])
                } else {
                    ok = false
                    break
                }
            }
            if (ok) map[name] = sb.toString()
        }
        return map
    }

    fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Odd hex length" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = clean[i * 2].digitToInt(16)
            val lo = clean[i * 2 + 1].digitToInt(16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
