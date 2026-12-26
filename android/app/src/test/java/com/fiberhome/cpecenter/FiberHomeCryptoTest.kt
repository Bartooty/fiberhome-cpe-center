package com.fiberhome.cpecenter

import com.fiberhome.cpecenter.crypto.FiberHomeCrypto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FiberHomeCryptoTest {

    @Test
    fun aesRoundTripMatchesDeterministicPrefixAndKey() {
        val sessionId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val secret5 = "AbCdE"
        val plain = """{"dataObj":{"test":"你好5G"},"ajaxmethod":"get_value_by_xmlnode","sessionid":"$sessionId"}"""

        val (key, enc) = FiberHomeCrypto.encryptPayload(sessionId, secret5, plain, prefix = "abc123")
        assertEquals(16, key.length)
        assertTrue(enc.startsWith("abc123"))

        val decrypted = FiberHomeCrypto.decryptPayload(key, enc)
        assertEquals(plain, decrypted)
    }

    @Test
    fun deriveAesKeyProducesExact16CharsAndUsesSecret5Positions() {
        val sessionId = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6A7B8C9D0E1F2"
        val key1 = FiberHomeCrypto.deriveAesKey(sessionId, "12345")
        val key2 = FiberHomeCrypto.deriveAesKey(sessionId, "99999")
        assertEquals(16, key1.length)
        assertEquals(16, key2.length)
        // Positions 5,7,10,11,13 must differ when secret5 changes
        assertTrue(key1[5] != key2[5])
        assertTrue(key1[7] != key2[7])
        assertTrue(key1[10] != key2[10])
        assertTrue(key1[11] != key2[11])
        assertTrue(key1[13] != key2[13])
        // Other positions remain identical
        assertEquals(key1[0], key2[0])
        assertEquals(key1[15], key2[15])
    }

    @Test
    fun parseXmlNodeJsResolvesConcatenations() {
        val sample = """
            var x_FH_MobileNetwork_obj = "X_FH_MobileNetwork.";
            var x_TrafficStats_obj = x_FH_MobileNetwork_obj + "TrafficStats.";
            var x_Hosts_obj = "LANDevice.1.Hosts.";
            var x_Hosts_Host_obj = x_Hosts_obj + "Host.";
        """.trimIndent()
        val map = FiberHomeCrypto.parseXmlNodeJs(sample)
        assertEquals("X_FH_MobileNetwork.TrafficStats.", map["x_TrafficStats_obj"])
        assertEquals("LANDevice.1.Hosts.Host.", map["x_Hosts_Host_obj"])
    }
}
