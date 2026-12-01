package dev.xyzlab.gatekeeper

import dev.xyzlab.gatekeeper.data.Scanned
import dev.xyzlab.gatekeeper.data.challengeOf
import dev.xyzlab.gatekeeper.data.normaliseAddress
import dev.xyzlab.gatekeeper.data.randomText
import dev.xyzlab.gatekeeper.data.readCode
import dev.xyzlab.gatekeeper.ui.hueOf
import dev.xyzlab.gatekeeper.ui.timeAgo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LinksTest {
    @Test
    fun addresses() {
        for (text in listOf("auth.example.com", " AUTH.example.com ", "https://auth.example.com/login?x=1", "https://auth.example.com:443"))
            assertEquals("https://auth.example.com", normaliseAddress(text))
        assertEquals("https://auth.example.com:8443", normaliseAddress("auth.example.com:8443"))
        for (text in listOf("", "http://auth.example.com", "two words", "https://", "javascript:alert(1)", "https://user:pass@auth.example.com"))
            assertNull(text, normaliseAddress(text))
    }

    @Test
    fun codes() {
        assertEquals(Scanned.Pair("https://auth.example.com", "abc"), readCode("https://auth.example.com/app/pair#abc"))
        assertEquals(Scanned.Approve("https://auth.example.com", "t-1"), readCode("https://auth.example.com/login/qr/approve?token=t-1"))
        for (text in listOf("http://auth.example.com/app/pair#abc", "https://auth.example.com/app/pair", "https://auth.example.com/app/pair#", "https://auth.example.com/other#abc", "hello", "WIFI:S:x;;", "https://auth.example.com/login/qr/approve?token="))
            assertEquals(text, Scanned.Unknown, readCode(text))
    }

    @Test
    fun challenge() {
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
        assertEquals(43, randomText().length)
        assertNotEquals(randomText(), randomText())
    }

    @Test
    fun sameColoursAsTheWeb() {
        assertEquals(0, hueOf("Photos"))
        assertEquals(165, hueOf("Grafana"))
    }

    @Test
    fun times() {
        assertEquals("just now", timeAgo(1000, 1100))
        assertEquals("5m ago", timeAgo(1000, 1300))
        assertEquals("2h ago", timeAgo(0, 7300))
        assertEquals("2d ago", timeAgo(0, 172800))
    }
}
