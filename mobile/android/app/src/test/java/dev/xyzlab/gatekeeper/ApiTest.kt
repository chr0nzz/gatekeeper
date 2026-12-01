package dev.xyzlab.gatekeeper

import dev.xyzlab.gatekeeper.data.ApiException
import dev.xyzlab.gatekeeper.data.HttpApi
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test

class ApiTest {
    private val server = MockWebServer()
    private val base get() = server.url("").toString().trimEnd('/')

    @Before fun start() = server.start()
    @After fun stop() = server.close()

    private fun answer(body: String, code: Int = 200) = server.enqueue(MockResponse.Builder().code(code).body(body).build())

    @Test
    fun hostileTokensAreRefused() {
        for (token in listOf("", "a\\nInjected: yes", "x y")) {
            answer("""{"status":"approved","token":"$token"}""")
            assertThrows(ApiException.Refused::class.java) { runBlocking { HttpApi(base).redeem("c", "v") } }
            answer("""{"status":"approved","token":"$token"}""")
            assertThrows(ApiException.Refused::class.java) { runBlocking { HttpApi(base).confirmPairing("s") } }
        }
        answer("""{"status":"waiting"}""")
        assertEquals("waiting", runBlocking { HttpApi(base).pollPairing("s") }.status)
    }

    @Test
    fun aBadHeaderDoesNotCrash() {
        assertThrows(ApiException.Refused::class.java) { runBlocking { HttpApi(base, "a\nb").state() } }
    }

    @Test
    fun redirectsDoNotCarryTheToken() {
        server.enqueue(MockResponse.Builder().code(302).addHeader("Location", "$base/stolen").build())
        assertThrows(ApiException.Refused::class.java) { runBlocking { HttpApi(base, "token-token-token-token").state() } }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun statusesMeanWhatTheySay() {
        answer("", 401)
        assertThrows(ApiException.SignedOut::class.java) { runBlocking { HttpApi(base, "t").state() } }
        answer("", 502)
        assertThrows(ApiException.NoAnswer::class.java) { runBlocking { HttpApi(base, "t").state() } }
        answer("x".repeat(3_000_000))
        assertThrows(ApiException.Refused::class.java) { runBlocking { HttpApi(base, "t").state() } }
    }
}
