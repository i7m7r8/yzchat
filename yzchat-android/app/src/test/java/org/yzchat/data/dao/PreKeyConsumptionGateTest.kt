package org.yzchat.data.dao

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PreKeyConsumptionGateTest {
    @Test
    fun doesNotLoadWhenClaimWasLost() = runBlocking {
        val result = consumeIfClaimed(4L, claim = { 0 }, load = { error("must not load") })
        assertNull(result)
    }

    @Test
    fun concurrentConsumersHaveOnlyOneWinner() = runBlocking {
        val claimed = AtomicBoolean(false)
        val loads = AtomicInteger(0)
        val results = (1..2).map {
            async(Dispatchers.Default) {
                consumeIfClaimed(
                    keyId = 4L,
                    claim = { if (claimed.compareAndSet(false, true)) 1 else 0 },
                    load = { loads.incrementAndGet(); "key-$it" }
                )
            }
        }.awaitAll()

        assertEquals(1, results.count { it != null })
        assertEquals(1, loads.get())
    }
}
