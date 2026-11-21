package app.localpass

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The screen going off locks the vault; the screen coming on or the phone being unlocked does not unlock or lock anything (L-8). */
class ScreenOffLockTest {
    @Test
    fun onlyTheScreenGoingOffLocks() {
        assertTrue(ScreenOffLock.locksOn("android.intent.action.SCREEN_OFF"))
        assertFalse(ScreenOffLock.locksOn("android.intent.action.SCREEN_ON"))
        assertFalse(ScreenOffLock.locksOn("android.intent.action.USER_PRESENT"))
        assertFalse(ScreenOffLock.locksOn(null))
    }
}
