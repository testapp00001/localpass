package app.localpass

import app.localpass.ClipOwnership.Action
import app.localpass.ClipOwnership.Seen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** A clear removes only LocalPass's own newest copy, and never guesses (L-16). */
class ClipOwnershipTest {
    private val ours = "0123456789abcdef0123456789abcdef"
    private fun ourClip(token: String? = ours) = Seen(ClipOwnership.LABEL, token)

    @Test
    fun ourNewestCopyIsCleared() {
        assertEquals(Action.CLEAR, ClipOwnership.decide(ours, ourClip()))
    }

    @Test
    fun somethingCopiedLaterIsLeftAlone() {
        // Another app's text, with no extras.
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, Seen("label", null)))
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, Seen(null, null)))
        // A newer LocalPass copy (another token): the older clear must not take it.
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, ourClip("fedcba9876543210fedcba9876543210")))
        // Our label without our token, or our token under another label.
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, ourClip(null)))
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, Seen("Notes", ours)))
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, ourClip(ours.uppercase())))
        assertEquals(Action.FORGET, ClipOwnership.decide(ours, ourClip(ours.dropLast(1))))
    }

    @Test
    fun anUnreadableOrEmptyClipboardWaits() {
        // Android 10+ in the background, a locked phone, or nothing on the clipboard: not known to
        // be someone else's, so neither cleared nor forgotten.
        assertEquals(Action.WAIT, ClipOwnership.decide(ours, null))
    }

    @Test
    fun aQueuedFocusClearDoesNotClearANewerCopy() {
        var currentToken: String? = ours
        val focusRetry = ClipOwnership.deferredClear(ours, { currentToken }) { currentToken = null }

        val newer = "fedcba9876543210fedcba9876543210"
        currentToken = newer
        val newerTimer = ClipOwnership.deferredClear(newer, { currentToken }) { currentToken = null }

        focusRetry.run()
        assertEquals(newer, currentToken)
        newerTimer.run()
        assertEquals(null, currentToken)
    }

    @Test
    fun withNothingCopiedThereIsNothingToDo() {
        assertEquals(Action.NOTHING, ClipOwnership.decide(null, ourClip()))
        assertEquals(Action.NOTHING, ClipOwnership.decide(null, null))
        assertEquals(Action.NOTHING, ClipOwnership.decide(null, Seen("label", null)))
    }

    @Test
    fun aChangeOnlyEverForgets() {
        // Our own copy arriving on the clipboard must not clear it.
        assertEquals(Action.NOTHING, ClipOwnership.onChanged(ours, ourClip()))
        assertEquals(Action.NOTHING, ClipOwnership.onChanged(ours, null))
        assertEquals(Action.NOTHING, ClipOwnership.onChanged(null, Seen("label", null)))
        assertEquals(Action.FORGET, ClipOwnership.onChanged(ours, Seen("label", null)))
    }

    @Test
    fun tokensAreRandomAndHex() {
        val a = ClipOwnership.newToken()
        val b = ClipOwnership.newToken()
        assertNotEquals(a, b)
        assertTrue(Regex("[0-9a-f]{32}").matches(a))
    }
}
