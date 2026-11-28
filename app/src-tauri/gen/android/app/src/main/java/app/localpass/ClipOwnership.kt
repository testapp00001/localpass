package app.localpass

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Whether the clipboard still holds what LocalPass copied, so that a clear (after the delay, on lock,
 * on leaving the app) never wipes something copied later, in LocalPass or elsewhere (L-16).
 *
 * Every copy carries a random token of its own in its `ClipDescription` extras, next to the label
 * [LABEL]; only the newest copy's token is remembered. Only the description is read (never the
 * copied text), which Android does not report as a clipboard access.
 *
 * Android 10+ lets an app read the clipboard, the description included, only while one of its
 * windows has the focus (or it is the keyboard). In the background nothing can be checked: the
 * clear then waits ([Action.WAIT]) until LocalPass has the focus again, and the copied value stays
 * on the clipboard meanwhile.
 */
internal object ClipOwnership {
    const val LABEL = "LocalPass"
    const val TOKEN_EXTRA = "app.localpass.extra.CLIP_TOKEN"

    enum class Action {
        /** Nothing of ours to clear. */
        NOTHING,

        /** The clipboard holds our newest copy: clear it, then forget the token. */
        CLEAR,

        /** The clipboard holds something else: leave it, and forget the token (ours is gone). */
        FORGET,

        /** The clipboard cannot be read now: leave it, and check again when it can. */
        WAIT,
    }

    /** The current clip's description as far as it matters here. */
    class Seen(val label: CharSequence?, val token: String?)

    /** A queued clear can still run after a new copy replaces the one it was scheduled for. */
    fun deferredClear(token: String, currentToken: () -> String?, clear: () -> Unit): Runnable =
        Runnable { if (currentToken() == token) clear() }

    /**
     * The decision for a clear. [ours] is the newest copy's token (null: nothing copied, or already
     * cleared or forgotten). [seen] is what the clipboard shows now, null when it cannot be read or
     * holds nothing (Android answers both the same way, so neither may count as "someone else's").
     */
    fun decide(ours: String?, seen: Seen?): Action = when {
        ours == null -> Action.NOTHING
        seen == null -> Action.WAIT
        isOurs(ours, seen) -> Action.CLEAR
        else -> Action.FORGET
    }

    /**
     * The clipboard changed (Android tells only an app it would let read). Our own copy is never
     * cleared from here; a clip that is not ours means ours is gone, so nothing is left to clear.
     */
    fun onChanged(ours: String?, seen: Seen?): Action =
        if (decide(ours, seen) == Action.FORGET) Action.FORGET else Action.NOTHING

    private fun isOurs(ours: String, seen: Seen): Boolean {
        val token = seen.token ?: return false
        return seen.label?.toString() == LABEL &&
            MessageDigest.isEqual(token.toByteArray(Charsets.UTF_8), ours.toByteArray(Charsets.UTF_8))
    }

    /** A new token for one copy: 128 random bits, hex. */
    fun newToken(random: SecureRandom = SecureRandom()): String {
        val bytes = ByteArray(16).also(random::nextBytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}
