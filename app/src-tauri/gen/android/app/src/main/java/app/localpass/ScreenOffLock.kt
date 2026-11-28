package app.localpass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat

/**
 * Locks the vault when the screen goes off (L-8): the phone is put away, goes to sleep or its lock
 * screen comes on, like the desktop's screen lock and sleep (Phase 9 handoff, 9.3a). Rust decides
 * and locks (`android.rs` `onScreenOff`), for the UI and for the credential services alike.
 *
 * Android delivers `ACTION_SCREEN_OFF` only to receivers registered at run time, so this lives as
 * long as the process: registered once, on the application context, by whichever part of the app
 * starts first (the main activity or a credential service call).
 */
internal object ScreenOffLock {
    private var registered = false

    /** The broadcasts that lock. */
    fun locksOn(action: String?): Boolean = action == Intent.ACTION_SCREEN_OFF

    @Synchronized
    fun register(context: Context) {
        if (registered) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (locksOn(intent.action)) NativeBridge.onScreenOff()
            }
        }
        // A system broadcast; no other app can send it, and the receiver is not exported.
        ContextCompat.registerReceiver(
            context.applicationContext,
            receiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        registered = true
    }
}
