package io.github.diegocastroalves.keyless

import android.content.Intent
import android.graphics.drawable.ColorDrawable
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.ScrollView

/**
 * A screen of Keyless's that answers an autofill suggestion: unlocks first
 * when Keyless is locked, then `ready`. Its answer goes through the app being
 * filled, so it holds only what the user chose; the intent is Keyless's own
 * (AutofillResponses.sender), and nothing the app adds to it is read.
 */
abstract class AutofillActivity : KeylessActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Keyless.isUnlocked) open() else askUnlock()
    }

    /** Keyless may have been unlocked, or locked itself, while another screen was in front. */
    override fun onResume() {
        super.onResume()
        if (isFinishing) return
        if (!opened && Keyless.isUnlocked) open() else if (opened && !Keyless.isUnlocked) askUnlock()
    }

    /** Whether `ready` was called since Keyless was last unlocked. */
    private var opened = false

    private fun open() {
        if (opened) return
        opened = true
        ready()
    }

    private fun askUnlock() {
        opened = false
        show(unlockForm(onUnlocked = { open() }, onSignOut = null))
    }

    /** Keyless is unlocked (again, when it locked with this screen open). */
    protected abstract fun ready()

    /** `page` alone on the screen, over the window's color (AutofillFillActivity's window has none). */
    protected fun show(page: View) {
        val colors = obtainStyledAttributes(intArrayOf(android.R.attr.colorBackground))
        val background = colors.getColor(0, 0)
        colors.recycle()
        // Behind the system bars too: the app being filled would show there.
        window.setBackgroundDrawable(ColorDrawable(background))
        setContentView(ScrollView(this).apply {
            setBackgroundColor(background)
            addView(page)
        })
    }

    protected fun ids(name: String): List<AutofillId> = ParsedFields.ids(intent.extras, name)

    /** Fills `values` and closes; false when Keyless locked itself meanwhile, and asks to unlock again. */
    protected fun answer(values: List<Pair<AutofillId, AutofillValue>>): Boolean {
        if (!Keyless.isUnlocked) {
            askUnlock()
            return false
        }
        Keyless.touch()
        val result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, AutofillResponses.answer(values))
        // Only for now: Android would put the answer in the suggestion's place,
        // and the list would not have it again (another login, after a wrong one).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
        setResult(RESULT_OK, result)
        finish()
        return true
    }

    protected fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }
}
