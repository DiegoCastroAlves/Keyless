package io.github.diegocastroalves.keyless

import android.content.Intent
import android.widget.LinearLayout
import android.widget.Toast
import kotlin.concurrent.thread

/**
 * "Unlock Keyless to fill": unlocks, then shows what there is for the form,
 * to choose from here (the list under the field would carry every login to
 * the app). Or saves the login that was typed while Keyless was locked.
 */
class AutofillAuthActivity : AutofillActivity() {
    override fun ready() {
        if (intent.getBooleanExtra(EXTRA_SAVE, false)) save() else choose()
    }

    private fun save() {
        val pending = Keyless.pendingSave
        Keyless.pendingSave = null
        if (pending == null) {
            finish()
            return
        }
        thread {
            val result = try {
                AutofillResponses.save(pending)
                getString(R.string.saved)
            } catch (e: Exception) {
                errorText(e)
            }
            runOnUiThread {
                Toast.makeText(this, result, Toast.LENGTH_SHORT).show()
                finish()
            }
        }
    }

    private fun choose() {
        val form = intent.getBundleExtra(EXTRA_FORM)?.let { ParsedFields.of(it) } ?: return cancel()
        form.believed = form.webDomain?.let { WebPages.believed(this, form.packageName, it) } ?: false
        // Logins added elsewhere since the last sync (the app was closed):
        // fetched while the user unlocked (`unlockForm`), checked now.
        thread {
            Keyless.syncBriefly(1_000)
            val choices = try {
                AutofillResponses.choices(this, form)
            } catch (e: Exception) {
                emptyList()
            }
            runOnUiThread { if (!isDestroyed && Keyless.isUnlocked) show(page(form, choices)) }
        }
    }

    private fun page(form: ParsedFields, choices: List<Choice>): LinearLayout {
        val target = form.site ?: AppLinks.label(this, form.packageName) ?: form.packageName
        val page = column(20)
        page.add(brandHeader(getString(R.string.choose_fill_title), getString(R.string.pick_login_for, target)))
        if (choices.isEmpty()) {
            page.add(label(getString(R.string.choose_fill_nothing), 14f, muted = true), top = 16)
        } else {
            val list = group()
            for (choice in choices) list.add(groupRow(choice.icon(this), choice.title, choice.subtitle) { choose(choice) })
            page.add(list, top = 16)
        }
        page.add(plainButton(getString(R.string.cancel)) { cancel() }, top = 12)
        return page
    }

    @Suppress("DEPRECATION")
    private fun choose(choice: Choice) {
        Keyless.touch()
        if (choice.ask == null) answer(choice.values) else startActivityForResult(choice.ask, ASK)
    }

    /** What the choice's own screen answered, or back to the list. */
    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != ASK || resultCode != RESULT_OK) return
        setResult(RESULT_OK, data)
        finish()
    }

    companion object {
        const val EXTRA_SAVE = "save"
        /** The form, as Android described it to KeylessAutofillService (ParsedFields.toBundle). */
        const val EXTRA_FORM = "form"
        private const val ASK = 1
    }
}
