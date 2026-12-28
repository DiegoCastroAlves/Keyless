package io.github.diegocastroalves.keyless

import android.os.Handler
import android.widget.Toast
import kotlin.concurrent.thread

/**
 * "Search Keyless" in the autofill list: any login for the fields, chosen
 * by the user, those fitting the app or site first (AppLinks). If the user
 * says so once it is chosen, the app (or site) is added to the login, so
 * that it shows by itself next time. Unlocks first when Keyless locked
 * meanwhile.
 */
class AutofillPickActivity : AutofillActivity() {
    override fun ready() {
        val packageName = intent.getStringExtra(EXTRA_PACKAGE)
        val domain = intent.getStringExtra(EXTRA_DOMAIN)
        val claimed = intent.getStringExtra(EXTRA_CLAIMED)
        val warning = when {
            claimed != null && packageName != null -> getString(R.string.fill_ask_page, AppLinks.label(this, packageName) ?: packageName, claimed)
            domain != null && intent.getBooleanExtra(EXTRA_INSECURE, false) -> getString(R.string.fill_ask_insecure, domain)
            else -> null
        }
        setContentView(loginPicker(packageName, domain, claimed, warning, onPick = { login, link -> fill(login, link, packageName, domain) }, onCancel = { cancel() }))
    }

    private fun fill(login: Summary, link: Boolean, packageName: String?, domain: String?) {
        val item = try {
            Keyless.item(login.id)
        } catch (e: Exception) {
            Toast.makeText(this, errorText(e), Toast.LENGTH_LONG).show()
            return
        }
        val values = AutofillResponses.loginValues(item)
        val fields = AutofillResponses.loginFields(values, ids(EXTRA_USERNAMES), ids(EXTRA_PASSWORDS))
        if (fields.isEmpty()) {
            Toast.makeText(this, R.string.pick_no_values, Toast.LENGTH_LONG).show()
            return
        }
        if (!answer(fields)) return
        values.totp?.let { OneTimeCodes.copy(this, login.title, it) }
        if (link) linkInBackground(login.id, packageName, domain)
    }

    companion object {
        const val EXTRA_USERNAMES = "usernames"
        const val EXTRA_PASSWORDS = "passwords"
        /** The app asking (null for a web page). */
        const val EXTRA_PACKAGE = "package"
        /** The web page's domain (null in an app). */
        const val EXTRA_DOMAIN = "domain"
        /** The domain the app says it shows, not believed (WebPages). */
        const val EXTRA_CLAIMED = "claimed"
        /** The page has no encryption. */
        const val EXTRA_INSECURE = "insecure"
    }
}

/** Links the app (or site) to the login, uploading it; says how it went. */
internal fun android.app.Activity.linkInBackground(itemId: String, packageName: String?, domain: String?) {
    val app = applicationContext
    val label = packageName?.let { AppLinks.label(this, it) }
    val name = label ?: packageName ?: domain ?: return
    thread {
        val text = try {
            AppLinks.link(itemId, packageName, domain, label)
            app.getString(R.string.linked_to, name)
        } catch (e: Exception) {
            app.errorText(e)
        }
        Handler(app.mainLooper).post { Toast.makeText(app, text, Toast.LENGTH_SHORT).show() }
    }
}
