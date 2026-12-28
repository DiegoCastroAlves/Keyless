package io.github.diegocastroalves.keyless

import android.widget.CheckBox
import org.json.JSONObject
import java.util.Collections

/**
 * Fills a login chosen in the autofill list, when that takes more than its
 * values: its one-time code is copied, and the user is asked first when the
 * login is of a site the app only says it shows (WebPages), when the page is
 * not encrypted, or when this suggestion was used before (the app keeps the
 * intent, and could open it again by itself).
 */
class AutofillFillActivity : AutofillActivity() {
    override fun ready() {
        val id = intent.getStringExtra(EXTRA_ITEM)
        val item = try {
            if (id == null) null else Keyless.item(id)
        } catch (e: Exception) {
            null
        } ?: return cancel()
        val question = intent.getStringExtra(EXTRA_ASK) ?: if (intent.identifier in answered) ASK_AGAIN else null
        if (question == null) fill(item) else ask(item, question)
    }

    private fun fill(item: JSONObject) {
        val values = AutofillResponses.loginValues(item)
        val fields = AutofillResponses.loginFields(values, ids(EXTRA_USERNAMES), ids(EXTRA_PASSWORDS))
        if (fields.isEmpty()) return cancel()
        if (!answer(fields)) return
        intent.identifier?.let { answered.add(it) }
        values.totp?.let { OneTimeCodes.copy(this, item.getJSONObject("overview").optString("title"), it) }
    }

    private fun ask(item: JSONObject, question: String) {
        val packageName = intent.getStringExtra(EXTRA_PACKAGE) ?: return cancel()
        val domain = intent.getStringExtra(EXTRA_DOMAIN)
        val app = AppLinks.label(this, packageName) ?: packageName
        val overview = item.getJSONObject("overview")
        val page = column(20)
        val target = if (question == ASK_INSECURE && domain != null) domain else app
        // The app's package too: any app can take a browser's name.
        page.add(brandHeader(getString(R.string.fill_ask_title, target), if (question == ASK_PAGE) packageName else null))
        val login = group()
        login.add(groupRow(loginIcon("login", overview.optString("title"), overview.optJSONArray("urls"), null), overview.optString("title"), AutofillResponses.loginValues(item).username))
        page.add(login, top = 16)
        page.add(warning(when (question) {
            ASK_PAGE -> getString(R.string.fill_ask_page, app, domain)
            ASK_INSECURE -> getString(R.string.fill_ask_insecure, domain)
            else -> getString(R.string.fill_ask_again)
        }), top = 16)
        val always = if (question != ASK_PAGE || domain == null) null else CheckBox(this).apply { text = getString(R.string.fill_ask_never, domain, app) }
        if (always != null) page.add(always, top = 12)
        page.add(primaryButton(getString(R.string.fill)) {
            if (always?.isChecked == true && domain != null) WebPages.allow(this, packageName, domain)
            fill(item)
        }.apply { filterTouchesWhenObscured = true }, top = 16)
        page.add(plainButton(getString(R.string.cancel)) { cancel() }, top = 4)
        show(page)
    }

    companion object {
        const val EXTRA_ITEM = "item"
        const val EXTRA_USERNAMES = "usernames"
        const val EXTRA_PASSWORDS = "passwords"
        /** The app asking, and the page it says it shows (if any). */
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_DOMAIN = "domain"
        /** What to ask before filling: ASK_PAGE, ASK_INSECURE, or nothing. */
        const val EXTRA_ASK = "ask"
        const val ASK_PAGE = "page"
        const val ASK_INSECURE = "insecure"
        private const val ASK_AGAIN = "again"

        /** The suggestions already used (their intents' identifiers), since Keyless started. */
        private val answered: MutableSet<String> = Collections.synchronizedSet(HashSet())
    }
}
