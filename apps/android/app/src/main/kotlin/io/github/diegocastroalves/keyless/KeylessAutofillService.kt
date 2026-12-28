package io.github.diegocastroalves.keyless

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.View
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.Toast
import org.json.JSONObject
import java.util.UUID
import java.util.regex.Pattern
import kotlin.concurrent.thread

/**
 * Fills logins, credit cards and identities in apps and browsers. While
 * Keyless is locked it offers to unlock (AutofillAuthActivity); unlocked,
 * the logins of the app (linked to it, or of the sites naming it: AppSites)
 * or website, best first, then "Search Keyless" to choose any login
 * (AutofillPickActivity), and the cards or identities a payment or address
 * form asks for. Where there is a password field it also suggests a strong
 * password (AutofillSuggestActivity): first on a sign-up or change-password
 * form, last on others, as the form may not say what it is. Suggestions
 * show in the keyboard when it can show them (Android 11+), in a list
 * otherwise. It never fills Keyless itself.
 *
 * What an app can do with this: it knows whether suggestions show, it
 * carries Keyless's answers to Android, and it can say it shows any web
 * page. So a suggestion never depends on what is typed (`offer`), an answer
 * holds only what the user chose, in a form as Android described it to this
 * service, and the page is believed only from browsers (WebPages).
 */
class KeylessAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val parsed = parse(structure, request.fillContexts.last().focusedId)
        if (!parsed.anything || parsed.packageName == packageName || !Keyless.hasAccount) {
            callback.onSuccess(null)
            return
        }
        val asked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) request.inlineSuggestionsRequest else null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) AutofillCheck.noteInlineRequest(this, asked != null)
        val inline = if (AutofillCheck.inlineEnabled(this)) asked else null
        if (!Keyless.isUnlocked) {
            // The sites the app names, asked while the user unlocks.
            if (parsed.logins && parsed.site == null) AppSites.warm(this, parsed.packageName)
            val response = try {
                AutofillResponses.locked(this, parsed, inline)
            } catch (e: Exception) {
                null
            }
            callback.onSuccess(response)
            return
        }
        // An app's logins may wait for its sites (AppSites). Android waits 5
        // seconds for the answer: a sync gets a part of them.
        thread {
            Keyless.syncBriefly(1_000)
            val response = try {
                AutofillResponses.datasets(this, parsed, inline)
            } catch (e: Exception) {
                null
            }
            if (!cancellationSignal.isCanceled) callback.onSuccess(response)
        }
    }

    private fun parse(structure: AssistStructure, focused: AutofillId?): ParsedFields {
        val parsed = AutofillParser.parse(structure, Origins.isBrowser(this, structure.activityComponent?.packageName ?: ""), focused)
        parsed.believed = parsed.webDomain?.let { WebPages.believed(this, parsed.packageName, it) } ?: false
        return parsed
    }

    /** What was typed: saved now when unlocked, or after unlocking. */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }
        val parsed = parse(structure, request.fillContexts.last().focusedId)
        // A username may have been typed on an earlier screen.
        val values = HashMap<AutofillId, String>()
        request.fillContexts.forEach { values.putAll(AutofillParser.values(it.structure)) }
        // The new password of a change-password form, not the current one.
        val password = (parsed.newPasswords + parsed.passwords).firstNotNullOfOrNull { values[it]?.takeIf { v -> v.isNotEmpty() } }
        if (password == null || parsed.packageName == packageName) {
            callback.onSuccess()
            return
        }
        val earlier = request.fillContexts.dropLast(1).flatMap { parse(it.structure, it.focusedId).usernames }
        val username = (parsed.usernames + earlier).firstNotNullOfOrNull { values[it]?.takeIf { v -> v.isNotBlank() } } ?: ""
        val title = parsed.site ?: AppLinks.label(this, parsed.packageName) ?: parsed.packageName
        val pending = Keyless.PendingSave(parsed.site, parsed.app, title, username.trim(), password, parsed.claimed)
        if (Keyless.isUnlocked) {
            thread {
                val result = try {
                    AutofillResponses.save(pending)
                    getString(R.string.saved)
                } catch (e: Exception) {
                    errorText(e)
                }
                android.os.Handler(mainLooper).post { Toast.makeText(this, result, Toast.LENGTH_SHORT).show() }
            }
            callback.onSuccess()
        } else {
            Keyless.pendingSave = pending
            val intent = Intent(this, AutofillAuthActivity::class.java).putExtra(AutofillAuthActivity.EXTRA_SAVE, true)
            callback.onSuccess(AutofillResponses.sender(this, intent))
        }
    }
}

/**
 * One thing Keyless offers for a form: a login, a card, an identity,
 * "Search Keyless" or a strong password. It fills `values` at once, or opens
 * `ask`, a screen of Keyless's that answers with them.
 */
class Choice(
    val title: String,
    val subtitle: String?,
    val fields: List<AutofillId>,
    val values: List<Pair<AutofillId, AutofillValue>>,
    val ask: Intent?,
    /** For a chip that may take a place kept for the end. */
    val last: Boolean,
    val icon: (Context) -> View,
)

object AutofillResponses {
    private fun presentation(context: Context, title: String, subtitle: String?): RemoteViews =
        RemoteViews(context.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle ?: "")
        }

    /**
     * An intent of Keyless's that goes through the app being filled: no one
     * can change it, and each is its own, or an earlier one would open what
     * a later form asked for.
     */
    fun sender(context: Context, intent: Intent): IntentSender {
        intent.identifier = UUID.randomUUID().toString()
        return PendingIntent.getActivity(context, 1001, intent, PendingIntent.FLAG_IMMUTABLE).intentSender
    }

    /**
     * A suggestion: its list entry, and its chip in the keyboard when there
     * is room for one. The null filter matters: without one Android hides a
     * suggestion when the field's text does not start as its value, and the
     * app is told when suggestions show. It could write guesses in its own
     * fields and read a card digit by digit, with nothing chosen.
     */
    @Suppress("DEPRECATION")
    private fun offer(context: Context, chips: InlineSuggestions.Chips?, choice: Choice): Dataset {
        val row = presentation(context, choice.title, choice.subtitle)
        val builder = Dataset.Builder(row)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) chips?.next(choice.title, choice.subtitle, last = choice.last)?.let { builder.setInlinePresentation(it) }
        val filter: Pattern? = null
        if (choice.ask == null) {
            for ((id, value) in choice.values) builder.setValue(id, value, filter, row)
        } else {
            // The values come from the screen it opens.
            for (id in choice.fields) builder.setValue(id, null, filter, row)
            builder.setAuthentication(sender(context, choice.ask))
        }
        return builder.build()
    }

    /** The answer once something was chosen: only that goes to the app. */
    @Suppress("DEPRECATION")
    fun answer(values: List<Pair<AutofillId, AutofillValue>>): Dataset {
        val builder = Dataset.Builder()
        for ((id, value) in values) builder.setValue(id, value)
        return builder.build()
    }

    /** Asks Android to offer saving what is typed in these fields. */
    private fun saveInfo(parsed: ParsedFields): SaveInfo? {
        if (parsed.passwords.isEmpty()) return null
        val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (parsed.usernames.isEmpty()) 0 else SaveInfo.SAVE_DATA_TYPE_USERNAME)
        val builder = SaveInfo.Builder(type, parsed.passwords.toTypedArray())
        if (parsed.usernames.isNotEmpty()) builder.setOptionalIds(parsed.usernames.toTypedArray())
        return builder.build()
    }

    /** Saves a login typed in another app. Uploads: off the main thread. */
    fun save(pending: Keyless.PendingSave) {
        // The login of a site the app says it shows, filled after asking: it is
        // kept there, and is not the app's too.
        val kept = pending.claimed != null && Keyless.matches(pending.claimed, null).any { match ->
            val values = loginValues(Keyless.item(match.id))
            values.username.orEmpty() == pending.username && values.password == pending.password
        }
        if (!kept) Keyless.saveLogin(pending.domain, pending.packageName, pending.title, pending.username, pending.password)
    }

    /** A login's username, password and one-time password (an otpauth:// address). */
    class LoginValues(val username: String?, val password: String?, val totp: String?)

    fun loginValues(item: JSONObject): LoginValues {
        val fields = item.getJSONObject("details").optJSONArray("fields")
        var username: String? = null
        var password: String? = null
        var totp: String? = null
        val all = ArrayList<JSONObject>()
        if (fields != null) for (i in 0 until fields.length()) all.add(fields.getJSONObject(i))
        item.getJSONObject("details").optJSONArray("sections")?.let { sections ->
            for (s in 0 until sections.length()) sections.optJSONObject(s)?.optJSONArray("fields")?.let { f -> for (i in 0 until f.length()) all.add(f.getJSONObject(i)) }
        }
        for ((index, field) in all.withIndex()) {
            val value = field.optString("value").ifEmpty { null } ?: continue
            when {
                field.optString("purpose") == "username" && index < (fields?.length() ?: 0) -> if (username == null) username = value
                field.optString("purpose") == "password" && index < (fields?.length() ?: 0) -> if (password == null) password = value
                field.optString("kind") == "totp" -> if (totp == null) totp = value
            }
        }
        return LoginValues(username, password, totp)
    }

    /** What a login puts in the fields. */
    fun loginFields(values: LoginValues, usernames: List<AutofillId>, passwords: List<AutofillId>): List<Pair<AutofillId, AutofillValue>> =
        (values.username?.let { u -> usernames.map { it to AutofillValue.forText(u) } } ?: emptyList()) +
            (values.password?.let { p -> passwords.map { it to AutofillValue.forText(p) } } ?: emptyList())

    /**
     * The suggestions for a form, and the offer to save (null when there is
     * neither). May wait for the network (AppSites): off the main thread.
     */
    fun datasets(context: Context, parsed: ParsedFields, inline: InlineSuggestionsRequest?): FillResponse? {
        val choices = choices(context, parsed)
        val chips = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inline != null) InlineSuggestions.Chips(context, inline, reserved = choices.count { it.last }) else null
        val builder = FillResponse.Builder()
        for (choice in choices) builder.addDataset(offer(context, chips, choice))
        val save = saveInfo(parsed)
        if (save != null) builder.setSaveInfo(save)
        return if (choices.isNotEmpty() || save != null) builder.build() else null
    }

    /**
     * What Keyless offers for a form: the logins of its app or website, the
     * cards or identities for a payment or address form, "Search Keyless",
     * and a strong password. May wait for the network (AppSites): off the
     * main thread.
     */
    fun choices(context: Context, parsed: ParsedFields): List<Choice> {
        val suggest = parsed.passwords.isNotEmpty()
        val list = ArrayList<Choice>()
        if (suggest && parsed.signUp) list.add(suggestion(context, parsed))
        if (parsed.logins) list.addAll(logins(context, parsed))
        if (parsed.cards || parsed.identities) list.addAll(forms(parsed))
        if (parsed.logins) list.add(search(context, parsed))
        if (suggest && !parsed.signUp) list.add(suggestion(context, parsed))
        return list
    }

    /**
     * The logins of the form's site or app. AutofillFillActivity answers for
     * those with a one-time password, copied once the login is chosen, and
     * asks before filling a login of a site the app only says it shows, or
     * on a page without encryption.
     */
    private fun logins(context: Context, parsed: ParsedFields): List<Choice> {
        val site = parsed.site
        val said = parsed.claimed?.let { Keyless.matches(it, null) } ?: emptyList()
        val own = if (site != null) Keyless.matches(site, null) else AppSites.logins(context, parsed.packageName, page = parsed.claimed.takeIf { said.isNotEmpty() })
        val ownIds = own.map { it.id }.toSet()
        return (own + said).distinctBy { it.id }.take(8).mapNotNull { match ->
            val values = loginValues(Keyless.item(match.id))
            val fields = loginFields(values, parsed.usernames, parsed.loginPasswords)
            if (fields.isEmpty()) return@mapNotNull null
            val question = when {
                match.id !in ownIds -> AutofillFillActivity.ASK_PAGE
                parsed.insecure -> AutofillFillActivity.ASK_INSECURE
                else -> null
            }
            val ask = if (values.totp == null && question == null) null else Intent(context, AutofillFillActivity::class.java)
                .putExtra(AutofillFillActivity.EXTRA_ITEM, match.id)
                .putParcelableArrayListExtra(AutofillFillActivity.EXTRA_USERNAMES, ArrayList(parsed.usernames))
                .putParcelableArrayListExtra(AutofillFillActivity.EXTRA_PASSWORDS, ArrayList(parsed.loginPasswords))
                .putExtra(AutofillFillActivity.EXTRA_PACKAGE, parsed.packageName)
                .putExtra(AutofillFillActivity.EXTRA_DOMAIN, parsed.webDomain)
                .putExtra(AutofillFillActivity.EXTRA_ASK, question)
            Choice(match.title, values.username, fields.map { it.first }, fields, ask, last = false) {
                it.loginIcon(match.category, match.title, match.overview.optJSONArray("urls"), match.iconUrl)
            }
        }
    }

    /**
     * "Search Keyless": any login for these fields, chosen in
     * AutofillPickActivity, which can link it to the app or site. The only
     * suggestion for an app with no login linked yet (Instagram, for a login
     * saved for instagram.com).
     */
    private fun search(context: Context, parsed: ParsedFields): Choice {
        val intent = Intent(context, AutofillPickActivity::class.java)
            .putParcelableArrayListExtra(AutofillPickActivity.EXTRA_USERNAMES, ArrayList(parsed.usernames))
            .putParcelableArrayListExtra(AutofillPickActivity.EXTRA_PASSWORDS, ArrayList(parsed.loginPasswords))
            .putExtra(AutofillPickActivity.EXTRA_PACKAGE, parsed.app)
            .putExtra(AutofillPickActivity.EXTRA_DOMAIN, parsed.site)
            .putExtra(AutofillPickActivity.EXTRA_CLAIMED, parsed.claimed)
            .putExtra(AutofillPickActivity.EXTRA_INSECURE, parsed.insecure)
        return Choice(context.getString(R.string.autofill_pick), null, (parsed.usernames + parsed.loginPasswords).distinct(), emptyList(), intent, last = true) {
            it.roundIcon(R.drawable.ic_search, Hues.teal)
        }
    }

    /**
     * "Suggest a strong password": shown and saved with the login in
     * AutofillSuggestActivity, then put in the new password's fields (and
     * its confirmation), with the username when one is given.
     */
    private fun suggestion(context: Context, parsed: ParsedFields): Choice {
        val intent = Intent(context, AutofillSuggestActivity::class.java)
            .putParcelableArrayListExtra(AutofillSuggestActivity.EXTRA_USERNAMES, ArrayList(parsed.usernames))
            .putParcelableArrayListExtra(AutofillSuggestActivity.EXTRA_PASSWORDS, ArrayList(parsed.suggestionFields))
            .putExtra(AutofillSuggestActivity.EXTRA_PACKAGE, parsed.app)
            .putExtra(AutofillSuggestActivity.EXTRA_DOMAIN, parsed.site)
            .putExtra(AutofillSuggestActivity.EXTRA_MAX_LENGTH, parsed.passwordMaxLength)
            .putExtra(AutofillSuggestActivity.EXTRA_DIGITS, parsed.passwordDigits)
            .putExtra(AutofillSuggestActivity.EXTRA_CHANGE, parsed.changesPassword)
        return Choice(context.getString(R.string.autofill_suggest), null, (parsed.usernames + parsed.suggestionFields).distinct(), emptyList(), intent, last = !parsed.signUp) {
            it.roundIcon(R.drawable.ic_wand, Hues.teal)
        }
    }

    /** The cards and identities that fit the form, each filling every field it has a value for. */
    private fun forms(parsed: ParsedFields): List<Choice> {
        // Cards only on secure pages.
        val secure = parsed.webDomain == null || parsed.webScheme == null || parsed.webScheme.equals("https", ignoreCase = true)
        val items = Native.obj("autofillItems", parsed.formJson()).optJSONArray("items") ?: return emptyList()
        return (0 until minOf(items.length(), 10)).mapNotNull { i ->
            val item = items.getJSONObject(i)
            val category = item.optString("category")
            if (category == "credit_card" && !secure) return@mapNotNull null
            val values = item.optJSONArray("values") ?: return@mapNotNull null
            val fields = parsed.formFields.mapIndexedNotNull { index, field ->
                if (index >= values.length() || values.isNull(index)) return@mapIndexedNotNull null
                val value = when (val v = values.get(index)) {
                    is String -> AutofillValue.forText(v)
                    is JSONObject -> when {
                        v.has("index") -> AutofillValue.forList(v.getInt("index"))
                        v.has("date") -> AutofillValue.forDate(v.getLong("date"))
                        else -> null
                    }
                    else -> null
                }
                value?.let { field.id to it }
            }
            if (fields.isEmpty()) return@mapNotNull null
            val title = item.optString("title")
            Choice(title, item.optString("subtitle").ifEmpty { null }, fields.map { it.first }, fields, null, last = false) { it.itemIcon(category, title) }
        }
    }

    /**
     * Locked: one suggestion, that opens the unlock screen. What there is for
     * the form is chosen there (AutofillAuthActivity): a list for Android to
     * show would go through the app with every login's password in it.
     */
    fun locked(context: Context, parsed: ParsedFields, inline: InlineSuggestionsRequest?): FillResponse {
        val chips = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inline != null) InlineSuggestions.Chips(context, inline) else null
        val intent = Intent(context, AutofillAuthActivity::class.java).putExtra(AutofillAuthActivity.EXTRA_FORM, parsed.toBundle())
        val unlock = Choice(context.getString(R.string.autofill_unlock), null, parsed.all, emptyList(), intent, last = false) { it.roundIcon(R.drawable.ic_lock, Hues.teal) }
        val builder = FillResponse.Builder().addDataset(offer(context, chips, unlock))
        saveInfo(parsed)?.let { builder.setSaveInfo(it) }
        return builder.build()
    }
}
