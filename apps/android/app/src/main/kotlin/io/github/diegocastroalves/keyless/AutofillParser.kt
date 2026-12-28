package io.github.diegocastroalves.keyless

import android.app.assist.AssistStructure
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import org.json.JSONArray
import org.json.JSONObject

/** A field a card or an identity may fill, described for the client (see crates/keyless-client/src/autofill.rs). */
class FormField(val id: AutofillId, val json: JSONObject)

/** A web page a screen says it shows: its domain and, when told, its scheme. */
private data class Page(val domain: String, val scheme: String?)

/** The sign-in fields of a screen, its card and address fields, and where it comes from (an app, or a website in a browser). */
class ParsedFields(val packageName: String) {
    val usernames = ArrayList<AutofillId>()
    val passwords = ArrayList<AutofillId>()

    /** Those of a sign-up or change-password form that take the new password (and its confirmation). */
    val newPasswords = ArrayList<AutofillId>()

    /** The most characters the fields a suggested password goes in take (0: no limit). */
    var passwordMaxLength = 0

    /** Whether those fields take digits only (a PIN). */
    var passwordDigits = false

    /** The web page the fields say they are in. Any app can say so: see `believed`. */
    var webDomain: String? = null
    var webScheme: String? = null

    /** Whether the app is believed about the page (WebPages.believed); without a page there is nothing to believe. */
    var believed = false

    /** Whose form it is: the page's site when the app is believed, the app otherwise. */
    val site: String? get() = webDomain?.takeIf { believed }
    val app: String? get() = if (site == null) packageName else null

    /** The site the app says it shows, not believed. */
    val claimed: String? get() = webDomain?.takeIf { !believed }

    /** A page of `site` without encryption (the extension's rule: a page of the device itself aside). */
    val insecure: Boolean get() = site != null && webScheme.equals("http", ignoreCase = true) && site !in listOf("localhost", "127.0.0.1", "::1", "[::1]")

    /** Every field a card or an identity could fill, and what each asks for ("cardNumber", "city"... or null). */
    val formFields = ArrayList<FormField>()
    var parts: List<String?> = emptyList()
    var cards = false
    var identities = false

    /** Card and address fields of the form. */
    val formIds: List<AutofillId> get() = formFields.filterIndexed { i, _ -> parts.getOrNull(i) != null }.map { it.id }
    val all: List<AutofillId> get() = (usernames + passwords + formIds).distinct()
    val logins: Boolean get() = usernames.isNotEmpty() || passwords.isNotEmpty()

    /** A form for a new password: its suggestion comes first. */
    val signUp: Boolean get() = newPasswords.isNotEmpty()

    /** Where a suggested password goes: the new password's fields, or the only one there is. */
    val suggestionFields: List<AutofillId> get() = newPasswords.ifEmpty { passwords }

    /** A change-password form: the current password, then the new one. */
    val changesPassword: Boolean get() = newPasswords.isNotEmpty() && newPasswords.size < passwords.size

    /** Where a saved login's password goes: the current password's field on a change-password form. */
    val loginPasswords: List<AutofillId> get() = if (changesPassword) passwords - newPasswords.toSet() else passwords
    val anything: Boolean get() = logins || formIds.isNotEmpty()

    fun formJson(): JSONObject = JSONObject().put("fields", JSONArray(formFields.map { it.json }))

    /** For an intent of Keyless's own (immutable): what was read when Android asked, not what the app says later. */
    fun toBundle(): Bundle = Bundle().apply {
        putString("package", packageName)
        putString("domain", webDomain)
        putString("scheme", webScheme)
        putParcelableArrayList("usernames", ArrayList(usernames))
        putParcelableArrayList("passwords", ArrayList(passwords))
        putParcelableArrayList("newPasswords", ArrayList(newPasswords))
        putInt("maxLength", passwordMaxLength)
        putBoolean("digits", passwordDigits)
        val form = formJson().toString()
        // An intent holds only so much (a page with many long lists).
        if (formIds.isEmpty() || form.length > MAX_FORM) return@apply
        putParcelableArrayList("fields", ArrayList(formFields.map { it.id }))
        putString("form", form)
        putStringArray("parts", parts.toTypedArray())
        putBoolean("cards", cards)
        putBoolean("identities", identities)
    }

    companion object {
        private const val MAX_FORM = 100_000

        fun of(bundle: Bundle): ParsedFields = ParsedFields(bundle.getString("package") ?: "").apply {
            webDomain = bundle.getString("domain")
            webScheme = bundle.getString("scheme")
            usernames.addAll(ids(bundle, "usernames"))
            passwords.addAll(ids(bundle, "passwords"))
            newPasswords.addAll(ids(bundle, "newPasswords"))
            passwordMaxLength = bundle.getInt("maxLength")
            passwordDigits = bundle.getBoolean("digits")
            val fields = JSONObject(bundle.getString("form") ?: "{}").optJSONArray("fields") ?: return@apply
            ids(bundle, "fields").forEachIndexed { i, id -> formFields.add(FormField(id, fields.getJSONObject(i))) }
            parts = bundle.getStringArray("parts")?.toList() ?: emptyList()
            cards = bundle.getBoolean("cards")
            identities = bundle.getBoolean("identities")
        }

        /** The fields kept under `name`. */
        fun ids(bundle: Bundle?, name: String): List<AutofillId> {
            if (bundle == null) return emptyList()
            bundle.classLoader = AutofillId::class.java.classLoader
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                bundle.getParcelableArrayList(name, AutofillId::class.java) ?: emptyList()
            } else {
                @Suppress("DEPRECATION")
                bundle.getParcelableArrayList<AutofillId>(name) ?: emptyList()
            }
        }
    }
}

/**
 * Finds username and password fields: by the hints apps give, the HTML of
 * web pages, the input type, and the field's id or hint as a last resort.
 * Without a username field, the text field right before the first password
 * is taken. Card and address fields are recognised by the client; a card's
 * fields are never a login's.
 *
 * A password field is for a new password when it says so (the
 * "newPassword" hint, autocomplete="new-password", words like "confirm" or
 * "nova"), or by the form's shape when none says: two password fields are
 * a password and its confirmation, and of three, the first is the current
 * one.
 *
 * Only the fields of one page are taken, that of the field in focus: a page
 * holds others' frames (ads, comments), and an app its own fields next to a
 * page's. A field's page is what the closest view around it says.
 */
object AutofillParser {
    private enum class Kind { USERNAME, PASSWORD, TEXT, NONE }

    /** A password field: whether it says it is for a new password (null: it does not say), and what it takes. */
    private class PasswordField(val new: Boolean?, val maxLength: Int, val digits: Boolean)

    private val passwordWords = listOf("password", "passwd", "pass", "senha", "contrase", "pwd", "pin")
    private val usernameWords = listOf("user", "email", "e-mail", "login", "usuario", "usuário", "correo", "account", "conta", "cpf")

    // Whole words of a field's id, name, hint or label (a word starting with
    // one of five letters or more counts: "confirmar", "repetir").
    private val newWords = listOf(
        "new", "nova", "novo", "nueva", "nuevo", "confirm", "repeat", "repet", "again", "retype", "reenter", "verify",
        "create", "crie", "criar", "crear", "cree", "choose", "escolha", "elija", "register", "registr", "signup", "cadastr",
    )
    private val currentWords = listOf("current", "old", "atual", "antiga", "anterior", "actual", "existing")

    /** The pages of a screen: the first one said, and that of each field. */
    private class Pages {
        var first: Page? = null
        val of = HashMap<AutofillId, Page?>()
    }

    /**
     * `browser`: the app is a browser Keyless believes (Origins.isBrowser).
     * Some tell the page's address next to its fields and not around them
     * (Android's compatibility mode reads it from the address bar). `focused`:
     * the field being filled.
     */
    fun parse(structure: AssistStructure, browser: Boolean, focused: AutofillId?): ParsedFields {
        val parsed = ParsedFields(structure.activityComponent?.packageName ?: "")
        val order = ArrayList<Pair<AutofillId, Kind>>()
        val passwordFields = HashMap<AutofillId, PasswordField>()
        val pages = Pages()
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, parsed, order, passwordFields, null, null, pages)
        val pageOf = { id: AutofillId -> pages.of[id] ?: if (browser) pages.first else null }
        val asked = focused?.takeIf { it in pages.of } ?: order.firstOrNull { it.second == Kind.PASSWORD }?.first ?: order.firstOrNull()?.first ?: parsed.formFields.firstOrNull()?.id
        val page = asked?.let(pageOf)
        parsed.webDomain = page?.domain
        parsed.webScheme = page?.scheme
        order.removeAll { pageOf(it.first) != page }
        parsed.formFields.removeAll { pageOf(it.id) != page }
        classifyForms(parsed)
        val cardFields = if (parsed.cards) {
            parsed.formFields.filterIndexed { i, _ -> parsed.parts.getOrNull(i)?.startsWith("card") == true }.map { it.id }.toSet()
        } else {
            emptySet()
        }
        if (cardFields.isNotEmpty()) order.removeAll { it.first in cardFields }
        for ((id, kind) in order) {
            when (kind) {
                Kind.USERNAME -> parsed.usernames.add(id)
                Kind.PASSWORD -> parsed.passwords.add(id)
                else -> {}
            }
        }
        if (parsed.usernames.isEmpty() && parsed.passwords.isNotEmpty()) {
            val first = order.indexOfFirst { it.second == Kind.PASSWORD }
            order.subList(0, first).lastOrNull { it.second == Kind.TEXT }?.let { parsed.usernames.add(it.first) }
        }
        parsed.newPasswords.addAll(newPasswords(parsed.passwords, passwordFields))
        val suggested = parsed.suggestionFields.mapNotNull { passwordFields[it] }
        parsed.passwordMaxLength = suggested.map { it.maxLength }.filter { it > 0 }.minOrNull() ?: 0
        parsed.passwordDigits = suggested.any { it.digits }
        return parsed
    }

    /** The fields of `passwords` (in screen order) that take a new password. */
    private fun newPasswords(passwords: List<AutofillId>, fields: Map<AutofillId, PasswordField>): List<AutofillId> {
        val said = passwords.map { fields[it]?.new }
        return when {
            // Those not marked current.
            said.any { it == false } -> passwords.filterIndexed { i, _ -> said[i] != false }
            // Of three or more, the first unmarked one is the current password.
            passwords.size >= 3 && said[0] == null -> passwords.drop(1)
            said.any { it == true } || passwords.size == 2 -> passwords
            else -> emptyList()
        }
    }

    /** What the form's fields ask for, from the client (no vault needed). */
    private fun classifyForms(parsed: ParsedFields) {
        if (parsed.formFields.isEmpty()) return
        try {
            val answer = Native.obj("autofillFields", parsed.formJson())
            val parts = answer.optJSONArray("parts") ?: JSONArray()
            parsed.parts = (0 until parsed.formFields.size).map { i -> if (parts.isNull(i)) null else parts.optString(i).ifEmpty { null } }
            parsed.cards = answer.optBoolean("cards")
            parsed.identities = answer.optBoolean("identities")
        } catch (e: Exception) {
            parsed.parts = emptyList()
        }
    }

    /** What the fields hold (for saving what was typed). */
    fun values(structure: AssistStructure): Map<AutofillId, String> {
        val out = HashMap<AutofillId, String>()
        fun walk(node: AssistStructure.ViewNode) {
            val id = node.autofillId
            val value = node.autofillValue
            if (id != null && value != null && value.isText) out[id] = value.textValue.toString()
            for (i in 0 until node.childCount) walk(node.getChildAt(i))
        }
        for (i in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(i).rootViewNode)
        return out
    }

    private fun visit(
        node: AssistStructure.ViewNode,
        parsed: ParsedFields,
        order: MutableList<Pair<AutofillId, Kind>>,
        passwordFields: MutableMap<AutofillId, PasswordField>,
        labelBefore: String?,
        around: Page?,
        pages: Pages,
    ) {
        val said = node.webDomain?.trim()?.lowercase()
        val page = if (said.isNullOrEmpty()) around else Page(said, node.webScheme?.lowercase())
        if (pages.first == null) pages.first = page
        val id = node.autofillId
        if (id != null) pages.of[id] = page
        if (id != null && node.visibility == View.VISIBLE) {
            if (node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val kind = kind(node)
                if (kind != Kind.NONE) order.add(id to kind)
                if (kind == Kind.PASSWORD) passwordFields[id] = passwordField(node, labelBefore)
            }
            if (node.autofillType == View.AUTOFILL_TYPE_TEXT || node.autofillType == View.AUTOFILL_TYPE_LIST || node.autofillType == View.AUTOFILL_TYPE_DATE) {
                parsed.formFields.add(FormField(id, describe(node, labelBefore)))
            }
        }
        // Text shown before a field is often its label.
        var label: String? = null
        for (i in 0 until node.childCount) {
            val child = node.getChildAt(i)
            visit(child, parsed, order, passwordFields, label, page, pages)
            label = labelOf(child)
        }
    }

    private fun labelOf(node: AssistStructure.ViewNode): String? {
        if (node.autofillType != View.AUTOFILL_TYPE_NONE || node.childCount > 0) return null
        val text = node.text?.toString()?.trim()
        return if (text.isNullOrEmpty() || text.length > 60) null else text
    }

    /** A field as the client reads it. */
    private fun describe(node: AssistStructure.ViewNode, labelBefore: String?): JSONObject {
        val json = JSONObject()
        node.autofillHints?.let { json.put("hints", JSONArray(it.toList())) }
        node.htmlInfo?.let { html ->
            json.put("htmlTag", html.tag.lowercase())
            val attributes = JSONObject()
            html.attributes?.forEach { attributes.put(it.first.lowercase(), it.second ?: "") }
            json.put("html", attributes)
        }
        node.idEntry?.let { json.put("idEntry", it) }
        node.hint?.let { json.put("hint", it.toString()) }
        json.put("label", listOfNotNull(labelBefore, node.contentDescription?.toString()).joinToString(" "))
        json.put("inputType", node.inputType)
        json.put(
            "autofillType",
            when (node.autofillType) {
                View.AUTOFILL_TYPE_LIST -> "list"
                View.AUTOFILL_TYPE_DATE -> "date"
                else -> "text"
            },
        )
        node.autofillOptions?.let { options -> json.put("options", JSONArray(options.map { it.toString() })) }
        if (node.maxTextLength > 0) json.put("maxLength", node.maxTextLength)
        return json
    }

    private fun kind(node: AssistStructure.ViewNode): Kind {
        val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
        if (hints.any { it.contains("password") }) return Kind.PASSWORD
        if (hints.any { it.contains("username") || it.contains("email") }) return Kind.USERNAME
        if (hints.any { it.startsWith("creditcard") || it.startsWith("cc-") || it.startsWith("postal") || it.startsWith("phone") || it.startsWith("person") || it.startsWith("address") }) {
            return Kind.NONE
        }
        val html = node.htmlInfo
        if (html != null) {
            if (!html.tag.equals("input", ignoreCase = true)) return Kind.NONE
            val attributes = html.attributes?.associate { it.first.lowercase() to (it.second ?: "").lowercase() } ?: emptyMap()
            val type = attributes["type"] ?: "text"
            val autocomplete = attributes["autocomplete"] ?: ""
            return when {
                type == "password" -> Kind.PASSWORD
                type == "email" || autocomplete.contains("username") || autocomplete.contains("email") -> Kind.USERNAME
                type == "hidden" || type == "submit" || type == "button" || type == "checkbox" || type == "radio" -> Kind.NONE
                else -> byWords(listOf(attributes["name"], attributes["id"], node.hint).joinToString(" ").lowercase()) ?: Kind.TEXT
            }
        }
        val type = node.inputType
        val variation = type and InputType.TYPE_MASK_VARIATION
        when (type and InputType.TYPE_MASK_CLASS) {
            InputType.TYPE_CLASS_TEXT -> {
                if (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) return Kind.PASSWORD
                if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return Kind.USERNAME
            }
            InputType.TYPE_CLASS_NUMBER -> if (variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Kind.PASSWORD
            else -> if (type != 0) return Kind.NONE
        }
        if (node.className?.contains("EditText") != true && type == 0) return Kind.NONE
        return byWords(listOf(node.idEntry, node.hint).joinToString(" ").lowercase()) ?: Kind.TEXT
    }

    private fun passwordField(node: AssistStructure.ViewNode, labelBefore: String?): PasswordField {
        val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
        // As written: their case splits words ("newPassword").
        val raw = node.htmlInfo?.attributes?.associate { it.first.lowercase() to (it.second ?: "") } ?: emptyMap()
        val attributes = raw.mapValues { it.value.lowercase() }
        val autocomplete = attributes["autocomplete"] ?: ""
        val words = words(listOfNotNull(node.idEntry, node.hint?.toString(), raw["name"], raw["id"], raw["placeholder"], labelBefore, node.contentDescription?.toString()))
        val new = when {
            hints.any { it.contains("newpassword") || it.contains("new-password") } || autocomplete.contains("new-password") -> true
            autocomplete.contains("current-password") -> false
            words.any { word -> currentWords.any { matches(word, it) } } -> false
            words.any { word -> newWords.any { matches(word, it) } } -> true
            else -> null
        }
        val maxLength = maxOf(node.maxTextLength, attributes["maxlength"]?.toIntOrNull() ?: 0)
        val digits = node.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_NUMBER ||
            attributes["inputmode"] == "numeric" || attributes["pattern"].let { it == "[0-9]*" || it == "\\d*" }
        return PasswordField(new, maxLength, digits)
    }

    /** The words of `texts`, lower case, camelCase and snake_case split ("confirmPassword": confirm, password). */
    private fun words(texts: List<String>): List<String> =
        texts.flatMap { text ->
            text.replace(Regex("([a-z])([A-Z])"), "$1 $2").lowercase().split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotEmpty() }
        }

    private fun matches(word: String, known: String): Boolean = word == known || (known.length >= 5 && word.startsWith(known))

    private fun byWords(text: String): Kind? = when {
        passwordWords.any { text.contains(it) } -> Kind.PASSWORD
        usernameWords.any { text.contains(it) } -> Kind.USERNAME
        else -> null
    }
}
