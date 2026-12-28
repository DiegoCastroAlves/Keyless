package io.github.diegocastroalves.keyless

import android.content.Context

/**
 * Whether an app is believed when it says which web page it shows. Any app
 * can say any site: only browsers in Google's list are believed
 * (Origins.isBrowser), and what the user said not to be asked again ("Don't
 * ask again for github.com in Some app"), kept with the app's certificate.
 * For the others the form is the app's own; a login of the site it names is
 * filled after asking (AutofillFillActivity).
 */
object WebPages {
    class Allowed(val packageName: String, val domain: String)

    private const val KEY = "filled_pages"

    private fun prefs(context: Context) = context.getSharedPreferences("keyless", Context.MODE_PRIVATE)

    private fun kept(context: Context): Set<String> = prefs(context).getStringSet(KEY, null) ?: emptySet()

    private fun entry(packageName: String, certificate: String, domain: String) = "$packageName|$certificate|${domain.removePrefix("www.")}"

    fun believed(context: Context, packageName: String, domain: String): Boolean {
        if (Origins.isBrowser(context, packageName)) return true
        val kept = kept(context)
        return kept.isNotEmpty() && AppSites.fingerprints(context, packageName).any { entry(packageName, it, domain) in kept }
    }

    fun allow(context: Context, packageName: String, domain: String) {
        // The certificate in use now: the last of those the app had.
        val certificate = AppSites.fingerprints(context, packageName).lastOrNull() ?: return
        prefs(context).edit().putStringSet(KEY, kept(context) + entry(packageName, certificate, domain)).apply()
    }

    fun allowed(context: Context): List<Allowed> =
        kept(context).map { it.split('|') }.filter { it.size == 3 }.map { Allowed(it[0], it[2]) }.sortedWith(compareBy({ it.packageName }, { it.domain }))

    fun forget(context: Context) {
        prefs(context).edit().remove(KEY).apply()
    }
}
