package app.localpass

import android.text.InputType
import android.view.View

/**
 * One node of the system's view of a screen, copied out of `AssistStructure.ViewNode` by
 * [AutofillParser] so that [LoginForms] can be tested on the JVM without Android. [I] is the
 * field id type (`AutofillId` on a device, anything with `equals` in tests).
 */
internal class FormNode<I>(
    val id: I? = null,
    val webDomain: String? = null,
    /** Reported from API 28; null before that or when the browser gives none. */
    val webScheme: String? = null,
    /** `autofillType == View.AUTOFILL_TYPE_TEXT`. */
    val isText: Boolean = false,
    val visible: Boolean = true,
    val focused: Boolean = false,
    val hints: List<String> = emptyList(),
    val htmlTag: String? = null,
    val attributes: List<Pair<String, String?>> = emptyList(),
    val inputType: Int = 0,
    val className: String? = null,
    /** The field's text value, if any; only [LoginForms.typed] reads it. */
    val value: CharSequence? = null,
    val children: List<FormNode<I>> = emptyList(),
)

/** A login form: the site it belongs to and its two fields' ids. */
internal class LoginForm<I>(val origin: String, val username: I?, val password: I?)

/**
 * Which fields of a screen make up the login form, and for which website (finding M-3).
 *
 * **Documents.** Every node belongs to the document of its nearest ancestor (or itself) with a
 * non-blank `webDomain`. A node whose domain (or scheme, when both are reported) differs from the
 * document it sits in starts a new document; a node repeating its document's domain stays in it
 * (browsers may set the domain on many nodes of one page). A document inside another one is a
 * frame of another site; a document with no domain-bearing ancestor is the page's top document.
 * Fields with no domain-bearing ancestor (a browser's own address bar, native screens) have no
 * document.
 *
 * **The rule.** The fields are grouped by document. The form's group is
 * 1. the group of the focused field, when a login-like field is focused (focused fields in two
 *    groups, or a focused field without a document: refused);
 * 2. otherwise the one group that holds a password field (none: no form; two or more, counting
 *    password fields without a document as one more group: refused).
 *
 * The group is refused when it has no document or is a frame of another site, so a frame's
 * fields are never filled or saved under the top site's login, and the top site's login never
 * goes into another site's frame. The username and password are then picked from that group only.
 */
internal object LoginForms {
    enum class Kind { PASSWORD, USERNAME, TEXT }

    class Field<I>(val id: I, val kind: Kind, val focused: Boolean, val value: CharSequence?, val doc: Doc?)

    /** A browser document: one domain, the scheme it reports, and whether it sits in another one. */
    class Doc(val key: Int, val domain: String, var scheme: String?, val frame: Boolean) {
        val origin: String get() = "${scheme ?: "https"}://$domain"
    }

    sealed class Selection<out I> {
        /** No login form on this screen. */
        object None : Selection<Nothing>()

        /** A form whose fields or website are not unambiguous; nothing may be filled or saved. */
        object Refused : Selection<Nothing>()

        class Found<I>(val doc: Doc, val username: Field<I>?, val password: Field<I>?) : Selection<I>()
    }

    /** The login form of a screen (window roots in order), or null when there is none or it is refused. */
    fun <I> parse(roots: List<FormNode<I>>): LoginForm<I>? {
        val found = select(roots, visibleOnly = true) as? Selection.Found<I> ?: return null
        return LoginForm(found.doc.origin, found.username?.id, found.password?.id)
    }

    /** What was typed into a login form: (origin, username, password), or null. */
    class Typed(val origin: String, val username: String, val password: CharSequence)

    /**
     * The username and password typed into the login form of a saved screen, by the same rule as
     * [parse]. Null when there is no complete form, either value is empty, or the form is refused.
     */
    fun <I> typed(roots: List<FormNode<I>>): Typed? {
        // By the time the system saves, the page may already have hidden its form again, so a
        // field that is no longer visible still counts when no visible password field is left.
        val visible = select(roots, visibleOnly = true)
        if (visible is Selection.Refused) return null
        val found = (visible as? Selection.Found<I>)?.takeIf { it.password != null }
            ?: select(roots, visibleOnly = false) as? Selection.Found<I>
            ?: return null
        val user = found.username?.value?.toString()?.trim()
        val password = found.password?.value
        if (user.isNullOrEmpty() || password.isNullOrEmpty()) return null
        return Typed(found.doc.origin, user, password)
    }

    /**
     * The form the authentication screen may work on: the one re-derived from the screen the
     * system attached ([derived]), and only when the service's extras say exactly the same. The
     * extras are never used on their own.
     */
    fun <I> confirm(derived: LoginForm<I>?, origin: String?, username: I?, password: I?): LoginForm<I>? {
        if (derived == null || origin == null) return null
        if (derived.origin != origin || derived.username != username || derived.password != password) return null
        return derived
    }

    fun <I> select(roots: List<FormNode<I>>, visibleOnly: Boolean): Selection<I> {
        val fields = collect(roots, visibleOnly)
        val focused = fields.filter { it.focused }
        val group: Doc? = if (focused.isNotEmpty()) {
            val docs = focused.map { it.doc }.distinct()
            if (docs.size != 1) return Selection.Refused
            docs.single() ?: return Selection.Refused
        } else {
            val passwordDocs = fields.filter { it.kind == Kind.PASSWORD }.map { it.doc }.distinct()
            when (passwordDocs.size) {
                0 -> return Selection.None
                1 -> passwordDocs.single() ?: return Selection.Refused
                else -> return Selection.Refused
            }
        }
        if (group == null || group.frame) return Selection.Refused
        val pick = pick(fields.filter { it.doc === group })
        if (pick.first == null && pick.second == null) return Selection.None
        return Selection.Found(group, pick.first, pick.second)
    }

    private fun <I> collect(roots: List<FormNode<I>>, visibleOnly: Boolean): List<Field<I>> {
        val fields = mutableListOf<Field<I>>()
        var next = 0

        fun visit(node: FormNode<I>, inherited: Doc?) {
            val domain = node.webDomain?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            val scheme = node.webScheme?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            val doc = when {
                domain == null -> inherited
                inherited != null && inherited.domain == domain &&
                    (scheme == null || inherited.scheme == null || inherited.scheme == scheme) -> {
                    if (inherited.scheme == null) inherited.scheme = scheme
                    inherited
                }
                else -> Doc(next++, domain, scheme, frame = inherited != null)
            }
            val id = node.id
            if (id != null && node.isText && (!visibleOnly || node.visible)) {
                classify(node)?.let { fields.add(Field(id, it, node.focused, node.value, doc)) }
            }
            for (child in node.children) visit(child, doc)
        }
        for (root in roots) visit(root, null)
        return fields
    }

    /** The two fields of a login form within one group: (username, password). */
    private fun <I> pick(fields: List<Field<I>>): Pair<Field<I>?, Field<I>?> {
        // The field the user is in, or else the first password field, anchors the form.
        val password = fields.firstOrNull { it.kind == Kind.PASSWORD && it.focused } ?: fields.firstOrNull { it.kind == Kind.PASSWORD }
        val before = if (password != null) fields.subList(0, fields.indexOf(password)) else fields
        val username = before.lastOrNull { it.kind == Kind.USERNAME } ?: before.lastOrNull { it.kind == Kind.TEXT && password != null }
            ?: fields.firstOrNull { it.kind == Kind.USERNAME && it.focused }
        return Pair(username, password)
    }

    private fun attribute(node: FormNode<*>, name: String): String? =
        node.attributes.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second?.lowercase()

    fun classify(node: FormNode<*>): Kind? {
        val hints = node.hints.map { it.lowercase() }
        val type = attribute(node, "type")
        val autocomplete = attribute(node, "autocomplete").orEmpty()
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        val isTextClass = node.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT
        val password = View.AUTOFILL_HINT_PASSWORD in hints || type == "password" ||
            "current-password" in autocomplete || "new-password" in autocomplete ||
            (isTextClass && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD))
        if (password) return Kind.PASSWORD
        if (View.AUTOFILL_HINT_USERNAME in hints || View.AUTOFILL_HINT_EMAIL_ADDRESS in hints ||
            "username" in autocomplete || "email" in autocomplete
        ) {
            return Kind.USERNAME
        }
        // Plain text-like inputs; checkboxes, buttons and search boxes are not login fields.
        val textLike = type == null || type in setOf("text", "email", "tel", "")
        val isInput = node.htmlTag?.equals("input", ignoreCase = true) ?: (node.className?.contains("EditText") == true)
        return if (isInput && textLike && "search" !in autocomplete) Kind.TEXT else null
    }
}
