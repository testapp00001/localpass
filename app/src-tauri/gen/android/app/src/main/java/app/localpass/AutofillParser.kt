package app.localpass

import android.app.assist.AssistStructure
import android.os.Build
import android.view.View
import android.view.autofill.AutofillId

/**
 * What a login form looks like in the system's view of a page: which site, and which fields.
 * This file only copies the `AssistStructure` into [FormNode]s; the rules (which document a field
 * belongs to, which group is the form, when to refuse) are in [LoginForms], and fill, save and
 * [AutofillActivity] all go through them.
 */
internal object AutofillParser {
    class Form(val origin: String, val username: AutofillId?, val password: AutofillId?) {
        val ids: Array<AutofillId> get() = listOfNotNull(username, password).toTypedArray()

        /**
         * Only a form with both a username and a password field is offered for saving: a lone
         * password field is a later step of a login, or a search box mistaken for one.
         */
        val savable: Boolean get() = username != null && password != null
    }

    /**
     * What the user typed into a login form, read from the structure the system hands to
     * `onSaveRequest`. Not a data class on purpose: nothing should be able to print the password.
     */
    class Typed(val origin: String, val username: String, val password: CharArray)

    /**
     * Finds the login form in a screen, or null when there is none, the page's website is not
     * known (native apps report no website, so LocalPass has nothing to match them against), or
     * the form is refused by [LoginForms].
     */
    fun parse(structure: AssistStructure): Form? = LoginForms.parse(roots(structure))?.let(::form)

    /**
     * The form an authentication intent may work on: re-derived from the structure the system
     * added to it, and only when the extras the service put in say exactly the same.
     */
    fun confirm(structure: AssistStructure, origin: String?, username: AutofillId?, password: AutofillId?): Form? =
        LoginForms.confirm(LoginForms.parse(roots(structure)), origin, username, password)?.let(::form)

    /**
     * The username and password typed into the login form of a saved screen, by the same rule as
     * [parse]. Null when there is no complete form, either value is empty, or the form is refused.
     */
    fun typed(structure: AssistStructure): Typed? {
        val typed = LoginForms.typed(roots(structure)) ?: return null
        val password = typed.password
        return Typed(typed.origin, typed.username, CharArray(password.length) { password[it] })
    }

    private fun form(login: LoginForm<AutofillId>) = Form(login.origin, login.username, login.password)

    private fun roots(structure: AssistStructure): List<FormNode<AutofillId>> =
        (0 until structure.windowNodeCount).map { node(structure.getWindowNodeAt(it).rootViewNode) }

    private fun node(node: AssistStructure.ViewNode): FormNode<AutofillId> = FormNode(
        id = node.autofillId,
        webDomain = node.webDomain,
        webScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null,
        isText = node.autofillType == View.AUTOFILL_TYPE_TEXT,
        visible = node.visibility == View.VISIBLE,
        focused = node.isFocused,
        hints = node.autofillHints.orEmpty().toList(),
        htmlTag = node.htmlInfo?.tag,
        attributes = node.htmlInfo?.attributes.orEmpty().map { Pair(it.first, it.second) },
        inputType = node.inputType,
        className = node.className,
        value = node.autofillValue?.takeIf { it.isText }?.textValue,
        children = (0 until node.childCount).map { node(node.getChildAt(it)) },
    )
}
