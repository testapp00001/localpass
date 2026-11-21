package app.localpass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** Finding M-3: a login form is one browser document's fields, and frames of other sites get nothing. */
class LoginFormsTest {
    private fun doc(domain: String?, vararg children: FormNode<String>, scheme: String? = null) =
        FormNode(webDomain = domain, webScheme = scheme, children = children.toList())

    private fun user(id: String, focused: Boolean = false, value: String? = null) = FormNode(
        id = id, isText = true, focused = focused, htmlTag = "input",
        attributes = listOf("type" to "email", "autocomplete" to "username"), value = value,
    )

    private fun pass(id: String, focused: Boolean = false, value: String? = null, visible: Boolean = true) = FormNode(
        id = id, isText = true, focused = focused, visible = visible, htmlTag = "input",
        attributes = listOf("type" to "password"), value = value,
    )

    private fun parse(vararg windows: FormNode<String>) = LoginForms.parse(windows.toList())

    private fun select(vararg windows: FormNode<String>) = LoginForms.select(windows.toList(), visibleOnly = true)

    @Test
    fun aPlainSameSiteLoginIsFound() {
        val form = parse(doc("example.com", doc(null, user("u"), pass("p"))))
        assertNotNull(form)
        assertEquals("https://example.com", form!!.origin)
        assertEquals("u", form.username)
        assertEquals("p", form.password)
    }

    @Test
    fun theDomainRepeatedOnInnerNodesStaysOneDocument() {
        // Some browsers set the page's domain on many nodes, not only the root.
        val form = parse(doc("example.com", doc("example.com", user("u")), doc("Example.com", pass("p"), scheme = "https")))
        assertEquals("u", form?.username)
        assertEquals("p", form?.password)
        assertEquals("https://example.com", form?.origin)
    }

    @Test
    fun aLoginInsideACrossOriginFrameIsRefused() {
        val screen = doc("example.com", doc("evil.test", user("u"), pass("p")))
        assertSame(LoginForms.Selection.Refused, select(screen))
        assertNull(parse(screen))
    }

    /**
     * The old bug: the domain came from the first node in the tree that had one, so the password
     * field below another domain was reported under the top site. The old code returned
     * `https://example.com` with fields u and p here.
     */
    @Test
    fun aPasswordUnderAnotherDomainIsNeverReportedUnderTheFirstDomain() {
        val screen = doc("example.com", doc(null, FormNode(id = "search", isText = true, htmlTag = "input")), doc("evil.test", user("u"), pass("p")))
        assertNull(parse(screen))

        // Two windows: the first one's domain (another tab's view, say) must not label the second's form.
        val form = parse(doc("example.com"), doc("bank.test", user("u"), pass("p")))
        assertEquals("https://bank.test", form?.origin)
        assertEquals("p", form?.password)
    }

    @Test
    fun theTopSitesUsernameIsNeverPairedWithAFramesPassword() {
        val screen = doc("example.com", user("u"), doc("evil.test", pass("p")))
        // No focus: the only password group is the frame, which is refused.
        assertNull(parse(screen))
        // The user in the top site's username field: that field only, nothing from the frame.
        val focused = parse(doc("example.com", user("u", focused = true), doc("evil.test", pass("p"))))
        assertEquals("https://example.com", focused?.origin)
        assertEquals("u", focused?.username)
        assertNull(focused?.password)
    }

    @Test
    fun twoPasswordGroupsOnDifferentDomainsAreRefused() {
        assertNull(parse(doc("a.test", user("u1"), pass("p1")), doc("b.test", user("u2"), pass("p2"))))
        // A password field with no domain at all also makes it ambiguous.
        assertNull(parse(doc("a.test", user("u1"), pass("p1")), doc(null, pass("p2"))))
    }

    @Test
    fun theFocusedFieldPicksAmongTopLevelGroups() {
        val form = parse(doc("a.test", user("u1"), pass("p1")), doc("b.test", user("u2"), pass("p2", focused = true)))
        assertEquals("https://b.test", form?.origin)
        assertEquals("u2", form?.username)
        assertEquals("p2", form?.password)
    }

    @Test
    fun aFrameOnASiblingSubdomainIsAnotherSite() {
        assertNull(parse(doc("www.example.com", doc("login.example.com", user("u"), pass("p")))))
        assertNull(parse(doc("www.example.com", user("u"), doc("login.example.com", pass("p")))))
    }

    @Test
    fun aFocusedFieldInAFrameRefusesTheWholeScreen() {
        // The top site has its own login, but the user is in the frame: nothing for either.
        val screen = doc("example.com", user("u"), pass("p"), doc("evil.test", pass("fp", focused = true)))
        assertSame(LoginForms.Selection.Refused, select(screen))
        val sameSiteFrame = doc("example.com", doc("example.com", user("u"), pass("p", focused = true)))
        assertEquals("p", parse(sameSiteFrame)?.password)
    }

    @Test
    fun aFormWithNoWebDomainIsRefused() {
        val screen = doc(null, user("u"), pass("p"))
        assertSame(LoginForms.Selection.Refused, select(screen))
        assertNull(parse(doc(null, user("u", focused = true), pass("p"))))
    }

    @Test
    fun aSchemeChangeStartsAnotherDocument() {
        assertEquals("http://localhost", parse(doc("localhost", user("u"), pass("p"), scheme = "http"))?.origin)
        assertNull(parse(doc("example.com", doc("example.com", user("u"), pass("p"), scheme = "http"), scheme = "https")))
    }

    @Test
    fun nothingLoginLikeIsNoForm() {
        assertSame(LoginForms.Selection.None, select(doc("example.com", FormNode(id = "x", isText = true, htmlTag = "div"))))
    }

    @Test
    fun savingUsesTheSameGroups() {
        val ok = LoginForms.typed(listOf(doc("example.com", user("u", value = " me@example.com "), pass("p", value = "pw"))))
        assertEquals("https://example.com", ok?.origin)
        assertEquals("me@example.com", ok?.username)
        assertEquals("pw", ok?.password.toString())

        // The frame's typed values are never saved under the top site.
        assertNull(LoginForms.typed(listOf(doc("example.com", doc("evil.test", user("u", value = "me"), pass("p", value = "pw"))))))
        assertNull(LoginForms.typed(listOf(doc("example.com", user("u", value = "me"), doc("evil.test", pass("p", value = "pw"))))))

        // A form the page hid again still saves, from its own group only.
        val hidden = LoginForms.typed(listOf(doc("example.com", user("u", value = "me"), pass("p", value = "pw", visible = false))))
        assertEquals("pw", hidden?.password.toString())
        val hiddenFrame = listOf(doc("example.com", user("u", value = "me"), doc("evil.test", pass("p", value = "pw", visible = false))))
        assertNull(LoginForms.typed(hiddenFrame))
    }

    @Test
    fun theAuthenticationScreenBelievesOnlyTheStructure() {
        val screen = listOf(doc("example.com", user("u"), pass("p")))
        val derived = LoginForms.parse(screen)
        val ok = LoginForms.confirm(derived, "https://example.com", "u", "p")
        assertSame(derived, ok)
        assertNull("another website", LoginForms.confirm(derived, "https://evil.test", "u", "p"))
        assertNull("no website", LoginForms.confirm(derived, null, "u", "p"))
        assertNull("another password field", LoginForms.confirm(derived, "https://example.com", "u", "other"))
        assertNull("another username field", LoginForms.confirm(derived, "https://example.com", "x", "p"))
        assertNull("a missing field", LoginForms.confirm(derived, "https://example.com", null, "p"))
        assertNull("an extra field", LoginForms.confirm(LoginForms.parse(listOf(doc("example.com", pass("p")))), "https://example.com", "u", "p"))
        // A screen that is refused confirms nothing, whatever the extras say.
        val framed = LoginForms.parse(listOf(doc("example.com", doc("evil.test", user("u"), pass("p")))))
        assertNull(LoginForms.confirm(framed, "https://example.com", "u", "p"))
        assertTrue(LoginForms.confirm(LoginForms.parse(screen), "https://example.com", "u", "p") != null)
    }
}
