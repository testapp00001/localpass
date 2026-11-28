package app.localpass

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * No app data may leave the phone through Android's backup (I-2): neither cloud backup nor
 * device-to-device transfer, on any Android version.
 */
class BackupRulesTest {
    private val androidNs = "http://schemas.android.com/apk/res/android"

    private fun parse(path: String): Element =
        DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(File(path)).documentElement

    private fun Element.children(): List<Element> =
        (0 until childNodes.length).map { childNodes.item(it) }.filterIsInstance<Element>()

    /** Every domain Android's rules know: credential-encrypted and device-encrypted storage, and external files. */
    private val allDomains = setOf(
        "root", "file", "database", "sharedpref", "external",
        "device_root", "device_file", "device_database", "device_sharedpref",
    )

    @Test
    fun theManifestTurnsBackupOffAndNamesTheRules() {
        val app = parse("src/main/AndroidManifest.xml").children().single { it.tagName == "application" }
        assertEquals("false", app.getAttributeNS(androidNs, "allowBackup"))
        assertEquals("false", app.getAttributeNS(androidNs, "fullBackupContent"))
        assertEquals("@xml/data_extraction_rules", app.getAttributeNS(androidNs, "dataExtractionRules"))
        assertTrue("no backup agent", app.getAttributeNS(androidNs, "backupAgent").isEmpty())
    }

    @Test
    fun cloudBackupAndDeviceTransferExcludeEveryDomain() {
        val rules = parse("src/main/res/xml/data_extraction_rules.xml")
        assertEquals("data-extraction-rules", rules.tagName)
        val sections = rules.children()
        assertEquals(listOf("cloud-backup", "device-transfer"), sections.map { it.tagName })
        for (section in sections) {
            val entries = section.children()
            assertTrue("${section.tagName}: only excludes", entries.all { it.tagName == "exclude" })
            assertTrue("${section.tagName}: whole domains", entries.all { it.getAttribute("path") == "." })
            assertEquals(section.tagName, allDomains, entries.map { it.getAttribute("domain") }.toSet())
            assertEquals("${section.tagName}: no repeats", allDomains.size, entries.size)
            assertTrue("${section.tagName}: no conditions", section.attributes.length == 0)
        }
    }
}
