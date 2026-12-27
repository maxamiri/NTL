// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import org.xml.sax.InputSource
import java.io.File
import java.io.StringReader
import javax.xml.parsers.DocumentBuilderFactory

/**
 * the
 * two manifests on the JVM — `allowBackup="false"` with the extraction rules, the permissions each
 * role uses and only those (the legacy ones with `maxSdkVersion="30"`, `neverForLocation` on the
 * battery's `BLUETOOTH_SCAN`, no `BLUETOOTH_ADVERTISE` in the battery app, no `BLUETOOTH_SCAN` in
 * the wired app), and the foreground service types.
 */
class ManifestTest {
    private val android = "http://schemas.android.com/apk/res/android"

    private val root: File = repoRoot()

    private val batteryManifest: Element = document(File(root, "BatteryApp/src/main/AndroidManifest.xml")).documentElement

    private val wiredManifest: Element = document(File(root, "WiredApp/src/main/AndroidManifest.xml")).documentElement

    private fun repoRoot(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null && !File(dir, "settings.gradle.kts").exists()) {
            dir = dir.parentFile
        }
        return dir ?: error("no settings.gradle.kts above ${System.getProperty("user.dir")}")
    }

    private fun document(file: File): org.w3c.dom.Document {
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = true
        return factory.newDocumentBuilder().parse(InputSource(StringReader(file.readText())))
    }

    private fun permissions(manifest: Element): Map<String, Element> {
        val out = LinkedHashMap<String, Element>()
        val nodes = manifest.getElementsByTagName("uses-permission")
        for (index in 0 until nodes.length) {
            val element = nodes.item(index) as Element
            out[element.getAttributeNS(android, "name")] = element
        }
        return out
    }

    private fun application(manifest: Element): Element = manifest.getElementsByTagName("application").item(0) as Element

    private fun service(manifest: Element): Element = manifest.getElementsByTagName("service").item(0) as Element

    @Test
    fun bothAppsHaveBackupOffAndTheExtractionRulesThatExcludeEverything() {
        for (manifest in listOf(batteryManifest, wiredManifest)) {
            val app = application(manifest)
            assertEquals("false", app.getAttributeNS(android, "allowBackup"))
            assertEquals("@xml/data_extraction_rules", app.getAttributeNS(android, "dataExtractionRules"))
            assertEquals("@xml/backup_rules", app.getAttributeNS(android, "fullBackupContent"))
        }
    }

    @Test
    fun everyBackupRuleFileExcludesEveryDomain() {
        val domains =
            listOf(
                "root",
                "file",
                "database",
                "sharedpref",
                "external",
                "device_root",
                "device_file",
                "device_database",
                "device_sharedpref",
            )
        for (app in listOf("BatteryApp", "WiredApp")) {
            val full = File(root, "$app/src/main/res/xml/backup_rules.xml").readText()
            val extraction = File(root, "$app/src/main/res/xml/data_extraction_rules.xml").readText()
            assertTrue("$app backup_rules.xml is a full-backup-content file", full.contains("<full-backup-content>"))
            assertTrue("$app data_extraction_rules.xml has the API 31+ rules", extraction.contains("<data-extraction-rules>"))
            for (domain in domains) {
                val exclude = "<exclude domain=\"$domain\" path=\".\" />"
                assertTrue("$app backup_rules.xml excludes $domain", full.contains(exclude))
                assertEquals(
                    "$app data_extraction_rules.xml excludes $domain twice",
                    2,
                    extraction.split(exclude).size - 1,
                )
            }
            // The comment that says why: nothing of an exchange is stored, the provisioning record is sealed.
            assertTrue(full.contains("SEC-13"))
            assertTrue(extraction.contains("SEC-13"))
            assertTrue(full.contains("Keystore"))
        }
    }

    @Test
    fun theBatteryManifestDeclaresOnlyItsPermissions() {
        val permissions = permissions(batteryManifest)
        assertNull("the battery role never advertises", permissions["android.permission.BLUETOOTH_ADVERTISE"])
        assertEquals("30", permissions["android.permission.BLUETOOTH"]?.getAttributeNS(android, "maxSdkVersion"))
        assertEquals("30", permissions["android.permission.BLUETOOTH_ADMIN"]?.getAttributeNS(android, "maxSdkVersion"))
        assertEquals("30", permissions["android.permission.ACCESS_FINE_LOCATION"]?.getAttributeNS(android, "maxSdkVersion"))
        assertEquals("30", permissions["android.permission.ACCESS_COARSE_LOCATION"]?.getAttributeNS(android, "maxSdkVersion"))
        val scan = permissions["android.permission.BLUETOOTH_SCAN"]
        assertNotNull(scan)
        assertEquals("neverForLocation", scan?.getAttributeNS(android, "usesPermissionFlags"))
        assertTrue(permissions.containsKey("android.permission.BLUETOOTH_CONNECT"))
        assertTrue(permissions.containsKey("android.permission.POST_NOTIFICATIONS"))
        assertTrue(permissions.containsKey("android.permission.FOREGROUND_SERVICE"))
        assertTrue(permissions.containsKey("android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE"))
        assertFalse(permissions.containsKey("android.permission.FOREGROUND_SERVICE_LOCATION"))
        assertEquals("connectedDevice", service(batteryManifest).getAttributeNS(android, "foregroundServiceType"))
    }

    @Test
    fun theWiredManifestDeclaresOnlyItsPermissions() {
        val permissions = permissions(wiredManifest)
        assertNull("the wired role never scans", permissions["android.permission.BLUETOOTH_SCAN"])
        assertEquals("30", permissions["android.permission.BLUETOOTH"]?.getAttributeNS(android, "maxSdkVersion"))
        assertEquals("30", permissions["android.permission.BLUETOOTH_ADMIN"]?.getAttributeNS(android, "maxSdkVersion"))
        assertEquals("", permissions["android.permission.ACCESS_FINE_LOCATION"]?.getAttributeNS(android, "maxSdkVersion") ?: "")
        assertTrue(permissions.containsKey("android.permission.BLUETOOTH_ADVERTISE"))
        assertTrue(permissions.containsKey("android.permission.BLUETOOTH_CONNECT"))
        assertTrue(permissions.containsKey("android.permission.POST_NOTIFICATIONS"))
        assertTrue(permissions.containsKey("android.permission.FOREGROUND_SERVICE_LOCATION"))
        assertTrue(permissions.containsKey("android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE"))
        assertEquals("location|connectedDevice", service(wiredManifest).getAttributeNS(android, "foregroundServiceType"))
    }
}
