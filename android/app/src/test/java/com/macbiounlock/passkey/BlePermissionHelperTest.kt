package com.macbiounlock.passkey

import android.Manifest
import android.os.Build
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BlePermissionHelperTest {
    @Test
    fun android9RequiresFineLocationAndAllowsInstallTimeConnect() {
        val perms = BlePermissionHelper.requiredPermissions(Build.VERSION_CODES.P)
        assertArrayEquals(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION), perms)

        assertFalse(BlePermissionHelper.hasScanPermission(Build.VERSION_CODES.P) { false })
        assertTrue(
            BlePermissionHelper.hasScanPermission(Build.VERSION_CODES.P) {
                it == Manifest.permission.ACCESS_FINE_LOCATION
            }
        )
        assertTrue(BlePermissionHelper.hasConnectPermission(Build.VERSION_CODES.P) { false })
    }

    @Test
    fun android12PlusRequiresScanAndConnectPermissions() {
        val perms = BlePermissionHelper.requiredPermissions(Build.VERSION_CODES.S)
        assertArrayEquals(
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT),
            perms
        )

        assertFalse(
            BlePermissionHelper.hasScanPermission(Build.VERSION_CODES.S) {
                it == Manifest.permission.ACCESS_FINE_LOCATION
            }
        )
        assertTrue(
            BlePermissionHelper.hasScanPermission(Build.VERSION_CODES.S) {
                it == Manifest.permission.BLUETOOTH_SCAN
            }
        )
        assertFalse(
            BlePermissionHelper.hasConnectPermission(Build.VERSION_CODES.S) {
                it == Manifest.permission.BLUETOOTH_SCAN
            }
        )
        assertTrue(
            BlePermissionHelper.hasConnectPermission(Build.VERSION_CODES.S) {
                it == Manifest.permission.BLUETOOTH_CONNECT
            }
        )
    }

    @Test
    fun emptyGrantMapDoesNotCountAsGrantedWhenPermissionsMissing() {
        val granted = BlePermissionHelper.evaluateGrantResult(
            grants = emptyMap(),
            sdkInt = Build.VERSION_CODES.S,
            checkPermission = { false }
        )
        assertFalse(granted)

        val partial = BlePermissionHelper.evaluateGrantResult(
            grants = mapOf(
                Manifest.permission.BLUETOOTH_SCAN to true,
                Manifest.permission.BLUETOOTH_CONNECT to false
            ),
            sdkInt = Build.VERSION_CODES.S,
            checkPermission = { false }
        )
        assertFalse(partial)

        val full = BlePermissionHelper.evaluateGrantResult(
            grants = mapOf(
                Manifest.permission.BLUETOOTH_SCAN to true,
                Manifest.permission.BLUETOOTH_CONNECT to true
            ),
            sdkInt = Build.VERSION_CODES.S,
            checkPermission = { false }
        )
        assertTrue(full)
    }
}
