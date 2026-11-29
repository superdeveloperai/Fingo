package com.macbiounlock.passkey

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

object BlePermissionHelper {
    fun requiredPermissions(sdkInt: Int = Build.VERSION.SDK_INT): Array<String> {
        return if (sdkInt >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    fun hasScanPermission(
        sdkInt: Int = Build.VERSION.SDK_INT,
        checkPermission: (String) -> Boolean
    ): Boolean {
        return if (sdkInt >= Build.VERSION_CODES.S) {
            checkPermission(Manifest.permission.BLUETOOTH_SCAN)
        } else {
            checkPermission(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    fun hasConnectPermission(
        sdkInt: Int = Build.VERSION_CODES.S,
        checkPermission: (String) -> Boolean
    ): Boolean {
        return if (sdkInt >= Build.VERSION_CODES.S) {
            checkPermission(Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            // On Android 9-11 (API <= 30), BLUETOOTH is an install-time normal permission.
            true
        }
    }

    fun hasAllRequiredPermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
        checkPermission: (String) -> Boolean
    ): Boolean {
        return requiredPermissions(sdkInt).all(checkPermission)
    }

    fun hasScanPermission(context: Context, sdkInt: Int = Build.VERSION.SDK_INT): Boolean {
        return hasScanPermission(sdkInt) { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun hasConnectPermission(context: Context, sdkInt: Int = Build.VERSION.SDK_INT): Boolean {
        return hasConnectPermission(sdkInt) { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun hasAllRequiredPermissions(context: Context, sdkInt: Int = Build.VERSION.SDK_INT): Boolean {
        return hasAllRequiredPermissions(sdkInt) { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun evaluateGrantResult(
        grants: Map<String, Boolean>,
        sdkInt: Int = Build.VERSION.SDK_INT,
        checkPermission: (String) -> Boolean
    ): Boolean {
        val required = requiredPermissions(sdkInt)
        if (grants.isEmpty()) {
            return hasAllRequiredPermissions(sdkInt, checkPermission)
        }
        return required.all { perm ->
            grants[perm] ?: checkPermission(perm)
        }
    }
}
