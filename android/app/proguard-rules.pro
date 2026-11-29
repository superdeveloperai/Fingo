# Keep app classes (BLE/GATT callbacks, Keystore, JSON codec); shrink libraries only.
-keep class com.macbiounlock.passkey.** { *; }
-dontwarn org.json.**
