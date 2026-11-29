# Troubleshooting

**"Fingo can't be opened because Apple cannot check it"** - this is expected for an ad-hoc signed app. Use *System Settings → Privacy & Security → Open Anyway*, or `xattr -dr com.apple.quarantine /Applications/Fingo.app`.

**The setup window won't move past Accessibility.** Open *System Settings → Privacy & Security → Accessibility*, select any old *Fingo* entry, click **–**, then use the app's **Open Accessibility Settings** button and switch Fingo on. This is needed after upgrading to a differently signed build.

**Phone can't find the Mac.** Is Fingo running (fingerprint icon in the menu bar) and Bluetooth on? On Android 12+ allow *Nearby devices*; on Android 11 and older allow *Location* (the OS requires it for Bluetooth scanning) and switch Location on. Move the phone close to the Mac.

**Pairing: "wrong code".** Codes last 3 minutes and are single-use. Click **Pair a phone** again for a fresh one. After repeated wrong codes pairing pauses for a minute.

**"Keychain error -25293 / -25244".** The Keychain items were created by an older copy of Fingo that macOS now treats as a different app. Unpair in the app, then pair again; if it persists, delete the items named `com.macbiounlock.agent` in *Keychain Access* and set Fingo up again.

**"Pair again to turn on encryption".** This phone was paired with an older version that had no encryption key. Phone: Settings → Pair again; Mac: menu bar → Pair a phone.

**Unlock says "Already unlocked".** The Mac wasn't locked, so Fingo (deliberately) typed nothing.

**Unlock says "Move closer" / "too far".** Choose a larger distance in Settings (*Nearby* → *In the room*).

**Nothing happens on the lock screen.** Check: *Unlock with my phone* is on, a password is saved, Accessibility is allowed, the display is awake. Fingo cannot unlock a Mac that is asleep or showing the login window after a restart (macOS requires your password once after boot).

**The phone shows a plain drawing instead of my Mac.** The picture is sent once after a successful pairing or unlock; unlock once and wait a few seconds.

**Reset everything.** Mac: Settings → Unpair, Forget password, quit, delete the app and `~/Library/Logs/MacBioUnlock`. Android: Forget this Mac, uninstall.

Still stuck? Open an issue with your macOS and Android versions, plus the last lines of `~/Library/Logs/MacBioUnlock/mac-agent.log` (it contains no secrets, but look it over first).
