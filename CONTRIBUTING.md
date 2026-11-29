# Contributing

Thanks for helping! A few ground rules keep a security tool trustworthy.

## Ways to help
- Report bugs and rough edges (issues), especially accessibility barriers.
- Improve docs and translations.
- Review the protocol and code — fresh eyes on `macos/Sources/MacBioAgentCore` and `android/.../BleUnlockClient.kt` are the most valuable contribution.

## Security issues
**Do not** file them publicly — follow [SECURITY.md](SECURITY.md).

## Development setup
See [docs/BUILDING.md](docs/BUILDING.md). Before opening a pull request:

```bash
cd macos && swift test
cd ../android && ./gradlew testDebugUnitTest
```

If you change UI, run `./gradlew connectedDebugAndroidTest` on an **emulator** (it clears app data) and attach screenshots.

## Pull request checklist
- Small and focused; explain *why*.
- Tests for new logic. Security-relevant changes (pairing, signing, rate limits, Keychain, unlock) need a **negative test** that fails if the protection is removed.
- No new third-party dependencies in the Mac app. Android dependencies must be justified.
- Never commit keys, keystores, passwords, personal paths or logs. `git status` must not show `signing/`.
- No analytics, telemetry or network access. Ever.
- Keep strings plain-language and accessible (labels, roles, contrast, Reduce Motion).

## Style
Swift: standard Swift API guidelines, `final` classes, no force unwraps in production paths. Kotlin: official Kotlin style, Compose state hoisted where practical.

By contributing you agree your work is released under the [MIT License](LICENSE).
