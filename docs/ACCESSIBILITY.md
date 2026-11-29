# Accessibility and compliance notes

## Accessibility

**Mac**
- VoiceOver: decorative images are hidden; status, devices and activity are read as full sentences; the pairing code is spoken digit by digit.
- Keyboard: everything is reachable with Tab; Return confirms, Esc cancels; the password field takes focus when it opens.
- **Reduce Motion** switches off looping symbol animations. **Reduce Transparency** is honoured by the system glass and material fallbacks.
- Text uses Apple's text styles and system colours, so it follows your text-size and contrast settings. Meaning is never conveyed by colour alone.

**Android**
- TalkBack: every control has a label and role; the unlock button announces its state; status text is a polite live region; headings are marked.
- Touch targets are at least 48 dp; text scales with the system font size and the screen scrolls at large sizes.
- The pulse animation stops when "Remove animations" is on. Accent colours are checked for at least 3:1 contrast against their label colour in an automated test.

Fingo has **not** undergone a formal WCAG audit. Reports of barriers are welcome as issues.

## Regulated environments (HIPAA and similar)

Fingo does not store, process or transmit health or other personal data, has no accounts or network access, and so is not itself a "system containing PHI". Software cannot be "compliant" on its own; compliance depends on how an organisation configures and governs its use.

The features that can support an organisation's technical safeguards (45 CFR 164.312) are: unique per-device keys and revocation (access control), fingerprint verification (person authentication), a tamper-evident local audit log (audit controls), signed single-use challenges (integrity), and no data leaving the two devices (transmission). **Automatic logoff** is provided by macOS, not by Fingo — keep screen lock and *require password after sleep* enabled, keep FileVault on, and have your compliance officer review the deployment.
