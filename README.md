# Is it real? / ¿Es real?

A free, private checker for scams, phishing and AI-made images, in English and Spanish.

**Use it:** https://cambodianfish.github.io/isitreal/

Paste a text message, email or link, or drop in a photo. It shows:

- **Red flags** in the message: pressure to act fast, payment by gift card / crypto / wire,
  requests for codes or passwords, fake delivery or toll notices, government impersonation,
  threats, prizes, too-good jobs, "Hi Mum, new number", fake tech support, remote-access apps,
  romance and investment patterns
- **Where every link really goes**, with look-alike spellings (paypa1, netfiix, Cyrillic
  letters), brand names on the wrong domain, shorteners, bare IP addresses, `@` tricks and
  risky domain endings
- **What's inside an image file**: AI labels (IPTC `trainedAlgorithmicMedia`), AI-generator
  names and settings, Content Credentials (C2PA), camera details and editing apps
- **What to do next**, what to do if you already paid, and where to report (US, UK, Canada, Australia)

All checks run in the browser (`analyzer.js`, `app.js`); nothing is sent anywhere. When hosted as a
Claude artifact, an optional "second opinion" button sends the content to Claude, only when
the person clicks it.

## Browser extension (Chrome, Vivaldi, Edge, Brave)

The `extension/` folder:

- **Warns before you open a dangerous link** on any website: look-alike spellings, fake brand
  names, bare IP addresses and `@` tricks. Ordinary links are left alone.
- **Right-click** any link or selected text → *Check with Is it real?*
- Toolbar button opens the full checker.
- Everything runs in the browser; the extension makes no network requests.

Install from source: open `chrome://extensions` (or `vivaldi://extensions`), turn on
**Developer mode**, click **Load unpacked** and choose the `extension` folder.
After changing shared files, run `./build-extension.sh` to copy them in and make a zip.

## Languages

English and Spanish (interface, explanations and scam patterns). To add a language, add a
block to `i18n.js` and patterns to `RULES_ES`-style tables in `analyzer.js`.

## Limits

It can't see who really sent a message, and no tool can reliably spot an AI image by looking
at it. Missing labels prove nothing (most apps strip them). A low score is not proof of safety.

## Test

```bash
node test/test.js     # scam and normal messages, links, and sample images
```

Test images in `test/` are generated solid-colour files with crafted metadata.

## License

MIT. See `LICENSE`.
