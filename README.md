<p align="center"><img src="docs/kirpi.png" alt="Kirpi" width="160"></p>

<h1 align="center">Kirpi — Safe Browsing</h1>

<p align="center">
  An open-source <b>Chrome / Edge security extension</b> that blocks malicious sites, forced redirects, hidden downloads, crypto-miners and <b>fake government, bank and courier pages</b>.
</p>

<p align="center">
  <a href="https://github.com/metehandghn/kirpi-guvenli-tarama/releases/latest"><img src="https://img.shields.io/github/v/release/metehandghn/kirpi-guvenli-tarama?label=release&style=flat-square" alt="Release"></a>
  <a href="https://github.com/metehandghn/kirpi-guvenli-tarama/releases"><img src="https://img.shields.io/github/downloads/metehandghn/kirpi-guvenli-tarama/total?style=flat-square&color=2ea44f" alt="Downloads"></a>
  <img src="https://img.shields.io/badge/Manifest-V3-4285F4?style=flat-square&logo=googlechrome&logoColor=white" alt="Manifest V3">
  <img src="https://img.shields.io/badge/Chrome%20%7C%20Edge-supported-0078D7?style=flat-square" alt="Chrome | Edge">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/metehandghn/kirpi-guvenli-tarama?style=flat-square" alt="License"></a>
</p>

<p align="center">
  <a href="https://github.com/metehandghn/kirpi-guvenli-tarama/releases/latest"><img src="https://img.shields.io/badge/DOWNLOAD-Chrome%20%2F%20Edge-1f6feb?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Download"></a>
</p>

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/LANGUAGE-ENGLISH-0078D7?style=flat-square" alt="English"></a>
  <a href="README.tr.md"><img src="https://img.shields.io/badge/D%C4%B0L-T%C3%9CRK%C3%87E-E30A17?style=flat-square" alt="Türkçe"></a>
</p>

---

Kirpi was built for users in Türkiye, but its core protections work anywhere. What sets it apart is local data: it uses the official malicious-address list of Türkiye's national cyber security authority (USOM) together with well-known international blocklists, and it recognises scam patterns that target Turkish users.

<table>
  <tr>
    <td align="center" width="38%"><img src="docs/panel.png" alt="Kirpi panel: protection toggles, blocked threats and source status" width="260"></td>
    <td align="center"><img src="docs/uyari.png" alt="Warning screen shown for a fake e-Devlet page" width="460"></td>
  </tr>
  <tr>
    <td align="center"><sub>Panel</sub></td>
    <td align="center"><sub>Fake page warning</sub></td>
  </tr>
</table>

## Features

| Protection | What it does |
|---|---|
| **Malicious site blocking** | Checks every address against ~1.3 million known malicious domains and shows a warning page instead. Subdomains are covered (`x.bad.com` → `bad.com`). |
| **Fake page detection** | Catches imitations of 51 brands (e-Devlet, tax office, social security, 25 banks and payment services, couriers, telecoms, e-commerce): pages that ask for ID, password or card details while not on the official address. Works on brand-new sites that are on no list yet. |
| **Scam patterns** | Warns when common scam scenarios ("tax refund", "toll violation", "parcel could not be delivered", "customs fee", "you won") appear next to a card or password field. |
| **Redirect protection** | Stops a page from silently sending you to a **malicious** address (JavaScript or `meta refresh`). |
| **Download protection** | Cancels downloads from malicious sites. For executables (`.exe`, `.msi`, `.apk`) from other sites it pauses and asks **Continue / Cancel**. Normal files are untouched. |
| **Miner blocking** | Removes known in-browser crypto-mining scripts. |
| **Hidden frame cleanup** | Removes invisible iframes pointing to malicious addresses, while leaving legitimate ones (Google sign-in, captcha, payment) alone. |
| **Pop-up blocking** | Blocks windows opened without a click (pop-unders); login and payment windows opened right after a click still work. |
| **Trusted sites** | "Continue anyway" allows a site until the browser closes, "Always trust this site" adds it to a permanent allowlist you can edit from the panel. |

## Installation

Kirpi is not on the Chrome Web Store yet, so it is installed in developer mode:

1. Download the latest **`kirpi-v….zip`** from [**Releases**](https://github.com/metehandghn/kirpi-guvenli-tarama/releases/latest) and extract it.
2. Open `chrome://extensions` (Edge: `edge://extensions`).
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked** and select the extracted folder (the one containing `manifest.json`).
5. The hedgehog icon appears in the toolbar. On first install the blocklists download in the background, which takes a few minutes.

> Don't delete or move the folder after installing — the extension runs from it.

## How it works

```
extension/
├── background.js   Service worker: downloads lists, checks addresses, inspects downloads
├── content.js      Runs on every page: fake pages, miners, hidden frames, redirects
├── hook.js         Runs in the page's own world (MAIN): watches window.open / location
├── warning.html    Warning page for blocked sites
└── popup.html      Toggles, statistics, source status
```

- **Storage:** 1.3 million domains are never loaded into memory. They are hashed into 1024 buckets stored in IndexedDB, and only one small bucket is read per check, so page loads never stall.
- **Updates:** lists refresh every 6 hours. Because Manifest V3 can kill the service worker mid-task, updates run in small resumable steps driven by an alarm.
- **Double buffering:** the new list is built in a second store and swapped in when finished, so protection never pauses. If a new list is suspiciously small (e.g. no internet), the old one is kept.

## Data sources

| Source | Content |
|---|---|
| [USOM — Türkiye's national cyber security authority](https://siberguvenlik.gov.tr/api/) | Malicious domains and addresses targeting Türkiye |
| [urlhaus-filter](https://gitlab.com/malware-filter/urlhaus-filter) | abuse.ch URLhaus malware sites |
| [The Block List Project](https://github.com/blocklistproject/Lists) | Malware, ransomware, scam and phishing lists |
| [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) | Active phishing domains |

Lists are downloaded by each browser directly from their sources; Kirpi does not redistribute them.

## Privacy

Kirpi **never sends the addresses you visit anywhere.** Every check happens locally. It only goes online to download the lists above.

## Limitations

- It is not an antivirus and cannot stop exploits of browser vulnerabilities.
- A brand-new malicious site that is on no list and imitates no known brand may get through.
- Miner detection relies on known signatures.
- Fake page detection covers 51 brands (`BRANDS` in `content.js`); scam patterns are 32 Turkish phrases (`SCAM_PHRASES`).

## Development

```bash
npm install
npm test
```

Tests run in Node.js with mocked Chrome APIs (`fake-indexeddb`, `jsdom`). The `demo/` folder contains harmless pages that trigger each protection.

## Contributing

Issues and pull requests are welcome. To report a false positive, include the site address and the warning you saw. New brands can be added to `BRANDS` in `extension/content.js` along with their official domains.

## License

[MIT](LICENSE) © 2026 Metehan Dağhan
