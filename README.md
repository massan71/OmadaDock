# OmadaDock

A macOS menu bar app that monitors a TP-Link Omada network: it reads devices, clients and Wi-Fi settings from your Omada controller, cross-checks them against the free [Red Pill](https://massan71.github.io/breach-monitor/) threat intelligence feed, runs security checks and asks an AI model on [Ollama](https://ollama.com) to explain what needs attention.

> Independent project, not affiliated with or endorsed by TP-Link.

## Features

- **Menu bar icon** that changes when a device goes offline, a known threat matches your network or a high-severity check fails
- **Network overview**: sites, managed devices and clients, offline devices
- **Red Pill**: matches TP-Link, Omada and the models of your own devices (e.g. EAP650, ER605) against Red Pill's exploited vulnerabilities (KEV), CVEs, advisories and patch-first list, with links to the sources
- **Security checks**
  1. **Firmware**: firmware updates reported by the controller, and for every Red Pill vulnerability that names your model or TP-Link, a comparison between the installed firmware and the fixed version (*vulnerable*, *already fixed* or *to verify*)
  2. **Vendors**: the vendor of every client (from the controller) against actively exploited vulnerabilities and recent critical CVEs
  3. **Devices**: new devices since the first run (higher severity at night), randomized MAC addresses, devices with no name or vendor, clients on the guest network
  4. **Wi-Fi**: open or WEP networks, WPA or mixed WPA/WPA2 mode, TKIP, passwords shorter than 12 characters, PMF disabled, "guest" networks that are not isolated, hidden SSIDs
- **AI analysis** with Ollama (Ollama Cloud with an API key, or a local Ollama server): overall status, exposure to known threats, comments on the security checks with false positives discarded, network issues and prioritized actions; you can also ask a specific question

## Install

With [Homebrew](https://brew.sh):

```bash
brew install --cask massan71/tap/omadadock
```

Or download `OmadaDock-<version>.zip` from [Releases](https://github.com/massan71/OmadaDock/releases), unzip it and move `OmadaDock.app` to `/Applications`. The app is ad-hoc signed and not notarized: the first time, macOS blocks it; go to **System Settings → Privacy & Security** and click **Open Anyway** (the Homebrew cask removes the quarantine flag for you).

## Requirements

- macOS 14 or later
- An Omada controller (software controller, OC200/OC300) reachable from the Mac — tested with controller 6.3
- Universal binary (Apple silicon and Intel)
- Xcode or the command line tools, to build from source

## Build from source

```bash
./build-app.sh
```

This creates a universal `OmadaDock.app`; move it to `/Applications`. The app lives in the menu bar only (no Dock icon). To open the settings at launch:

```bash
open OmadaDock.app --args --settings
```

On first launch macOS asks for **Local Network** access: allow it, or the controller can't be reached.

## Setup

### Omada controller

Enter the controller address with its port (e.g. `https://192.168.0.2:8043`). The **Omada ID** is read automatically from the controller (`/api/info`), or with the **Detect** button. If the controller uses a self-signed certificate, keep the matching option on: it applies to the controller's host only.

Two ways to sign in:

- **Local account (recommended)**: a local controller user, ideally a dedicated one with the **Viewer** (read-only) role. Uses the same API as the controller's web interface.
- **Open API**: create an application in **Client mode** under *Global Settings → Open API* and enter its Client ID and Client Secret. Some controller versions reject valid credentials with error `-44106`; in that case use a local account.

### Red Pill

Nothing to configure: the app reads Red Pill's public JSON API. Add **Extra terms** (comma separated) to watch other vendors or products.

### AI analysis

- **Ollama Cloud**: server `https://ollama.com` and an API key from [ollama.com/settings/keys](https://ollama.com/settings/keys)
- **Local Ollama**: server `http://localhost:11434`, no key

**Load Models** lists what the server offers (`gpt-oss:120b` by default).

## Privacy

- Passwords, the Client Secret and the Ollama API key are stored in the Keychain.
- The Wi-Fi password the controller returns with the network settings is discarded as soon as it is read: only its length is kept, for the "short password" check. It is never logged nor sent to the AI.
- With **Anonymize** on (default), device names, host names and MAC addresses are replaced by pseudonyms and IP addresses are partly masked before anything is sent to Ollama. With a local Ollama server nothing leaves your network.
- Red Pill is only read: no data about your network is sent to it.
- The list of known clients (for the "new device" check) is kept in `~/Library/Application Support/OmadaDock/clients.json`; the log is `~/Library/Logs/OmadaDock.log` and never contains secrets.
- The AI can be wrong — check before acting.

## Project layout

| File | Purpose |
|---|---|
| `OmadaClient.swift` | Sign-in (local account or Open API), paginated calls for sites, devices, clients and Wi-Fi networks |
| `RedPillFeed.swift` | Red Pill feed and matching against the models on your network |
| `SecurityChecks.swift` | Firmware, vendor, device and Wi-Fi checks; known-client history |
| `AIClient.swift` | Ollama client (`/api/chat`, `/api/tags`) and system prompt |
| `Snapshot.swift` | Data reduction and anonymization |
| `AppModel.swift` | State, timer, settings |
| `Views.swift` | Menu bar panel and settings window |

## Releasing

`scripts/release.sh <version> <notes.md>` builds and verifies a universal zip, tags and publishes the GitHub release, and updates the cask in [massan71/homebrew-tap](https://github.com/massan71/homebrew-tap) when that repository is checked out next to this one.

## License

[MIT](LICENSE)
