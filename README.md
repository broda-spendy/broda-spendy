QR Decryptor
============

Standalone Node.js utility to parse common QR payload formats and decrypt AES-GCM encrypted payloads, useful as a reference implementation for mobile apps.

Quick start
-----------

1. Install dependencies:

```bash
npm install
```

2. Run tests:

```bash
npm test
```

Payload formats supported:
- JSON: {"iv":"base64","ct":"base64","tag":"base64"}
- Short string: `ENC:v1:<iv_base64>:<ct_base64>:<tag_base64>`

Integration
-----------

To integrate into your repository, clone your fork into the workspace and I will adapt these modules into the project structure and create a PR-ready branch.

Fork & clone example:

```bash
gh repo fork Samuel1-ona/<repo> --clone
cd <repo>
git checkout -b fix/209-mobile-qr-code-parsing-decryptor
```

PR template:
- Title: [209] [Mobile] QR Code Parsing Decryptor
- Body must include: "Closes 209"

