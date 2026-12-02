# CyberShield Optional Browser Extension

A standard web application cannot monitor other browser tabs, external logins, or operating system activity on its own.

This optional **Manifest V3** browser extension provides permission-based automatic browsing protection by forwarding visited `http://` and `https://` tab URLs **only when the user installs the extension, enables automatic monitoring, and supplies their CyberShield Extension API Token**.

## Setup

1. Start the CyberShield backend (`http://127.0.0.1:5000`) and sign in to CyberShield.
2. Go to **Settings -> Optional Browser Extension Integration**, enable the Extension API, and generate a token (`cs_ext_...`).
3. Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, and click **Load unpacked**.
4. Select the `browser-extension/` directory.
5. Open the extension popup, paste your token, and optionally enable automatic tab scanning.
