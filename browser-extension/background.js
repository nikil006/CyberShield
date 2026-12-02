// CyberShield Optional Permission-Based Browser Guard
// Only scans external http/https URLs when explicitly enabled by the user.

const DEFAULT_CONFIG = {
  apiBaseUrl: 'http://127.0.0.1:5000',
  extensionToken: '',
  autoMonitorEnabled: false,
};

async function getConfig() {
  return new Promise((resolve) => {
    chrome.storage.local.get(DEFAULT_CONFIG, (items) => resolve(items));
  });
}

function isScannableUrl(url) {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol)) return false;
    // Skip CyberShield local UI & API endpoints
    if (
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') &&
      ['5173', '5000', '4173'].includes(parsed.port)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function scanUrlWithCyberShield(url, tabId) {
  const cfg = await getConfig();
  if (!cfg.extensionToken || !isScannableUrl(url)) {
    return null;
  }

  try {
    const response = await fetch(`${cfg.apiBaseUrl.replace(/\/$/, '')}/api/scanner/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Extension-Token': cfg.extensionToken,
      },
      body: JSON.stringify({ url }),
    });

    if (!response.ok) return null;
    const data = await response.json();
    const category = data?.scan?.status_category;

    if (tabId !== undefined) {
      const badgeMap = {
        GREEN: { text: 'OK', color: '#22C55E' },
        YELLOW: { text: 'WARN', color: '#F59E0B' },
        RED: { text: 'RISK', color: '#EF4444' },
        GRAY: { text: '?', color: '#64748B' },
      };
      const badge = badgeMap[category] || badgeMap.GRAY;
      chrome.action.setBadgeText({ text: badge.text, tabId });
      chrome.action.setBadgeBackgroundColor({ color: badge.color, tabId });
    }

    if (category === 'RED' || category === 'YELLOW') {
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
        title: `CyberShield ${category === 'RED' ? 'Malicious' : 'Suspicious'} URL Alert`,
        message: `${data.scan.domain}: ${data.scan.summary}`,
      });
    }

    return data;
  } catch {
    return null;
  }
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;
  const cfg = await getConfig();
  if (!cfg.autoMonitorEnabled) return;
  await scanUrlWithCyberShield(tab.url, tabId);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === 'SCAN_ACTIVE_TAB') {
    scanUrlWithCyberShield(message.url, message.tabId).then((res) => sendResponse(res));
    return true;
  }
  return false;
});
