const apiBaseEl = document.getElementById('apiBaseUrl');
const tokenEl = document.getElementById('extensionToken');
const autoEl = document.getElementById('autoMonitorEnabled');
const statusEl = document.getElementById('status');

chrome.storage.local.get(
  {
    apiBaseUrl: 'http://127.0.0.1:5000',
    extensionToken: '',
    autoMonitorEnabled: false,
  },
  (cfg) => {
    apiBaseEl.value = cfg.apiBaseUrl;
    tokenEl.value = cfg.extensionToken;
    autoEl.checked = cfg.autoMonitorEnabled;
  }
);

document.getElementById('saveBtn').addEventListener('click', () => {
  chrome.storage.local.set(
    {
      apiBaseUrl: apiBaseEl.value.trim() || 'http://127.0.0.1:5000',
      extensionToken: tokenEl.value.trim(),
      autoMonitorEnabled: autoEl.checked,
    },
    () => {
      statusEl.textContent = 'Settings saved.';
    }
  );
});

document.getElementById('scanTabBtn').addEventListener('click', () => {
  statusEl.textContent = 'Scanning active tab...';
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    if (!tab || !tab.url) {
      statusEl.textContent = 'No scannable tab URL found.';
      return;
    }
    chrome.runtime.sendMessage(
      { type: 'SCAN_ACTIVE_TAB', url: tab.url, tabId: tab.id },
      (res) => {
        if (!res || !res.scan) {
          statusEl.textContent = 'Scan failed. Check your backend URL and extension token.';
          return;
        }
        statusEl.textContent = `${res.scan.status_category} (${res.scan.risk_score}/100): ${res.scan.summary}`;
      }
    );
  });
});
