// WebGuard Interactive Dashboard UI Scripts

let activeFindingSeverity = 'all';

function updateFindingList() {
  const cards = [...document.querySelectorAll('.finding-card')];
  const query = (document.getElementById('findingSearch')?.value || '').trim().toLowerCase();
  const count = document.getElementById('findingResultCount');
  let visible = 0;
  cards.forEach(card => {
    const matchesSeverity = activeFindingSeverity === 'all' || card.dataset.severity === activeFindingSeverity;
    const matchesQuery = !query || card.innerText.toLowerCase().includes(query);
    const show = matchesSeverity && matchesQuery;
    card.hidden = !show;
    if (show) visible += 1;
  });
  if (count) count.textContent = `${visible} of ${cards.length} findings`;
}

function filterFindings(severity, button) {
  const pills = document.querySelectorAll('.filter-pill');

  // Update active pill state
  pills.forEach(pill => pill.classList.remove('active'));
  if (button) button.classList.add('active');
  activeFindingSeverity = severity;
  updateFindingList();
}

function toggleFindingDetails(button) {
  const details = [...document.querySelectorAll('.finding-review')];
  const expand = details.some(item => !item.open);
  details.forEach(item => { item.open = expand; });
  button.textContent = expand ? 'Collapse reviews' : 'Expand reviews';
}

document.addEventListener('DOMContentLoaded', () => {
  const search = document.getElementById('findingSearch');
  const sort = document.getElementById('findingSort');
  if (search) search.addEventListener('input', updateFindingList);
  if (sort) sort.addEventListener('change', () => {
    const list = document.querySelector('.findings-list');
    if (!list) return;
    const priority = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
    const cards = [...list.querySelectorAll('.finding-card')];
    cards.sort((a, b) => sort.value === 'title'
      ? a.dataset.title.localeCompare(b.dataset.title)
      : sort.value === 'confidence'
        ? a.dataset.confidence.localeCompare(b.dataset.confidence)
        : priority[a.dataset.severity] - priority[b.dataset.severity]);
    cards.forEach(card => list.appendChild(card));
    updateFindingList();
  });
  const tabId = window.location.hash.slice(1);
  if (tabId && document.getElementById(tabId)?.classList.contains('tab-content')) {
    document.querySelectorAll('.tab-content, .tab-btn').forEach(item => item.classList.remove('active'));
    document.getElementById(tabId).classList.add('active');
    document.querySelector(`.tab-btn[onclick*="'${tabId}'"]`)?.classList.add('active');
  }
});

function openAuditTab(evt, tabId) {
  const contents = document.querySelectorAll('.tab-content');
  const buttons = document.querySelectorAll('.tab-btn');

  contents.forEach(c => c.classList.remove('active'));
  buttons.forEach(b => b.classList.remove('active'));

  document.getElementById(tabId).classList.add('active');
  evt.currentTarget.classList.add('active');
  window.history.replaceState(null, '', `#${tabId}`);
}

function copySnippet(button) {
  const codeBlock = button.closest('.snippet-block').querySelector('code');
  if (!codeBlock) return;

  const text = codeBlock.innerText;
  navigator.clipboard.writeText(text).then(() => {
    const originalText = button.innerText;
    button.innerText = 'Copied!';
    button.style.color = '#10b981';
    setTimeout(() => {
      button.innerText = originalText;
      button.style.color = '';
    }, 2000);
  }).catch(err => {
    console.error('Failed to copy snippet: ', err);
  });
}

function syncSecLists() {
  const statusSpan = document.getElementById('syncStatus');
  const btn = document.getElementById('syncBtn');
  if (statusSpan) statusSpan.innerText = 'Syncing wordlists from GitHub...';
  if (btn) btn.disabled = true;

  fetch('/api/wordlists/sync', { method: 'POST' })
    .then(r => r.json())
    .then(data => {
      if (statusSpan) {
        const results = Object.values(data.results || {});
        const count = results.filter(item => item.status === 'synced').length;
        statusSpan.innerText = `${count} of ${results.length} lists synced${count < results.length ? '; some failed.' : '.'}`;
        statusSpan.style.color = count === results.length && count ? '#10b981' : '#b45309';
      }
      if (btn) btn.disabled = false;
    })
    .catch(err => {
      if (statusSpan) {
        statusSpan.innerText = 'Sync failed. Check connection.';
        statusSpan.style.color = '#ef4444';
      }
      if (btn) btn.disabled = false;
    });
}

function uploadWordlist() {
  const input = document.getElementById('wordlistFileInput');
  const statusSpan = document.getElementById('uploadStatus');
  if (!input || !input.files || input.files.length === 0) {
    if (statusSpan) {
      statusSpan.innerText = 'Please select a .txt file first.';
      statusSpan.style.color = '#f59e0b';
    }
    return;
  }

  const formData = new FormData();
  formData.append('file', input.files[0]);
  formData.append('kind', document.getElementById('wordlistKind').value);

  if (statusSpan) statusSpan.innerText = 'Uploading...';

  fetch('/api/wordlists/upload', {
    method: 'POST',
    body: formData
  })
    .then(r => r.json())
    .then(data => {
      if (data.status === 'success') {
        if (statusSpan) {
          statusSpan.innerText = `Uploaded '${data.filename}' (${data.entries} lines).`;
          statusSpan.style.color = '#10b981';
        }
      } else {
        if (statusSpan) {
          statusSpan.innerText = data.error || 'Upload error.';
          statusSpan.style.color = '#ef4444';
        }
      }
    })
    .catch(err => {
      if (statusSpan) {
        statusSpan.innerText = 'Upload failed.';
        statusSpan.style.color = '#ef4444';
      }
    });
}

