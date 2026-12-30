/* WebGuard Spatial OS — Interactive FX, Command Palette (Ctrl+K) & Live Health Rail */
(() => {
  const COMMANDS = [
    { group: 'Workflows', label: 'Surface Scan', desc: 'Full 28-check recon & enumeration', url: '/', tag: '01' },
    { group: 'Workflows', label: 'Directory Discovery', desc: 'Concurrent, soft-404-aware path enum', url: '/directories', tag: '02' },
    { group: 'Workflows', label: 'Subdomain Enumeration', desc: 'DNS, passive sources, mutations & HTTPX', url: '/subdomains', tag: '03' },
    { group: 'Workflows', label: 'Recon Tools & CLI Adapters', desc: '33 allowlisted adapters + 10 native tools', url: '/tools', tag: '04' },
    { group: 'Workflows', label: 'Assessment Archive', desc: 'Saved scans, batch runs & wordlists', url: '/history', tag: '05' },
    { group: 'Workflows', label: 'Asset Inventory', desc: 'Deduplicated hosts & latest reports', url: '/assets', tag: 'INV' },
    { group: 'Workflows', label: 'Compare Reports', desc: 'Diff findings & coverage across scans', url: '/history/compare', tag: 'DIFF' },
    { group: 'Workflows', label: 'Field Guide', desc: 'Recon & enumeration overview', url: '/toolbox', tag: '06' },
    { group: 'Exports & System', label: 'Operator Guide (PDF)', desc: 'Download documentation PDF', url: '/docs/pdf', tag: 'PDF' },
    { group: 'Exports & System', label: 'Engine Health (/healthz)', desc: 'Inspect DB & rule-pack status', url: '/healthz', tag: 'OK' },
    { group: 'Exports & System', label: 'Rule Packs API (/api/rules)', desc: 'Inspect dynamic JSON rule packs', url: '/api/rules', tag: 'JSON' },
    { group: 'Exports & System', label: 'CLI Adapters API (/api/adapters)', desc: 'List detected external binaries', url: '/api/adapters', tag: 'CLI' },
  ];

  // 1. Cursor spotlight tracking on elevated cards
  const spotlightSelector = '.scan-card, .feature-card, .toolbox-card, .metric-card, .history-tool-card, .review-panel, .finding-card';
  let rafId = null;
  document.addEventListener('pointermove', (e) => {
    if (rafId) return;
    rafId = requestAnimationFrame(() => {
      rafId = null;
      const card = e.target.closest?.(spotlightSelector);
      if (!card) return;
      const rect = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${e.clientX - rect.left}px`);
      card.style.setProperty('--my', `${e.clientY - rect.top}px`);
    });
  }, { passive: true });

  // 2. Global Toast helper
  window.WebGuardToast = (message, tone = 'info') => {
    const stack = document.getElementById('wgToastStack');
    if (!stack) return;
    const toast = document.createElement('div');
    toast.className = `wg-toast wg-toast-${tone}`;
    toast.textContent = message;
    stack.append(toast);
    requestAnimationFrame(() => toast.classList.add('is-visible'));
    setTimeout(() => {
      toast.classList.remove('is-visible');
      setTimeout(() => toast.remove(), 260);
    }, 3200);
  };

  // 3. Global Command Palette (Ctrl+K / Cmd+K)
  const overlay = document.getElementById('cmdOverlay');
  const trigger = document.getElementById('cmdPaletteTrigger');
  const input = document.getElementById('cmdInput');
  const listEl = document.getElementById('cmdList');
  const closeBtn = document.getElementById('cmdClose');
  let activeIndex = 0;
  let visibleCommands = [...COMMANDS];

  function renderList(filter = '') {
    if (!listEl) return;
    const q = filter.trim().toLowerCase();
    visibleCommands = q
      ? COMMANDS.filter(c => `${c.label} ${c.desc} ${c.group} ${c.url}`.toLowerCase().includes(q))
      : [...COMMANDS];
    if (activeIndex >= visibleCommands.length) activeIndex = 0;
    listEl.replaceChildren();
    if (!visibleCommands.length) {
      const empty = document.createElement('li');
      empty.className = 'cmd-empty';
      empty.textContent = 'No matching destination.';
      listEl.append(empty);
      return;
    }
    visibleCommands.forEach((cmd, idx) => {
      const li = document.createElement('li');
      li.className = `cmd-item${idx === activeIndex ? ' is-active' : ''}`;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', idx === activeIndex ? 'true' : 'false');

      const tag = document.createElement('span');
      tag.className = 'cmd-tag';
      tag.textContent = cmd.tag;

      const copy = document.createElement('span');
      copy.className = 'cmd-copy';
      const title = document.createElement('strong');
      title.textContent = cmd.label;
      const desc = document.createElement('small');
      desc.textContent = cmd.desc;
      copy.append(title, desc);

      const arrow = document.createElement('span');
      arrow.className = 'cmd-arrow';
      arrow.textContent = '→';

      li.append(tag, copy, arrow);
      li.addEventListener('mouseenter', () => {
        activeIndex = idx;
        renderList(input.value);
      });
      li.addEventListener('click', () => {
        window.location.assign(cmd.url);
      });
      listEl.append(li);
    });
  }

  function openPalette() {
    if (!overlay || !input) return;
    overlay.hidden = false;
    activeIndex = 0;
    input.value = '';
    renderList('');
    setTimeout(() => input.focus(), 10);
  }

  function closePalette() {
    if (!overlay) return;
    overlay.hidden = true;
  }

  if (trigger) trigger.addEventListener('click', openPalette);
  if (closeBtn) closeBtn.addEventListener('click', closePalette);
  if (overlay) {
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closePalette();
    });
  }
  if (input) {
    input.addEventListener('input', () => {
      activeIndex = 0;
      renderList(input.value);
    });
  }

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (overlay?.hidden) openPalette();
      else closePalette();
      return;
    }
    if (!overlay || overlay.hidden) return;
    if (e.key === 'Escape') {
      closePalette();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (visibleCommands.length) {
        activeIndex = (activeIndex + 1) % visibleCommands.length;
        renderList(input.value);
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (visibleCommands.length) {
        activeIndex = (activeIndex - 1 + visibleCommands.length) % visibleCommands.length;
        renderList(input.value);
      }
    } else if (e.key === 'Enter' && visibleCommands[activeIndex]) {
      e.preventDefault();
      window.location.assign(visibleCommands[activeIndex].url);
    }
  });

  // 4. Staggered entrance index for cards
  document.querySelectorAll('.features-grid > *, .toolbox-grid > *, .metrics-grid > *').forEach((el, i) => {
    el.style.animationDelay = `${Math.min(i * 45, 360)}ms`;
  });

  // 5. Live local /healthz telemetry status rail
  const led = document.getElementById('healthLed');
  const healthText = document.getElementById('healthText');
  if (led && healthText) {
    fetch('/healthz', { cache: 'no-store' })
      .then(r => r.json().then(d => ({ ok: r.ok, d })))
      .then(({ ok, d }) => {
        led.classList.add(ok ? 'is-online' : 'is-warn');
        healthText.textContent = ok
          ? `LOCAL ENGINE ONLINE · ${d.rule_packs_total} RULE PACKS`
          : 'ENGINE DEGRADED · CHECK /healthz';
      })
      .catch(() => {
        led.classList.add('is-warn');
        healthText.textContent = 'ENGINE STATUS UNAVAILABLE';
      });
  }
})();
