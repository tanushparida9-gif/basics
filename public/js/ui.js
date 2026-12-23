// Safe DOM helpers (textContent only), Lucide-style 16px/1.5 icons, theme switcher, toasts, confirm modal

const SVG_NS = 'http://www.w3.org/2000/svg';

const ICON_PATHS = {
  check: [['path', { d: 'M3.5 8.5l3 3 6-6.5' }]],
  sun: [
    ['circle', { cx: '8', cy: '8', r: '3' }],
    ['path', { d: 'M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1' }],
  ],
  moon: [['path', { d: 'M13.5 9.8A5.8 5.8 0 0 1 6.2 2.5a5.5 5.5 0 1 0 7.3 7.3z' }]],
  inbox: [
    ['path', { d: 'M2.5 9.5L4 3.5h8l1.5 6v3.5h-11V9.5z' }],
    ['path', { d: 'M2.5 9.5h3l1 1.8h3l1-1.8h3' }],
  ],
  calendar: [
    ['rect', { x: '2.5', y: '3.5', width: '11', height: '10', rx: '1.5' }],
    ['path', { d: 'M5.5 2v2.5M10.5 2v2.5M2.5 6.8h11' }],
  ],
  list: [['path', { d: 'M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.5M2.5 8h.5M2.5 12h.5' }]],
  checkCircle: [
    ['circle', { cx: '8', cy: '8', r: '6' }],
    ['path', { d: 'M5.5 8.2l1.7 1.7 3.3-3.5' }],
  ],
  settings: [
    ['circle', { cx: '8', cy: '8', r: '2.2' }],
    ['path', { d: 'M8 1.8v1.5M8 12.7v1.5M1.8 8h1.5M12.7 8h1.5M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M12.4 3.6l-1.1 1.1M4.7 11.3l-1.1 1.1' }],
  ],
  shield: [
    ['path', { d: 'M8 1.8L2.8 4v3.8c0 3.2 2.2 5.4 5.2 6.4 3-1 5.2-3.2 5.2-6.4V4L8 1.8z' }],
    ['path', { d: 'M5.8 8l1.6 1.6 2.9-3.1' }],
  ],
  logout: [
    ['path', { d: 'M6 2.5H3.5a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1H6' }],
    ['path', { d: 'M10.5 11l3-3-3-3M6.5 8h7' }],
  ],
  search: [
    ['circle', { cx: '7.2', cy: '7.2', r: '4.5' }],
    ['path', { d: 'M10.7 10.7L14 14' }],
  ],
  plus: [['path', { d: 'M8 3v10M3 8h10' }]],
  trash: [
    ['path', { d: 'M3 4.5h10M6 4.5V3h4v1.5M4.5 4.5l.6 8.5h5.8l.6-8.5' }],
  ],
  edit: [
    ['path', { d: 'M11.5 2.5l2 2-7.5 7.5H4v-2l7.5-7.5z' }],
    ['path', { d: 'M3 13.5h10' }],
  ],
  menu: [['path', { d: 'M2.5 4.5h11M2.5 8h11M2.5 11.5h11' }]],
  x: [['path', { d: 'M4 4l8 8M12 4l-8 8' }]],
  download: [
    ['path', { d: 'M8 2.5v7.5M5 7.2L8 10.2l3-3' }],
    ['path', { d: 'M2.5 11.5v2h11v-2' }],
  ],
  paperclip: [
    ['path', { d: 'M11.2 7.2l-4.6 4.6a2.3 2.3 0 0 1-3.2-3.2l4.9-4.9a1.5 1.5 0 0 1 2.1 2.1L5.8 10.4a.75.75 0 0 1-1-1l4.1-4.1' }],
  ],
  lock: [
    ['rect', { x: '3.2', y: '7', width: '9.6', height: '6.5', rx: '1.5' }],
    ['path', { d: 'M5.2 7V5.2a2.8 2.8 0 0 1 5.6 0V7' }],
  ],
  external: [
    ['path', { d: 'M9.5 2.5h4v4M13.5 2.5L7.5 8.5' }],
    ['path', { d: 'M12.5 9v3.5a1 1 0 0 1-1 1h-8a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1H7' }],
  ],
  arrowRight: [['path', { d: 'M3 8h10M9 4l4 4-4 4' }]],
};

export function icon(name, size = 16, className = '') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.5');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  if (className) svg.setAttribute('class', className);

  const shapes = ICON_PATHS[name] || [];
  for (const [tag, attrs] of shapes) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
    svg.appendChild(node);
  }
  return svg;
}

export function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child !== null && child !== undefined) {
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
  }
  return node;
}

/**
 * Safe DOM element builder. Text is always assigned via createTextNode (never HTML parsing).
 */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') {
      node.className = String(v);
    } else if (k === 'text') {
      node.textContent = String(v);
    } else if (k === 'on' && typeof v === 'object') {
      for (const [evt, fn] of Object.entries(v)) {
        node.addEventListener(evt, fn);
      }
    } else if (k === 'dataset' && typeof v === 'object') {
      for (const [dk, dv] of Object.entries(v)) {
        node.dataset[dk] = String(dv);
      }
    } else if (v === true) {
      node.setAttribute(k, '');
    } else {
      node.setAttribute(k, String(v));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
  }
  return node;
}

export function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function getTheme() {
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

export function setTheme(theme) {
  const normalized = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', normalized);
  try {
    localStorage.setItem('daybook_theme', normalized);
  } catch {
    // ignore storage failures
  }
  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    clearNode(btn);
    btn.appendChild(icon(normalized === 'dark' ? 'sun' : 'moon', 16));
    btn.setAttribute('aria-label', normalized === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    btn.setAttribute('title', normalized === 'dark' ? 'Light theme' : 'Dark theme');
  });
}

export function initThemeToggles() {
  setTheme(getTheme());
  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      setTheme(getTheme() === 'dark' ? 'light' : 'dark');
    });
  });
}

let toastContainer = null;
export function toast(message, variant = 'default') {
  if (!toastContainer) {
    toastContainer = el('div', { class: 'toast-stack', role: 'status', 'aria-live': 'polite' });
    document.body.appendChild(toastContainer);
  }
  const cls = variant === 'error' ? 'toast toast-error' : variant === 'success' ? 'toast toast-success' : 'toast';
  const node = el('div', { class: cls, text: message });
  toastContainer.appendChild(node);
  setTimeout(() => {
    node.remove();
  }, 4200);
}

export function formatShortDate(isoDate) {
  if (!isoDate) return '';
  const today = new Date().toISOString().slice(0, 10);
  if (isoDate === today) return 'Today';
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  const d = new Date(Date.UTC(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2])));
  if (Number.isNaN(d.getTime())) return isoDate;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

export function formatTimestamp(value) {
  if (!value) return '—';
  const normalized = value.includes('T') ? value : `${value.replace(' ', 'T')}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function openModal({ title, body, actions = [], onClose = null }) {
  const backdrop = el('div', { class: 'modal-backdrop', role: 'dialog', 'aria-modal': 'true' });
  const closeBtn = el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close dialog' }, [icon('x', 16)]);
  const panel = el('div', { class: 'modal-panel' }, [
    el('div', { class: 'modal-header' }, [el('h2', { text: title }), closeBtn]),
    body,
    actions.length > 0 ? el('div', { class: 'modal-actions' }, actions) : null,
  ]);

  function close() {
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
    if (onClose) onClose();
  }

  function onKey(e) {
    if (e.key === 'Escape') close();
  }

  closeBtn.addEventListener('click', close);
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) close();
  });
  document.addEventListener('keydown', onKey);
  backdrop.appendChild(panel);
  document.body.appendChild(backdrop);
  return { close, panel };
}

export function confirmDialog({ title, message, confirmLabel = 'Confirm', danger = false, requiredWord = null }) {
  return new Promise((resolve) => {
    let inputEl = null;
    const bodyChildren = [el('p', { class: 'secondary', text: message })];
    if (requiredWord) {
      inputEl = el('input', {
        class: 'input mono',
        type: 'text',
        placeholder: requiredWord,
        autocomplete: 'off',
      });
      bodyChildren.push(
        el('div', { class: 'field' }, [
          el('label', { class: 'label', text: `Type ${requiredWord} to continue` }),
          inputEl,
        ])
      );
    }

    const body = el('div', {}, bodyChildren);
    let settled = false;

    const finish = (val) => {
      if (settled) return;
      settled = true;
      modal.close();
      resolve(val);
    };

    const confirmBtn = el('button', {
      class: `btn ${danger ? 'btn-danger' : 'btn-primary'}`,
      type: 'button',
      text: confirmLabel,
      on: {
        click: () => {
          if (requiredWord && inputEl.value.trim() !== requiredWord) {
            toast(`Type ${requiredWord} exactly to confirm.`, 'error');
            return;
          }
          finish(true);
        },
      },
    });

    const cancelBtn = el('button', {
      class: 'btn btn-secondary',
      type: 'button',
      text: 'Cancel',
      on: { click: () => finish(false) },
    });

    const modal = openModal({
      title,
      body,
      actions: [cancelBtn, confirmBtn],
      onClose: () => {
        if (!settled) {
          settled = true;
          resolve(false);
        }
      },
    });
    if (inputEl) inputEl.focus();
  });
}

export function renderBarChart(container, days, { height = 160 } = {}) {
  clearNode(container);
  const maxVal = Math.max(4, ...days.map((d) => d.count));
  const width = 560;
  const padLeft = 28;
  const padRight = 12;
  const padTop = 16;
  const padBottom = 28;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'chart-svg',
    role: 'img',
    'aria-label': 'Completed tasks over the past 7 days',
  });

  // Horizontal grid lines (quiet hairlines)
  for (let i = 0; i <= 2; i += 1) {
    const val = Math.round((maxVal * i) / 2);
    const y = padTop + plotH - (plotH * i) / 2;
    svg.appendChild(
      svgEl('line', {
        x1: padLeft,
        y1: y,
        x2: width - padRight,
        y2: y,
        stroke: 'currentColor',
        'stroke-opacity': '0.1',
        'stroke-width': '1',
      })
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: padLeft - 8,
          y: y + 4,
          'text-anchor': 'end',
          fill: 'var(--text-muted)',
          'font-size': '11',
          'font-family': 'var(--font-mono)',
        },
        [String(val)]
      )
    );
  }

  const slot = plotW / days.length;
  const barW = Math.min(36, slot * 0.56);

  days.forEach((d, idx) => {
    const x = padLeft + idx * slot + (slot - barW) / 2;
    const barH = d.count === 0 ? 3 : Math.max(6, (d.count / maxVal) * plotH);
    const y = padTop + plotH - barH;
    const isToday = idx === days.length - 1;
    svg.appendChild(
      svgEl('rect', {
        x,
        y,
        width: barW,
        height: barH,
        rx: '4',
        fill: isToday ? 'var(--accent)' : 'var(--text-muted)',
        'fill-opacity': isToday ? '0.95' : d.count === 0 ? '0.22' : '0.42',
      })
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: padLeft + idx * slot + slot / 2,
          y: height - 8,
          'text-anchor': 'middle',
          fill: isToday ? 'var(--text-primary)' : 'var(--text-muted)',
          'font-size': '11',
          'font-family': 'var(--font-mono)',
        },
        [d.label]
      )
    );
  });

  container.appendChild(svg);
}
