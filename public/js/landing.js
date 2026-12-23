import { initThemeToggles, renderBarChart } from './ui.js';

initThemeToggles();

// Mobile nav drawer
const menuBtn = document.getElementById('mobile-menu-btn');
const drawer = document.getElementById('mobile-drawer');
if (menuBtn && drawer) {
  menuBtn.addEventListener('click', () => {
    const open = drawer.classList.toggle('open');
    menuBtn.setAttribute('aria-expanded', String(open));
  });
}

// Interactive Daybook preview checkboxes (local demo state only)
const previewTasks = Array.from(document.querySelectorAll('[data-preview-task]'));
const openEl = document.getElementById('preview-open-count');
const doneEl = document.getElementById('preview-done-count');
const chartHost = document.getElementById('preview-chart');

const BASE_WEEK = [
  { label: 'Wed', count: 3 },
  { label: 'Thu', count: 5 },
  { label: 'Fri', count: 4 },
  { label: 'Sat', count: 2 },
  { label: 'Sun', count: 4 },
  { label: 'Mon', count: 6 },
  { label: 'Tue', count: 3 },
];

function syncPreview() {
  const doneCount = previewTasks.filter((b) => b.classList.contains('is-done')).length;
  const openCount = previewTasks.length - doneCount;
  if (openEl) openEl.textContent = String(openCount);
  if (doneEl) doneEl.textContent = String(doneCount + 1);
  if (chartHost) {
    const data = BASE_WEEK.map((d, i) => (i === BASE_WEEK.length - 1 ? { ...d, count: 2 + doneCount } : d));
    renderBarChart(chartHost, data, { height: 112 });
  }
}

previewTasks.forEach((btn) => {
  btn.addEventListener('click', () => {
    const nextDone = !btn.classList.contains('is-done');
    btn.classList.toggle('is-done', nextDone);
    btn.setAttribute('aria-pressed', String(nextDone));
    syncPreview();
  });
});

syncPreview();
