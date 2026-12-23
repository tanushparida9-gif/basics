import { apiRequest, loadSession } from './api.js';
import {
  clearNode,
  confirmDialog,
  el,
  formatBytes,
  formatShortDate,
  icon,
  initThemeToggles,
  openModal,
  renderBarChart,
  setTheme,
  toast,
} from './ui.js';

initThemeToggles();

const state = {
  user: null,
  projects: [],
  tasks: [],
  stats: null,
  view: 'today',
  projectId: null,
  sort: 'due_asc',
  query: '',
  selectedIndex: -1,
};

const VIEW_TITLES = {
  today: 'Today',
  upcoming: 'Upcoming',
  open: 'All open',
  done: 'Completed',
  all: 'All tasks',
};

function todayIso() {
  return new Date().toISOString().slice(0, 10);
}

function populateSidebarIcons() {
  document.querySelectorAll('[data-icon]').forEach((node) => {
    clearNode(node);
    node.appendChild(icon(node.dataset.icon, 16));
  });
}

function closeMobileSidebar() {
  document.getElementById('sidebar')?.classList.remove('open');
  document.getElementById('sidebar-backdrop')?.classList.remove('open');
}

function openMobileSidebar() {
  document.getElementById('sidebar')?.classList.add('open');
  document.getElementById('sidebar-backdrop')?.classList.add('open');
}

async function refreshProjects() {
  const data = await apiRequest('/api/projects');
  state.projects = data.projects || [];
  renderProjectsNav();
  populateProjectSelects();
}

function renderProjectsNav() {
  const host = document.getElementById('projects-nav');
  if (!host) return;
  clearNode(host);

  for (const p of state.projects) {
    const active = state.projectId === p.id;
    const btn = el(
      'button',
      {
        type: 'button',
        class: `nav-item${active ? ' active' : ''}`,
        on: {
          click: () => {
            state.view = 'open';
            state.projectId = p.id;
            state.selectedIndex = -1;
            syncViewSelection();
            closeMobileSidebar();
            refreshTasks();
          },
        },
      },
      [
        el('span', { class: 'nav-icon' }, [el('span', { class: `dot dot-${p.colorKey || 'moss'}` })]),
        el('span', { text: p.name }),
        el('span', { class: 'nav-count', text: String(p.openCount || 0) }),
      ]
    );
    host.appendChild(btn);
  }
}

function populateProjectSelects() {
  const quickSelect = document.getElementById('quick-project');
  if (!quickSelect) return;
  const previous = quickSelect.value;
  clearNode(quickSelect);
  quickSelect.appendChild(el('option', { value: '', text: 'No project' }));
  for (const p of state.projects) {
    quickSelect.appendChild(el('option', { value: p.id, text: p.name }));
  }
  quickSelect.value = state.projectId || previous || '';
}

function syncViewSelection() {
  document.querySelectorAll('[data-view]').forEach((btn) => {
    const active = !state.projectId && btn.dataset.view === state.view;
    btn.classList.toggle('active', active);
  });
  renderProjectsNav();
  const titleEl = document.getElementById('view-title');
  if (titleEl) {
    if (state.projectId) {
      const p = state.projects.find((item) => item.id === state.projectId);
      titleEl.textContent = p ? p.name : 'Project';
    } else {
      titleEl.textContent = VIEW_TITLES[state.view] || 'Tasks';
    }
  }
}

async function refreshStats() {
  const stats = await apiRequest('/api/tasks/stats');
  state.stats = stats;

  const setTxt = (id, val) => {
    const node = document.getElementById(id);
    if (node) node.textContent = String(val);
  };

  setTxt('stat-open', stats.open);
  setTxt('stat-open-note', `${stats.overdue} overdue`);
  setTxt('stat-due', stats.dueToday);
  setTxt('stat-due-note', 'Scheduled for today');
  setTxt('stat-week', stats.doneThisWeek);
  setTxt('stat-week-note', 'Past 7 days');
  setTxt('stat-total', stats.done);
  setTxt('stat-total-note', `Of ${stats.total} total tasks`);

  setTxt('count-today', stats.dueToday + stats.overdue);
  setTxt('count-open', stats.open);
  setTxt('count-done', stats.done);

  const chartHost = document.getElementById('weekly-chart');
  if (chartHost) {
    renderBarChart(chartHost, stats.weekly || [], { height: 180 });
  }

  renderPriorityBreakdown(stats.priorities || { high: 0, normal: 0, low: 0 });
}

function renderPriorityBreakdown(priorities) {
  const host = document.getElementById('priority-breakdown');
  if (!host) return;
  clearNode(host);
  const total = Math.max(1, priorities.high + priorities.normal + priorities.low);

  const rows = [
    { label: 'High priority', count: priorities.high, cls: 'warning' },
    { label: 'Normal priority', count: priorities.normal, cls: 'accent' },
    { label: 'Low priority', count: priorities.low, cls: '' },
  ];

  for (const r of rows) {
    const ratio = r.count === 0 ? 0 : Math.max(0.06, r.count / total);
    const fill = el('div', { class: `priority-bar-fill ${r.cls}` });
    fill.style.transform = `scaleX(${ratio.toFixed(3)})`;
    host.appendChild(
      el('div', { class: 'priority-row' }, [
        el('div', { class: 'priority-meta' }, [
          el('span', { class: 'secondary', text: r.label }),
          el('span', { class: 'mono muted', text: String(r.count) }),
        ]),
        el('div', { class: 'priority-bar-track' }, [fill]),
      ])
    );
  }
}

async function refreshTasks() {
  const params = new URLSearchParams({ view: state.view, sort: state.sort });
  if (state.projectId) params.set('projectId', state.projectId);
  if (state.query) params.set('q', state.query);

  const data = await apiRequest(`/api/tasks?${params.toString()}`);
  state.tasks = data.tasks || [];
  if (state.selectedIndex >= state.tasks.length) {
    state.selectedIndex = state.tasks.length - 1;
  }
  renderTasks();
}

function renderTasks() {
  const host = document.getElementById('task-list');
  const countEl = document.getElementById('list-count');
  if (!host) return;
  clearNode(host);

  if (countEl) {
    countEl.textContent = `${state.tasks.length} ${state.tasks.length === 1 ? 'task' : 'tasks'}`;
  }

  if (state.tasks.length === 0) {
    host.appendChild(
      el('div', { class: 'empty-state' }, [
        el('strong', { text: 'No tasks in this view' }),
        el('span', { text: 'Press N or use the bar above to add a task.' }),
      ])
    );
    return;
  }

  const today = todayIso();

  state.tasks.forEach((task, idx) => {
    const isDone = task.status === 'done';
    const isOverdue = !isDone && task.dueDate && task.dueDate < today;
    const isSelected = idx === state.selectedIndex;

    const subBits = [];
    if (task.projectName) {
      subBits.push(
        el('span', { class: 'row-inline' }, [
          el('span', { class: `dot dot-${task.projectColor || 'moss'}` }),
          el('span', { text: task.projectName }),
        ])
      );
    }
    if (task.attachmentCount > 0) {
      subBits.push(
        el('span', { class: 'row-inline' }, [
          icon('paperclip', 12),
          el('span', { text: String(task.attachmentCount) }),
        ])
      );
    }
    if (task.referenceUrl) {
      subBits.push(el('span', { text: 'Link attached' }));
    }

    const row = el(
      'div',
      {
        class: `task-row${isDone ? ' is-done' : ''}${isSelected ? ' selected' : ''}`,
        dataset: { taskId: task.id },
      },
      [
        el(
          'button',
          {
            type: 'button',
            class: 'check-btn',
            'aria-label': isDone ? `Mark ${task.title} open` : `Mark ${task.title} complete`,
            'aria-pressed': String(isDone),
            on: { click: () => toggleTask(task) },
          },
          [icon('check', 12)]
        ),
        el('span', { class: 'task-code', text: task.code }),
        el(
          'button',
          {
            type: 'button',
            class: 'task-title-btn',
            on: { click: () => openTaskEditor(task.id) },
          },
          [
            el('span', { class: 'task-title', text: task.title }),
            subBits.length > 0 ? el('span', { class: 'task-meta-sub' }, subBits) : null,
          ]
        ),
        el('div', { class: 'task-priority-col' }, [
          el('span', {
            class: `badge${task.priority === 'high' ? ' badge-warning' : ''}`,
            text: task.priority.charAt(0).toUpperCase() + task.priority.slice(1),
          }),
        ]),
        el('span', {
          class: `task-due${isOverdue ? ' overdue' : ''}`,
          text: task.dueDate ? formatShortDate(task.dueDate) : 'No date',
        }),
        el('div', { class: 'task-actions' }, [
          el('button', {
            type: 'button',
            class: 'icon-btn',
            'aria-label': `Edit ${task.title}`,
            on: { click: () => openTaskEditor(task.id) },
          }, [icon('edit', 14)]),
          el('button', {
            type: 'button',
            class: 'icon-btn',
            'aria-label': `Delete ${task.title}`,
            on: { click: () => deleteTask(task) },
          }, [icon('trash', 14)]),
        ]),
      ]
    );
    host.appendChild(row);
  });
}

async function toggleTask(task) {
  try {
    await apiRequest(`/api/tasks/${task.id}`, {
      method: 'PATCH',
      body: { status: task.status === 'done' ? 'open' : 'done' },
    });
    await Promise.all([refreshTasks(), refreshStats(), refreshProjects()]);
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function deleteTask(task) {
  const confirmed = await confirmDialog({
    title: 'Delete task',
    message: `Remove "${task.title}" (${task.code}) and any attached files permanently?`,
    confirmLabel: 'Delete task',
    danger: true,
  });
  if (!confirmed) return;
  try {
    await apiRequest(`/api/tasks/${task.id}`, { method: 'DELETE' });
    toast('Task deleted.', 'success');
    await Promise.all([refreshTasks(), refreshStats(), refreshProjects()]);
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function openTaskEditor(taskId) {
  let detail;
  try {
    detail = await apiRequest(`/api/tasks/${taskId}`);
  } catch (err) {
    toast(err.message, 'error');
    return;
  }
  const task = detail.task;
  const attachments = detail.attachments || [];

  const titleInput = el('input', { class: 'input', type: 'text', maxlength: '160', value: task.title, required: true });
  const notesInput = el('textarea', { class: 'textarea', maxlength: '4000', placeholder: 'Notes are encrypted at rest with AES-256-GCM.' });
  notesInput.value = task.notes || '';
  const urlInput = el('input', { class: 'input', type: 'url', maxlength: '1000', value: task.referenceUrl || '', placeholder: 'https://example.com' });
  const dueInput = el('input', { class: 'input', type: 'date', value: task.dueDate || '' });
  const prioritySelect = el('select', { class: 'select' }, [
    el('option', { value: 'low', text: 'Low' }),
    el('option', { value: 'normal', text: 'Normal' }),
    el('option', { value: 'high', text: 'High' }),
  ]);
  prioritySelect.value = task.priority;

  const projectSelect = el('select', { class: 'select' }, [el('option', { value: '', text: 'No project' })]);
  for (const p of state.projects) {
    projectSelect.appendChild(el('option', { value: p.id, text: p.name }));
  }
  projectSelect.value = task.projectId || '';

  const attHost = el('div', { class: 'attachment-list' });
  const renderAttList = (items) => {
    clearNode(attHost);
    if (items.length === 0) {
      attHost.appendChild(el('div', { class: 'field-hint', text: 'No files attached.' }));
      return;
    }
    for (const a of items) {
      attHost.appendChild(
        el('div', { class: 'attachment-item' }, [
          el('div', {}, [
            el('div', { text: a.original_name }),
            el('div', { class: 'field-hint mono', text: formatBytes(a.size_bytes) }),
          ]),
          el('div', { class: 'row-inline' }, [
            el('a', {
              class: 'btn btn-secondary btn-sm',
              href: `/api/attachments/${encodeURIComponent(a.id)}/download`,
              text: 'Download',
            }),
            el('button', {
              type: 'button',
              class: 'icon-btn',
              'aria-label': `Remove ${a.original_name}`,
              on: {
                click: async () => {
                  try {
                    await apiRequest(`/api/attachments/${encodeURIComponent(a.id)}`, { method: 'DELETE' });
                    const refreshed = await apiRequest(`/api/tasks/${task.id}`);
                    renderAttList(refreshed.attachments || []);
                    refreshTasks();
                    toast('Attachment removed.', 'success');
                  } catch (err) {
                    toast(err.message, 'error');
                  }
                },
              },
            }, [icon('trash', 14)]),
          ]),
        ])
      );
    }
  };
  renderAttList(attachments);

  const fileInput = el('input', {
    class: 'input',
    type: 'file',
    accept: '.png,.jpg,.jpeg,.webp,.pdf,.txt',
  });
  const uploadBtn = el('button', {
    type: 'button',
    class: 'btn btn-secondary btn-sm',
    text: 'Upload file',
    on: {
      click: async () => {
        if (!fileInput.files || fileInput.files.length === 0) {
          toast('Choose a PNG, JPG, WEBP, PDF, or TXT file first.', 'error');
          return;
        }
        const formData = new FormData();
        formData.append('file', fileInput.files[0]);
        uploadBtn.disabled = true;
        try {
          await apiRequest(`/api/attachments/tasks/${task.id}`, { method: 'POST', body: formData });
          fileInput.value = '';
          const refreshed = await apiRequest(`/api/tasks/${task.id}`);
          renderAttList(refreshed.attachments || []);
          refreshTasks();
          toast('File uploaded and verified.', 'success');
        } catch (err) {
          toast(err.message, 'error');
        } finally {
          uploadBtn.disabled = false;
        }
      },
    },
  });

  const body = el('div', { class: 'auth-form' }, [
    el('div', { class: 'field' }, [el('label', { class: 'label', text: 'Title' }), titleInput]),
    el('div', { class: 'form-grid-2' }, [
      el('div', { class: 'field' }, [el('label', { class: 'label', text: 'Priority' }), prioritySelect]),
      el('div', { class: 'field' }, [el('label', { class: 'label', text: 'Due date' }), dueInput]),
    ]),
    el('div', { class: 'field' }, [el('label', { class: 'label', text: 'Project' }), projectSelect]),
    el('div', { class: 'field' }, [
      el('label', { class: 'label', text: 'Private notes (encrypted at rest)' }),
      notesInput,
    ]),
    el('div', { class: 'field' }, [
      el('label', { class: 'label', text: 'Reference URL' }),
      urlInput,
      task.referenceUrl
        ? el('a', {
            class: 'text-link field-hint',
            href: task.referenceUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            text: 'Open saved link in a new tab',
          })
        : el('span', { class: 'field-hint', text: 'Public http/https URLs only.' }),
    ]),
    el('div', { class: 'field' }, [
      el('label', { class: 'label', text: 'Attachments (PNG, JPG, WEBP, PDF, TXT up to 2 MB)' }),
      el('div', { class: 'row-inline' }, [fileInput, uploadBtn]),
      attHost,
    ]),
  ]);

  let modal;
  const saveBtn = el('button', {
    type: 'button',
    class: 'btn btn-primary',
    text: 'Save changes',
    on: {
      click: async () => {
        saveBtn.disabled = true;
        try {
          await apiRequest(`/api/tasks/${task.id}`, {
            method: 'PATCH',
            body: {
              title: titleInput.value.trim(),
              notes: notesInput.value,
              referenceUrl: urlInput.value.trim() || null,
              priority: prioritySelect.value,
              dueDate: dueInput.value || null,
              projectId: projectSelect.value || null,
            },
          });
          modal.close();
          toast('Task updated.', 'success');
          await Promise.all([refreshTasks(), refreshStats(), refreshProjects()]);
        } catch (err) {
          toast(err.message, 'error');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
  });

  modal = openModal({
    title: `Edit ${task.code}`,
    body,
    actions: [
      el('button', { type: 'button', class: 'btn btn-secondary', text: 'Cancel', on: { click: () => modal.close() } }),
      saveBtn,
    ],
  });
}

function openNewProjectModal() {
  const nameInput = el('input', { class: 'input', type: 'text', maxlength: '40', placeholder: 'e.g. Security audit' });
  const colorSelect = el('select', { class: 'select' }, [
    el('option', { value: 'moss', text: 'Moss' }),
    el('option', { value: 'slate', text: 'Slate' }),
    el('option', { value: 'amber', text: 'Amber' }),
    el('option', { value: 'rust', text: 'Rust' }),
    el('option', { value: 'stone', text: 'Stone' }),
  ]);

  let modal;
  const saveBtn = el('button', {
    type: 'button',
    class: 'btn btn-primary',
    text: 'Create project',
    on: {
      click: async () => {
        const name = nameInput.value.trim();
        if (!name) {
          toast('Enter a project name.', 'error');
          return;
        }
        saveBtn.disabled = true;
        try {
          await apiRequest('/api/projects', {
            method: 'POST',
            body: { name, colorKey: colorSelect.value },
          });
          modal.close();
          await refreshProjects();
          toast('Project created.', 'success');
        } catch (err) {
          toast(err.message, 'error');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
  });

  modal = openModal({
    title: 'New project',
    body: el('div', { class: 'auth-form' }, [
      el('div', { class: 'field' }, [el('label', { class: 'label', text: 'Name' }), nameInput]),
      el('div', { class: 'field' }, [el('label', { class: 'label', text: 'Color marker' }), colorSelect]),
    ]),
    actions: [
      el('button', { type: 'button', class: 'btn btn-secondary', text: 'Cancel', on: { click: () => modal.close() } }),
      saveBtn,
    ],
  });
  nameInput.focus();
}

async function init() {
  populateSidebarIcons();

  let session;
  try {
    session = await loadSession();
  } catch {
    window.location.assign('/login');
    return;
  }
  if (session.mfaPending) {
    window.location.assign('/mfa');
    return;
  }
  if (!session.authenticated) {
    window.location.assign('/login?next=/app');
    return;
  }

  state.user = session.user;
  if (state.user.themePreference === 'dark' || state.user.themePreference === 'light') {
    setTheme(state.user.themePreference);
  }

  const userEmail = document.getElementById('user-email');
  if (userEmail) userEmail.textContent = state.user.email;

  if (state.user.role === 'admin') {
    document.getElementById('admin-nav-link')?.classList.remove('hidden');
  }

  if (!state.user.emailVerified) {
    document.getElementById('verify-banner')?.classList.remove('hidden');
  }

  // Bind navigation views
  document.querySelectorAll('[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.view = btn.dataset.view;
      state.projectId = null;
      state.selectedIndex = -1;
      syncViewSelection();
      closeMobileSidebar();
      refreshTasks();
    });
  });

  document.getElementById('sidebar-toggle')?.addEventListener('click', openMobileSidebar);
  document.getElementById('sidebar-backdrop')?.addEventListener('click', closeMobileSidebar);
  document.getElementById('new-project-btn')?.addEventListener('click', openNewProjectModal);

  // Logout
  document.getElementById('logout-btn')?.addEventListener('click', async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    window.location.assign('/login');
  });

  // Search
  const searchInput = document.getElementById('search-input');
  let searchTimer;
  searchInput?.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.query = searchInput.value.trim();
      refreshTasks();
    }, 180);
  });

  // Sort
  const sortSelect = document.getElementById('sort-select');
  sortSelect?.addEventListener('change', () => {
    state.sort = sortSelect.value;
    refreshTasks();
  });

  // Quick add form
  const quickForm = document.getElementById('quick-add-form');
  const quickTitle = document.getElementById('quick-title');
  const quickPriority = document.getElementById('quick-priority');
  const quickDue = document.getElementById('quick-due');
  const quickProject = document.getElementById('quick-project');
  if (quickDue) quickDue.value = todayIso();

  quickForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = quickTitle.value.trim();
    if (!title) return;
    try {
      await apiRequest('/api/tasks', {
        method: 'POST',
        body: {
          title,
          priority: quickPriority.value,
          dueDate: quickDue.value || null,
          projectId: quickProject.value || null,
        },
      });
      quickTitle.value = '';
      toast('Task added.', 'success');
      await Promise.all([refreshTasks(), refreshStats(), refreshProjects()]);
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Keyboard shortcuts: N (new), / (search), J/K (select), X (toggle)
  document.addEventListener('keydown', (e) => {
    const tag = (e.target?.tagName || '').toLowerCase();
    if (['input', 'textarea', 'select'].includes(tag) || e.metaKey || e.ctrlKey || e.altKey) return;
    if (document.querySelector('.modal-backdrop')) return;

    if (e.key.toLowerCase() === 'n') {
      e.preventDefault();
      quickTitle?.focus();
    } else if (e.key === '/') {
      e.preventDefault();
      searchInput?.focus();
    } else if (e.key.toLowerCase() === 'j' && state.tasks.length > 0) {
      state.selectedIndex = Math.min(state.tasks.length - 1, state.selectedIndex + 1);
      renderTasks();
    } else if (e.key.toLowerCase() === 'k' && state.tasks.length > 0) {
      state.selectedIndex = Math.max(0, state.selectedIndex - 1);
      renderTasks();
    } else if (e.key.toLowerCase() === 'x' && state.selectedIndex >= 0 && state.tasks[state.selectedIndex]) {
      toggleTask(state.tasks[state.selectedIndex]);
    }
  });

  syncViewSelection();
  await Promise.all([refreshProjects(), refreshStats(), refreshTasks()]);
}

init();
