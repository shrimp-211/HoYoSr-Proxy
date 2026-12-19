// SPDX-License-Identifier: MPL-2.0
'use strict';
const el = id => document.getElementById(id);
let token = '';
let pending = false;
let timer;
function notify(message) {
  clearTimeout(timer);
  el('notice').textContent = message;
  timer = setTimeout(() => { el('notice').textContent = ''; }, 4000);
}
function describe(server) {
  if (server.protocol === 'direct') return '直连 · 无上游代理';
  const scopes = { all: '全部流量', matched: '仅匹配规则', unmatched: '仅未匹配流量' };
  return server.protocol.toUpperCase() + ' 代理 · ' + scopes[server.scope];
}
function confirmSwitch(server) {
  if (pending) return;
  el('next').textContent = server.name;
  const dialog = el('confirm');
  if (typeof dialog.showModal !== 'function') {
    if (window.confirm('切换到「' + server.name + '」并断开现有隧道？')) load(server.id);
    return;
  }
  dialog.returnValue = '';
  dialog.onclose = () => {
    if (dialog.returnValue === 'yes') load(server.id);
  };
  dialog.showModal();
}
function render(data) {
  const selected = data.servers.find(s => s.id === data.active);
  el('name').textContent = selected.name;
  el('route').textContent = describe(selected);
  el('address').textContent = data.address;
  el('device').textContent = data.client;
  el('remember').textContent = data.remember ? '重启后保留' : '仅本次运行';
  el('connections').textContent = data.connections;
  el('count').textContent = data.servers.length + ' 个可选';
  el('list').textContent = '';
  el('list').append(...data.servers.map((server, i) => {
    const current = server.id === data.active;
    const button = document.createElement('button');
    button.className = current ? 'row current' : 'row';
    button.disabled = current;
    const index = document.createElement('span');
    index.className = 'index';
    index.textContent = String(i + 1).padStart(2, '0');
    const label = document.createElement('span');
    label.className = 'text';
    label.textContent = server.name;
    const sub = document.createElement('small');
    sub.textContent = describe(server);
    label.append(sub);
    const tag = document.createElement('span');
    tag.className = 'tag';
    tag.textContent = current ? '使用中' : '切换 →';
    button.append(index, label, tag);
    button.onclick = () => confirmSwitch(server);
    return button;
  }));
  el('dashboard').hidden = false;
  el('login').hidden = true;
}
async function load(id) {
  if (pending) return;
  pending = true;
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), 10000);
  el('refresh').disabled = true;
  try {
    const headers = { 'X-HoYoSr': 'panel' };
    if (token) headers.Authorization = 'Bearer ' + token;
    const res = await fetch(id ? '/api/select/' + id : '/api/status', {
      method: id ? 'POST' : 'GET', headers, redirect: 'error', cache: 'no-store',
      signal: controller.signal,
    });
    if (res.status === 401) {
      el('dashboard').hidden = true;
      el('login').hidden = false;
      notify(token ? '令牌无效，请重试' : '');
      token = '';
      return;
    }
    if (!res.ok) throw new Error();
    const data = await res.json();
    render(data);
    notify(id ? '已切换，请重新连接应用' : '');
  } catch {
    notify('无法确认状态，请检查连接后刷新');
  } finally {
    clearTimeout(deadline);
    pending = false;
    el('refresh').disabled = false;
  }
}
el('auth').onsubmit = e => {
  e.preventDefault();
  token = el('token').value;
  el('token').value = '';
  load();
};
el('refresh').onclick = () => load();
el('copy').onclick = async () => {
  const node = el('address');
  try {
    await navigator.clipboard.writeText(node.textContent);
  } catch {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    if (!document.execCommand('copy')) return notify('请长按地址复制');
  }
  notify('已复制代理地址');
};
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && !el('dashboard').hidden) load();
});
load();
