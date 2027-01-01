'use strict';
(function () {
  var app = document.getElementById('app');
  // Resolve the console mount point ('' at the site root, '/rd' behind a path prefix)
  // from the script URL so the same assets work both standalone and behind nginx.
  var API_BASE = (function () {
    try {
      var script = document.currentScript || document.querySelector('script[src$="console.js"]');
      if (!script) return '';
      var p = new URL(script.src, window.location.href).pathname;
      return p.replace(/\/assets\/console\.js$/, '');
    } catch (e) { return ''; }
  })();
  var TOKEN_KEY = 'rd_admin_token';
  var S = { token: localStorage.getItem(TOKEN_KEY) || '', me: null, route: 'overview', users: [], groups: [], book: null, deviceQ: { search: '', online: '' }, auditQ: { search: '', typ: '' } };
  var NAV = [
    ['overview', '概览'], ['devices', '设备'], ['users', '用户'], ['groups', '分组'],
    ['address-books', '通讯录'], ['audit', '审计日志'], ['relays', '中继服务器'],
    ['deploy', '部署令牌'], ['client', '客户端生成'], ['settings', '系统设置'], ['account', '账户安全']
  ];

  function esc(v) {
    return String(v == null ? '' : v).split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;').split('"').join('&quot;').split("'").join('&#39;');
  }
  function fmtTime(sec) {
    if (!sec) return '-';
    try { return new Date(sec * 1000).toLocaleString('zh-CN', { hour12: false }); } catch (e) { return String(sec); }
  }
  function toast(msg, isErr) {
    var t = document.getElementById('toast');
    if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; document.body.appendChild(t); }
    t.textContent = msg;
    t.className = 'toast show' + (isErr ? ' error' : '');
    clearTimeout(t._timer);
    t._timer = setTimeout(function () { t.className = 'toast' + (isErr ? ' error' : ''); }, 3200);
  }
  function closeModal(m) { if (m && m.parentNode) m.parentNode.removeChild(m); }
  function openModal(html, wide) {
    var m = document.createElement('div');
    m.className = 'modal-mask';
    m.innerHTML = '<div class="modal' + (wide ? ' wide' : '') + '">' + html + '</div>';
    m.addEventListener('click', function (e) { if (e.target === m) closeModal(m); });
    document.body.appendChild(m);
    return m;
  }
  function api(path, opts) {
    opts = opts || {};
    var headers = { 'Content-Type': 'application/json' };
    if (S.token) headers.Authorization = 'Bearer ' + S.token;
    var init = { method: opts.method || 'GET', headers: headers };
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
    return fetch(API_BASE + path, init).then(function (res) {
      return res.text().then(function (text) {
        var data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (e) { data = {}; }
        if (res.status === 401) {
          localStorage.removeItem(TOKEN_KEY); S.token = ''; S.me = null;
          renderLogin();
          throw new Error('登录已过期，请重新登录');
        }
        if (!res.ok) throw new Error(data.error || ('请求失败 (HTTP ' + res.status + ')'));
        return data;
      });
    });
  }
  function logout() {
    // Best-effort server-side revocation of the presented token, then clear
    // the local session regardless of the outcome.
    if (S.token) {
      try { fetch(API_BASE + '/api/logout', { method: 'POST', headers: { 'Authorization': 'Bearer ' + S.token } }); } catch (e) {}
    }
    localStorage.removeItem(TOKEN_KEY); S.token = ''; S.me = null; S.book = null;
    renderLogin();
  }
  function currentRoute() {
    var h = location.hash || '';
    if (h.indexOf('#/') === 0) h = h.substring(2);
    else if (h.charAt(0) === '#') h = h.substring(1);
    if (!h) return 'overview';
    var slash = h.indexOf('/');
    return slash >= 0 ? h.substring(0, slash) : h;
  }
  function go(route) { location.hash = '#/' + route; }
  function downloadText(filename, text, mime) {
    var blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(url); if (a.parentNode) a.parentNode.removeChild(a); }, 1000);
  }

  function renderLogin() {
    app.innerHTML =
      '<div class="login-wrap"><form class="login-card" id="login-form">' +
      '<h1>RustDesk 控制台</h1><p>自托管管理后台 · 请使用管理员账户登录</p>' +
      '<label class="field"><span>用户名</span><input id="login-user" autocomplete="username" value="admin" required></label>' +
      '<label class="field"><span>密码</span><input id="login-pass" type="password" autocomplete="current-password" required></label>' +
      '<label class="field" id="login-code-field" style="display:none"><span>两步验证码</span><input id="login-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label>' +
      '<button class="primary" type="submit" id="login-btn">登录</button><div class="err" id="login-err"></div>' +
      '</form></div>';
    var form = document.getElementById('login-form');
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var btn = document.getElementById('login-btn');
      var errEl = document.getElementById('login-err');
      btn.disabled = true; errEl.textContent = '';
      api('/api/admin/login', { method: 'POST', body: { username: document.getElementById('login-user').value.trim(), password: document.getElementById('login-pass').value, code: document.getElementById('login-code').value.trim() } })
        .then(function (data) {
          if (data.type === 'totp_required') {
            document.getElementById('login-code-field').style.display = '';
            document.getElementById('login-code').required = true;
            document.getElementById('login-code').focus();
            errEl.textContent = '请输入身份验证器中的 6 位验证码';
            btn.disabled = false;
            return;
          }
          S.token = data.access_token || data.token;
          localStorage.setItem(TOKEN_KEY, S.token);
          S.me = data.user;
          renderShell();
        })
        .catch(function (err) { btn.disabled = false; errEl.textContent = err.message; });
    });
  }

  function renderShell() {
    var navHtml = '';
    for (var i = 0; i < NAV.length; i++) {
      navHtml += '<button data-route="' + NAV[i][0] + '">' + esc(NAV[i][1]) + '</button>';
    }
    app.innerHTML =
      '<div class="layout"><aside class="side"><div class="brand"><span class="dot"></span>RustDesk 控制台</div>' +
      '<nav class="nav">' + navHtml + '</nav>' +
      '<div class="side-foot"><div class="me">' + esc(S.me ? (S.me.display_name || S.me.name) : '') + '</div>' +
      '<button class="link" id="btn-logout" style="color:#93c5fd;padding:0">退出登录</button></div></aside>' +
      '<div class="main"><div class="top"><h2 id="page-title"></h2><div id="top-actions" class="row"></div></div><div id="view"><div class="empty">加载中…</div></div></div></div>';
    var btns = app.querySelectorAll('.nav button');
    for (var j = 0; j < btns.length; j++) {
      btns[j].addEventListener('click', function () { S.book = null; go(this.getAttribute('data-route')); });
    }
    document.getElementById('btn-logout').addEventListener('click', logout);
    window.onhashchange = function () { S.book = null; renderRoute(); };
    renderRoute();
  }

  function setTitle(title, actionsHtml) {
    var t = document.getElementById('page-title');
    if (t) t.textContent = title;
    var a = document.getElementById('top-actions');
    if (a) a.innerHTML = actionsHtml || '';
  }
  function highlightNav() {
    var btns = app.querySelectorAll('.nav button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].className = btns[i].getAttribute('data-route') === S.route ? 'active' : '';
    }
  }
  function renderRoute() {
    S.route = currentRoute();
    highlightNav();
    var view = document.getElementById('view');
    if (!view) return;
    view.innerHTML = '<div class="empty">加载中…</div>';
    var fn = VIEWS[S.route] || VIEWS.overview;
    fn(view).catch(function (err) { toast(err.message, true); view.innerHTML = '<div class="empty">加载失败：' + esc(err.message) + '</div>'; });
  }
  function loadMeta(force) {
    if (!force && S.users.length && S.groups.length) return Promise.resolve();
    return Promise.all([api('/api/admin/users?pageSize=500'), api('/api/admin/groups')]).then(function (res) {
      S.users = res[0].data || []; S.groups = res[1].data || [];
    });
  }
  function badge(text, cls) { return '<span class="badge ' + (cls || '') + '">' + esc(text) + '</span>'; }
  function options(items, selected, valueKey, labelKey, blank) {
    var out = blank ? '<option value="">' + esc(blank) + '</option>' : '';
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      out += '<option value="' + esc(it[valueKey]) + '"' + (String(it[valueKey]) === String(selected) ? ' selected' : '') + '>' + esc(it[labelKey]) + '</option>';
    }
    return out;
  }

  var VIEWS = {};

  VIEWS.overview = function (view) {
    return api('/api/admin/overview').then(function (d) {
      setTitle('概览', '');
      var cards = [
        ['用户', d.users], ['设备', d.devices], ['在线设备', d.online], ['通讯录', d.address_books],
        ['分组', d.groups], ['启用中继', d.relays], ['审计记录', d.audit_logs]
      ];
      var html = '<div class="cards">';
      for (var i = 0; i < cards.length; i++) {
        html += '<div class="card"><div class="label">' + cards[i][0] + '</div><div class="value">' + esc(cards[i][1]) + '</div></div>';
      }
      html += '</div><div class="panel"><h3>最近操作</h3><div class="table-wrap"><table><thead><tr><th>时间</th><th>类型</th><th>动作</th><th>用户</th><th>设备/对端</th><th>IP</th><th>备注</th></tr></thead><tbody>';
      var rows = d.recent_audit || [];
      for (var r = 0; r < rows.length; r++) {
        var a = rows[r];
        html += '<tr><td>' + fmtTime(a.created_at) + '</td><td>' + esc(a.typ) + '</td><td>' + esc(a.action) + '</td><td>' + esc(a.user_name || '') + '</td><td class="mono">' + esc(a.peer_id || a.device_id || '') + '</td><td class="mono">' + esc(a.ip) + '</td><td>' + esc(a.note) + '</td></tr>';
      }
      if (!rows.length) html += '<tr><td colspan="7" class="empty">暂无记录</td></tr>';
      html += '</tbody></table></div></div>';
      html += '<div class="panel"><h3>控制台</h3><p class="muted" style="margin:0">版本 ' + esc(d.version) + '。客户端 API 与 Web 控制台共用同一端口（默认 21114），可通过反向代理启用 HTTPS。</p></div>';
      view.innerHTML = html;
    });
  };

  VIEWS.devices = function (view) {
    return loadMeta().then(function () {
      setTitle('设备', '<button class="primary" id="btn-refresh-dev">刷新</button>');
      return api('/api/admin/devices?pageSize=500&search=' + encodeURIComponent(S.deviceQ.search) + '&online=' + encodeURIComponent(S.deviceQ.online)).then(function (d) {
        var html = '<div class="panel"><div class="row">' +
          '<div class="grow"><input id="dev-search" placeholder="搜索 ID / 名称 / 主机名 / 用户" value="' + esc(S.deviceQ.search) + '"></div>' +
          '<select id="dev-online" style="width:150px"><option value="">全部状态</option><option value="true"' + (S.deviceQ.online === 'true' ? ' selected' : '') + '>在线</option><option value="false"' + (S.deviceQ.online === 'false' ? ' selected' : '') + '>离线</option></select>' +
          '<button id="dev-filter">筛选</button></div></div>';
        html += '<div class="panel"><h3>设备列表（' + d.total + '）</h3><div class="table-wrap"><table><thead><tr><th>ID</th><th>名称</th><th>系统</th><th>版本</th><th>状态</th><th>所属用户</th><th>分组</th><th>最后在线</th><th>操作</th></tr></thead><tbody>';
        var list = d.data || [];
        for (var i = 0; i < list.length; i++) {
          var x = list[i];
          html += '<tr><td class="mono">' + esc(x.id) + '</td><td>' + esc(x.name || x.hostname || '-') + '<div class="muted mono" style="font-size:11px">' + esc(x.hostname) + '</div></td>' +
            '<td>' + esc(x.os || x.platform || '-') + '</td><td>' + esc(x.version || '-') + '</td>' +
            '<td>' + (x.online ? badge('在线', 'ok') : badge('离线', 'off')) + (x.disabled ? ' ' + badge('已禁用', 'danger') : '') + '</td>' +
            '<td>' + esc(x.user_name || '-') + '</td><td>' + esc(x.group_name || '-') + '</td><td>' + fmtTime(x.last_seen) + '</td>' +
            '<td><button class="link" data-act="edit" data-id="' + esc(x.id) + '">编辑</button><button class="link danger" data-act="del" data-id="' + esc(x.id) + '">删除</button></td></tr>';
        }
        if (!list.length) html += '<tr><td colspan="9" class="empty">暂无设备</td></tr>';
        html += '</tbody></table></div></div>';
        view.innerHTML = html;
        document.getElementById('btn-refresh-dev').addEventListener('click', function () { renderRoute(); });
        document.getElementById('dev-filter').addEventListener('click', function () {
          S.deviceQ.search = document.getElementById('dev-search').value.trim();
          S.deviceQ.online = document.getElementById('dev-online').value;
          renderRoute();
        });
        var btns = view.querySelectorAll('button[data-act]');
        for (var b = 0; b < btns.length; b++) {
          btns[b].addEventListener('click', function () {
            var id = this.getAttribute('data-id');
            var dev = list.filter(function (z) { return z.id === id; })[0];
            if (this.getAttribute('data-act') === 'del') {
              if (!confirm('确定删除设备 ' + id + '？此操作不可撤销。')) return;
              api('/api/admin/devices/' + encodeURIComponent(id), { method: 'DELETE' }).then(function () { toast('已删除'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
            } else { deviceModal(dev); }
          });
        }
      });
    });
  };

  function deviceModal(dev) {
    var m = openModal(
      '<h3>编辑设备 ' + esc(dev.id) + '</h3>' +
      '<label class="field"><span>显示名称</span><input id="dev-name" value="' + esc(dev.name) + '"></label>' +
      '<label class="field"><span>主机名</span><input id="dev-host" value="' + esc(dev.hostname) + '"></label>' +
      '<label class="field"><span>备注</span><input id="dev-note" value="' + esc(dev.note) + '"></label>' +
      '<div class="row"><label class="field grow"><span>所属用户</span><select id="dev-user">' + options(S.users, dev.user_id, 'id', 'name', '（未分配）') + '</select></label>' +
      '<label class="field grow"><span>分组</span><select id="dev-group">' + options(S.groups, dev.group_id, 'id', 'name', '（未分组）') + '</select></label></div>' +
      '<label class="field"><span>设备策略（JSON，随心跳下发）</span><textarea id="dev-strategy">' + esc(JSON.stringify(dev.strategy || {}, null, 2)) + '</textarea></label>' +
      '<label class="checks"><input type="checkbox" id="dev-disabled"' + (dev.disabled ? ' checked' : '') + '><span>禁用该设备</span></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">保存</button></div>', true);
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      var strategy;
      try { strategy = JSON.parse(m.querySelector('#dev-strategy').value || '{}'); } catch (e) { toast('策略 JSON 格式错误', true); return; }
      var body = {
        name: m.querySelector('#dev-name').value.trim(),
        hostname: m.querySelector('#dev-host').value.trim(),
        note: m.querySelector('#dev-note').value.trim(),
        disabled: m.querySelector('#dev-disabled').checked,
        user_id: m.querySelector('#dev-user').value ? Number(m.querySelector('#dev-user').value) : null,
        group_id: m.querySelector('#dev-group').value ? Number(m.querySelector('#dev-group').value) : null
      };
      api('/api/admin/devices/' + encodeURIComponent(dev.id), { method: 'PUT', body: body }).then(function () {
        return api('/api/admin/devices/' + encodeURIComponent(dev.id) + '/strategy', { method: 'POST', body: { strategy: strategy } });
      }).then(function () { closeModal(m); toast('设备已更新'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
    });
  }

  VIEWS.users = function (view) {
    return Promise.all([loadMeta(true), api('/api/admin/users?pageSize=500')]).then(function (res) {
      var d = res[1];
      setTitle('用户', '<button class="primary" id="btn-new-user">新建用户</button>');
      var html = '<div class="panel"><h3>用户列表（' + d.total + '）</h3><div class="table-wrap"><table><thead><tr><th>ID</th><th>用户名</th><th>显示名称</th><th>邮箱</th><th>角色</th><th>状态</th><th>分组</th><th>认证</th><th>操作</th></tr></thead><tbody>';
      var list = d.data || [];
      var gmap = {};
      for (var g = 0; g < S.groups.length; g++) gmap[S.groups[g].id] = S.groups[g].name;
      for (var i = 0; i < list.length; i++) {
        var u = list[i];
        var gnames = (u.groups || []).map(function (id) { return gmap[id] || ('#' + id); }).join('、');
        var auth = [u.oidc ? 'OIDC' : '', u.ldap ? 'LDAP' : '', u.totp_enabled ? '2FA' : ''].filter(Boolean).join(' / ') || '密码';
        html += '<tr><td>' + esc(u.id) + '</td><td>' + esc(u.name) + '</td><td>' + esc(u.display_name) + '</td><td>' + esc(u.email) + '</td>' +
          '<td>' + (u.is_admin ? badge('管理员', 'warn') : '普通用户') + '</td><td>' + (u.status === 1 ? badge('正常', 'ok') : badge('已禁用', 'danger')) + '</td>' +
          '<td>' + esc(gnames || '-') + '</td><td>' + esc(auth) + '</td>' +
          '<td><button class="link" data-uact="edit" data-id="' + u.id + '">编辑</button><button class="link" data-uact="pw" data-id="' + u.id + '">重置密码</button>' +
          (u.totp_enabled ? '<button class="link" data-uact="2fa" data-id="' + u.id + '">重置 2FA</button>' : '<button class="link" data-uact="setup2fa" data-id="' + u.id + '">启用 2FA</button>') +
          (S.me && u.id !== S.me.id ? '<button class="link danger" data-uact="del" data-id="' + u.id + '">删除</button>' : '') + '</td></tr>';
      }
      if (!list.length) html += '<tr><td colspan="9" class="empty">暂无用户</td></tr>';
      html += '</tbody></table></div></div>';
      view.innerHTML = html;
      document.getElementById('btn-new-user').addEventListener('click', function () { userModal(null); });
      var btns = view.querySelectorAll('button[data-uact]');
      for (var b = 0; b < btns.length; b++) {
        btns[b].addEventListener('click', function () {
          var id = Number(this.getAttribute('data-id'));
          var user = list.filter(function (z) { return z.id === id; })[0];
          var act = this.getAttribute('data-uact');
          if (act === 'edit') userModal(user);
          else if (act === 'pw') resetPasswordModal(user);
          else if (act === 'setup2fa') setupUser2faModal(user);
          else if (act === '2fa') {
            if (!confirm('确定重置用户 ' + user.name + ' 的双因素认证？')) return;
            api('/api/admin/users/' + id + '/2fa', { method: 'POST' }).then(function () { toast('已重置 2FA'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
          } else if (act === 'del') {
            if (!confirm('确定删除用户 ' + user.name + '？其个人通讯录也会被删除。')) return;
            api('/api/admin/users/' + id, { method: 'DELETE' }).then(function () { toast('已删除'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
          }
        });
      }
    });
  };

  function userModal(user) {
    var editing = !!user;
    var groupHtml = '';
    var selected = editing ? (user.groups || []) : [];
    for (var i = 0; i < S.groups.length; i++) {
      var g = S.groups[i];
      groupHtml += '<label><input type="checkbox" value="' + g.id + '"' + (selected.indexOf(g.id) >= 0 ? ' checked' : '') + '>' + esc(g.name) + '</label>';
    }
    var m = openModal(
      '<h3>' + (editing ? '编辑用户' : '新建用户') + '</h3>' +
      '<label class="field"><span>用户名</span><input id="u-name" value="' + esc(editing ? user.name : '') + '"' + (editing ? ' disabled' : '') + '></label>' +
      '<label class="field"><span>显示名称</span><input id="u-display" value="' + esc(editing ? user.display_name : '') + '"></label>' +
      '<label class="field"><span>邮箱</span><input id="u-email" value="' + esc(editing ? user.email : '') + '"></label>' +
      (editing ? '' : '<label class="field"><span>初始密码（至少 4 位）</span><input id="u-pass" type="password" autocomplete="new-password"></label>') +
      '<label class="field"><span>备注</span><input id="u-note" value="' + esc(editing ? user.note : '') + '"></label>' +
      '<div class="row"><label class="checks"><input type="checkbox" id="u-admin"' + (editing && user.is_admin ? ' checked' : '') + '><span>管理员</span></label>' +
      '<label class="checks"><input type="checkbox" id="u-active"' + (!editing || user.status === 1 ? ' checked' : '') + '><span>启用</span></label></div>' +
      '<label class="field" style="margin-top:12px"><span>所属分组</span><div class="checks">' + (groupHtml || '<span class="muted">暂无分组</span>') + '</div></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">保存</button></div>', true);
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      var ids = [];
      var boxes = m.querySelectorAll('.checks input[type=checkbox][value]');
      for (var k = 0; k < boxes.length; k++) if (boxes[k].checked) ids.push(Number(boxes[k].value));
      var body = {
        display_name: m.querySelector('#u-display').value.trim(),
        email: m.querySelector('#u-email').value.trim(),
        note: m.querySelector('#u-note').value.trim(),
        is_admin: m.querySelector('#u-admin').checked,
        status: m.querySelector('#u-active').checked ? 1 : 0,
        groups: ids
      };
      var req;
      if (editing) req = api('/api/admin/users/' + user.id, { method: 'PUT', body: body });
      else {
        body.name = m.querySelector('#u-name').value.trim();
        body.password = m.querySelector('#u-pass').value;
        req = api('/api/admin/users', { method: 'POST', body: body });
      }
      req.then(function () { closeModal(m); toast('已保存'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
    });
  }

  function setupUser2faModal(user) {
    api('/api/admin/users/' + user.id + '/2fa/setup', { method: 'POST' }).then(function (d) {
      var m = openModal(
        '<h3>为用户 ' + esc(user.name) + ' 启用 2FA</h3>' +
        '<p class="muted">请让用户在认证器应用中添加以下密钥，然后输入 6 位验证码。</p>' +
        '<div class="secret">' + esc(d.secret) + '</div>' +
        '<p class="muted" style="margin-top:10px">otpauth 链接：</p><div class="pre">' + esc(d.otpauth_url) + '</div>' +
        '<label class="field" style="margin-top:10px"><span>6 位验证码</span><input id="su-code" placeholder="6 位验证码"></label>' +
        '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">启用</button></div>');
      m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
      m.querySelector('#save').addEventListener('click', function () {
        api('/api/admin/users/' + user.id + '/2fa/enable', { method: 'POST', body: { code: m.querySelector('#su-code').value.trim() } })
          .then(function () { closeModal(m); toast('双因素认证已启用'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
      });
    }).catch(function (e) { toast(e.message, true); });
  }

  function resetPasswordModal(user) {
    var m = openModal(
      '<h3>重置密码：' + esc(user.name) + '</h3>' +
      '<label class="field"><span>新密码（至少 4 位）</span><input id="rp-pass" type="password" autocomplete="new-password"></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">重置</button></div>');
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      api('/api/admin/users/' + user.id + '/password', { method: 'POST', body: { password: m.querySelector('#rp-pass').value } })
        .then(function () { closeModal(m); toast('密码已重置'); }).catch(function (e) { toast(e.message, true); });
    });
  }

  VIEWS.groups = function (view) {
    return Promise.all([loadMeta(true), api('/api/admin/groups')]).then(function (res) {
      var d = res[1];
      setTitle('分组', '<button class="primary" id="btn-new-group">新建分组</button>');
      var names = {};
      for (var i = 0; i < S.users.length; i++) names[S.users[i].id] = S.users[i].name;
      var list = d.data || [];
      var html = '<div class="panel"><h3>分组列表（' + d.total + '）</h3><div class="table-wrap"><table><thead><tr><th>ID</th><th>名称</th><th>备注</th><th>成员</th><th>操作</th></tr></thead><tbody>';
      for (var r = 0; r < list.length; r++) {
        var g = list[r];
        var members = (g.user_ids || []).map(function (id) { return names[id] || ('#' + id); }).join('、');
        html += '<tr><td>' + g.id + '</td><td>' + esc(g.name) + '</td><td>' + esc(g.note) + '</td><td>' + esc(members || '-') + '</td>' +
          '<td><button class="link" data-gact="edit" data-id="' + g.id + '">编辑</button><button class="link danger" data-gact="del" data-id="' + g.id + '">删除</button></td></tr>';
      }
      if (!list.length) html += '<tr><td colspan="5" class="empty">暂无分组</td></tr>';
      html += '</tbody></table></div></div>';
      view.innerHTML = html;
      document.getElementById('btn-new-group').addEventListener('click', function () { groupModal(null); });
      var btns = view.querySelectorAll('button[data-gact]');
      for (var b = 0; b < btns.length; b++) {
        btns[b].addEventListener('click', function () {
          var id = Number(this.getAttribute('data-id'));
          var g = list.filter(function (z) { return z.id === id; })[0];
          if (this.getAttribute('data-gact') === 'edit') groupModal(g);
          else {
            if (!confirm('确定删除分组 ' + g.name + '？')) return;
            api('/api/admin/groups/' + id, { method: 'DELETE' }).then(function () { toast('已删除'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
          }
        });
      }
    });
  };

  function groupModal(group) {
    var editing = !!group;
    var selected = editing ? (group.user_ids || []) : [];
    var checks = '';
    for (var i = 0; i < S.users.length; i++) {
      var u = S.users[i];
      checks += '<label><input type="checkbox" value="' + u.id + '"' + (selected.indexOf(u.id) >= 0 ? ' checked' : '') + '>' + esc(u.name) + '</label>';
    }
    var m = openModal(
      '<h3>' + (editing ? '编辑分组' : '新建分组') + '</h3>' +
      '<label class="field"><span>名称</span><input id="g-name" value="' + esc(editing ? group.name : '') + '"></label>' +
      '<label class="field"><span>备注</span><input id="g-note" value="' + esc(editing ? group.note : '') + '"></label>' +
      '<label class="field"><span>成员</span><div class="checks">' + (checks || '<span class="muted">暂无用户</span>') + '</div></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">保存</button></div>', true);
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      var ids = [];
      var boxes = m.querySelectorAll('.checks input:checked');
      for (var k = 0; k < boxes.length; k++) ids.push(Number(boxes[k].value));
      var body = { name: m.querySelector('#g-name').value.trim(), note: m.querySelector('#g-note').value.trim(), user_ids: ids };
      var req = editing ? api('/api/admin/groups/' + group.id, { method: 'PUT', body: body }) : api('/api/admin/groups', { method: 'POST', body: body });
      req.then(function () { closeModal(m); toast('已保存'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
    });
  }

  VIEWS['address-books'] = function (view) {
    return loadMeta().then(function () {
      if (S.book) return renderBookDetail(view);
      return api('/api/admin/address-books').then(function (d) {
        setTitle('通讯录', '<button class="primary" id="btn-new-ab">新建通讯录</button>');
        var list = d.data || [];
        var html = '<div class="panel"><h3>通讯录列表（' + d.total + '）</h3><div class="table-wrap"><table><thead><tr><th>名称</th><th>所有者</th><th>类型</th><th>地址数</th><th>共享数</th><th>权限</th><th>更新时间</th><th>操作</th></tr></thead><tbody>';
        for (var i = 0; i < list.length; i++) {
          var b = list[i];
          html += '<tr><td>' + esc(b.name) + '</td><td>' + esc(b.owner_name || b.owner || '-') + '</td><td>' + (b.personal ? badge('个人', 'ok') : badge('共享', '')) + '</td>' +
            '<td>' + b.peers_count + '</td><td>' + b.shares_count + '</td><td>' + ruleLabel(b.rule) + '</td><td>' + fmtTime(b.updated_at) + '</td>' +
            '<td><button class="link" data-bact="open" data-guid="' + esc(b.guid) + '">管理</button>' +
            (b.personal ? '' : '<button class="link" data-bact="edit" data-guid="' + esc(b.guid) + '">编辑</button><button class="link danger" data-bact="del" data-guid="' + esc(b.guid) + '">删除</button>') + '</td></tr>';
        }
        if (!list.length) html += '<tr><td colspan="8" class="empty">暂无通讯录</td></tr>';
        html += '</tbody></table></div></div>';
        view.innerHTML = html;
        document.getElementById('btn-new-ab').addEventListener('click', function () { bookModal(null); });
        var btns = view.querySelectorAll('button[data-bact]');
        for (var k = 0; k < btns.length; k++) {
          btns[k].addEventListener('click', function () {
            var guid = this.getAttribute('data-guid');
            var b = list.filter(function (z) { return z.guid === guid; })[0];
            var act = this.getAttribute('data-bact');
            if (act === 'open') { S.book = guid; renderRoute(); }
            else if (act === 'edit') bookModal(b);
            else {
              if (!confirm('确定删除通讯录 ' + b.name + '？其中的设备地址也会被删除。')) return;
              api('/api/admin/address-books/' + encodeURIComponent(guid), { method: 'DELETE' }).then(function () { toast('已删除'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
            }
          });
        }
      });
    });
  };

  function ruleLabel(r) {
    return r === 3 ? '完全控制' : r === 2 ? '可编辑' : r === 1 ? '只读' : '无权限';
  }
  function bookModal(book) {
    var editing = !!book;
    var m = openModal(
      '<h3>' + (editing ? '编辑通讯录' : '新建通讯录') + '</h3>' +
      '<label class="field"><span>名称</span><input id="b-name" value="' + esc(editing ? book.name : '') + '"></label>' +
      '<label class="field"><span>备注</span><input id="b-note" value="' + esc(editing ? book.note : '') + '"></label>' +
      '<label class="field"><span>所有者</span><select id="b-owner">' + options(S.users, editing ? book.owner_user_id : '', 'id', 'name', '（无所有者 / 组织共享）') + '</select></label>' +
      '<label class="field"><span>默认权限</span><select id="b-rule"><option value="1"' + (editing && book.rule === 1 ? ' selected' : '') + '>只读</option><option value="2"' + (editing && book.rule === 2 ? ' selected' : '') + '>可编辑</option><option value="3"' + (!editing || book.rule === 3 ? ' selected' : '') + '>完全控制</option></select></label>' +
      '<label class="checks"><input type="checkbox" id="b-shared"' + (editing && book.shared ? ' checked' : '') + '><span>共享通讯录</span></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">保存</button></div>');
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      var body = {
        name: m.querySelector('#b-name').value.trim(), note: m.querySelector('#b-note').value.trim(),
        owner_user_id: m.querySelector('#b-owner').value ? Number(m.querySelector('#b-owner').value) : 0,
        rule: Number(m.querySelector('#b-rule').value), shared: m.querySelector('#b-shared').checked
      };
      var req = editing ? api('/api/admin/address-books/' + encodeURIComponent(book.guid), { method: 'PUT', body: body }) : api('/api/admin/address-books', { method: 'POST', body: body });
      req.then(function () { closeModal(m); toast('已保存'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
    });
  }

  function renderBookDetail(view) {
    return api('/api/admin/address-books/' + encodeURIComponent(S.book)).then(function (b) {
      setTitle(b.name, '<button id="btn-back-ab">返回列表</button><button class="primary" id="btn-add-peer">添加设备</button>');
      var html = '<div class="panel"><h3>基本信息</h3><div class="row muted">GUID：<span class="mono">' + esc(b.guid) + '</span> ｜ 所有者：' + esc(b.owner_name || '-') + ' ｜ 默认权限：' + ruleLabel(b.rule) + ' ｜ 备注：' + esc(b.note || '-') + '</div></div>';
      html += '<div class="panel"><h3>设备地址（' + (b.peers || []).length + '）</h3><div class="table-wrap"><table><thead><tr><th>ID</th><th>别名</th><th>主机名</th><th>平台</th><th>标签</th><th>备注</th><th>密码</th><th>操作</th></tr></thead><tbody>';
      var peers = b.peers || [];
      for (var i = 0; i < peers.length; i++) {
        var p = peers[i];
        html += '<tr><td class="mono">' + esc(p.id) + '</td><td>' + esc(p.alias) + '</td><td>' + esc(p.hostname) + '</td><td>' + esc(p.platform) + '</td>' +
          '<td>' + esc((p.tags || []).join('、')) + '</td><td>' + esc(p.note) + '</td><td>' + (p.password ? badge('已保存', 'ok') : '-') + '</td>' +
          '<td><button class="link" data-pact="edit" data-id="' + esc(p.id) + '">编辑</button><button class="link danger" data-pact="del" data-id="' + esc(p.id) + '">移除</button></td></tr>';
      }
      if (!peers.length) html += '<tr><td colspan="8" class="empty">暂无设备地址</td></tr>';
      html += '</tbody></table></div></div>';
      html += '<div class="panel"><h3>共享（' + (b.shares || []).length + '）</h3><div class="table-wrap"><table><thead><tr><th>类型</th><th>对象</th><th>权限</th><th>操作</th></tr></thead><tbody>';
      var shares = b.shares || [];
      for (var s = 0; s < shares.length; s++) {
        var sh = shares[s];
        var target = sh.subject_type === 'user' ? (userName(sh.subject_id)) : (groupName(sh.subject_id));
        html += '<tr><td>' + (sh.subject_type === 'user' ? '用户' : '分组') + '</td><td>' + esc(target) + '</td><td>' + ruleLabel(sh.rule) + '</td>' +
          '<td><button class="link danger" data-sact="del" data-type="' + esc(sh.subject_type) + '" data-id="' + sh.subject_id + '">移除</button></td></tr>';
      }
      if (!shares.length) html += '<tr><td colspan="4" class="empty">尚未共享</td></tr>';
      html += '</tbody></table><div class="row" style="margin-top:14px"><select id="share-type" style="width:110px"><option value="user">用户</option><option value="group">分组</option></select><select id="share-target" class="grow"></select><select id="share-rule" style="width:130px"><option value="1">只读</option><option value="2">可编辑</option><option value="3">完全控制</option></select><button id="btn-share">添加共享</button></div></div>';
      view.innerHTML = html;
      document.getElementById('btn-back-ab').addEventListener('click', function () { S.book = null; renderRoute(); });
      document.getElementById('btn-add-peer').addEventListener('click', function () { peerModal(b, null); });
      fillShareTargets();
      document.getElementById('share-type').addEventListener('change', fillShareTargets);
      document.getElementById('btn-share').addEventListener('click', function () {
        var type = document.getElementById('share-type').value;
        var target = document.getElementById('share-target').value;
        if (!target) { toast('请选择共享对象', true); return; }
        api('/api/admin/address-books/' + encodeURIComponent(b.guid) + '/shares', { method: 'POST', body: { subject_type: type, subject_id: Number(target), rule: Number(document.getElementById('share-rule').value) } })
          .then(function () { toast('已共享'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
      });
      var pbtns = view.querySelectorAll('button[data-pact]');
      for (var k = 0; k < pbtns.length; k++) {
        pbtns[k].addEventListener('click', function () {
          var id = this.getAttribute('data-id');
          var p = peers.filter(function (z) { return z.id === id; })[0];
          if (this.getAttribute('data-pact') === 'edit') peerModal(b, p);
          else {
            if (!confirm('确定移除设备 ' + id + '？')) return;
            api('/api/admin/address-books/' + encodeURIComponent(b.guid) + '/peers?id=' + encodeURIComponent(id), { method: 'DELETE' })
              .then(function () { toast('已移除'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
          }
        });
      }
      var sbtns = view.querySelectorAll('button[data-sact]');
      for (var t = 0; t < sbtns.length; t++) {
        sbtns[t].addEventListener('click', function () {
          api('/api/admin/address-books/' + encodeURIComponent(b.guid) + '/shares/remove', { method: 'POST', body: { subject_type: this.getAttribute('data-type'), subject_id: Number(this.getAttribute('data-id')) } })
            .then(function () { toast('已移除共享'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
        });
      }
    });
  }
  function userName(id) { for (var i = 0; i < S.users.length; i++) if (S.users[i].id === id) return S.users[i].name; return '#' + id; }
  function groupName(id) { for (var i = 0; i < S.groups.length; i++) if (S.groups[i].id === id) return S.groups[i].name; return '#' + id; }
  function fillShareTargets() {
    var type = document.getElementById('share-type').value;
    var sel = document.getElementById('share-target');
    var list = type === 'user' ? S.users : S.groups;
    var html = '';
    for (var i = 0; i < list.length; i++) html += '<option value="' + list[i].id + '">' + esc(list[i].name) + '</option>';
    sel.innerHTML = html || '<option value="">（无可用对象）</option>';
  }
  function peerModal(book, peer) {
    var editing = !!peer;
    var m = openModal(
      '<h3>' + (editing ? '编辑设备地址' : '添加设备地址') + '</h3>' +
      '<div class="row"><label class="field grow"><span>设备 ID（必填）</span><input id="p-id" value="' + esc(editing ? peer.id : '') + '"' + (editing ? ' disabled' : '') + '></label>' +
      '<label class="field grow"><span>别名</span><input id="p-alias" value="' + esc(editing ? peer.alias : '') + '"></label></div>' +
      '<label class="field"><span>密码</span><input id="p-pass" value="' + esc(editing ? peer.password : '') + '"></label>' +
      '<label class="field"><span>连接哈希（可选）</span><input id="p-hash" value="' + esc(editing ? peer.hash : '') + '"></label>' +
      '<div class="row"><label class="field grow"><span>用户名</span><input id="p-user" value="' + esc(editing ? peer.username : '') + '"></label>' +
      '<label class="field grow"><span>主机名</span><input id="p-host" value="' + esc(editing ? peer.hostname : '') + '"></label></div>' +
      '<div class="row"><label class="field grow"><span>平台</span><input id="p-platform" value="' + esc(editing ? peer.platform : '') + '"></label>' +
      '<label class="field grow"><span>标签（逗号分隔）</span><input id="p-tags" value="' + esc(editing ? (peer.tags || []).join(', ') : '') + '"></label></div>' +
      '<label class="field"><span>备注</span><input id="p-note" value="' + esc(editing ? peer.note : '') + '"></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">保存</button></div>', true);
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      var tags = m.querySelector('#p-tags').value.split(',').map(function (x) { return x.trim(); }).filter(Boolean);
      var body = {
        id: m.querySelector('#p-id').value.trim(), alias: m.querySelector('#p-alias').value.trim(),
        password: m.querySelector('#p-pass').value, hash: m.querySelector('#p-hash').value.trim(),
        username: m.querySelector('#p-user').value.trim(), hostname: m.querySelector('#p-host').value.trim(),
        platform: m.querySelector('#p-platform').value.trim(), note: m.querySelector('#p-note').value.trim(), tags: tags
      };
      if (!body.id) { toast('设备 ID 必填', true); return; }
      var req;
      if (editing) {
        delete body.id;
        req = api('/api/admin/address-books/' + encodeURIComponent(book.guid) + '/peers/' + encodeURIComponent(peer.id), { method: 'PUT', body: body });
      } else {
        req = api('/api/admin/address-books/' + encodeURIComponent(book.guid) + '/peers', { method: 'POST', body: body });
      }
      req.then(function () { closeModal(m); toast('已保存'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
    });
  }

  VIEWS.audit = function (view) {
    setTitle('审计日志', '');
    return api('/api/admin/audit?pageSize=300&search=' + encodeURIComponent(S.auditQ.search) + '&typ=' + encodeURIComponent(S.auditQ.typ)).then(function (d) {
      var html = '<div class="panel"><div class="row">' +
        '<div class="grow"><input id="audit-search" placeholder="搜索日志" value="' + esc(S.auditQ.search) + '"></div>' +
        '<select id="audit-typ" style="width:150px"><option value="">全部类型</option><option value="login"' + (S.auditQ.typ === 'login' ? ' selected' : '') + '>login</option><option value="conn"' + (S.auditQ.typ === 'conn' ? ' selected' : '') + '>conn</option><option value="file"' + (S.auditQ.typ === 'file' ? ' selected' : '') + '>file</option><option value="ab"' + (S.auditQ.typ === 'ab' ? ' selected' : '') + '>ab</option></select>' +
        '<button id="audit-filter">筛选</button></div></div>' +
        '<div class="panel"><h3>记录（' + d.total + '）</h3><div class="table-wrap"><table><thead><tr><th>时间</th><th>类型</th><th>动作</th><th>用户</th><th>设备</th><th>对端</th><th>IP</th><th>备注</th><th>详情</th></tr></thead><tbody>';
      var list = d.data || [];
      for (var i = 0; i < list.length; i++) {
        var a = list[i];
        html += '<tr><td>' + fmtTime(a.created_at) + '</td><td>' + esc(a.typ) + '</td><td>' + esc(a.action) + '</td><td>' + esc(a.user_name || '') + '</td>' +
          '<td class="mono">' + esc(a.device_id || '') + '</td><td class="mono">' + esc(a.peer_id || '') + '</td><td class="mono">' + esc(a.ip) + '</td><td>' + esc(a.note) + '</td>' +
          '<td><button class="link" data-detail="' + i + '">查看</button></td></tr>';
      }
      if (!list.length) html += '<tr><td colspan="9" class="empty">暂无记录</td></tr>';
      html += '</tbody></table></div></div>';
      view.innerHTML = html;
      document.getElementById('audit-filter').addEventListener('click', function () {
        S.auditQ.search = document.getElementById('audit-search').value.trim();
        S.auditQ.typ = document.getElementById('audit-typ').value;
        renderRoute();
      });
      var btns = view.querySelectorAll('button[data-detail]');
      for (var b = 0; b < btns.length; b++) {
        btns[b].addEventListener('click', function () {
          var a = list[Number(this.getAttribute('data-detail'))];
          var m = openModal('<h3>日志详情</h3><div class="pre">' + esc(JSON.stringify(a, null, 2)) + '</div><div class="modal-foot"><button id="close">关闭</button></div>', true);
          m.querySelector('#close').addEventListener('click', function () { closeModal(m); });
        });
      }
    });
  };

  VIEWS.relays = function (view) {
    setTitle('中继服务器', '<button class="primary" id="btn-new-relay">添加中继</button>');
    return api('/api/admin/relays').then(function (d) {
      var list = d.data || [];
      var html = '<div class="panel"><p class="muted" style="margin-top:0">启用的中继会同步到设置项 relay_servers，供客户端在无法直连时转发连接。</p>' +
        '<div class="table-wrap"><table><thead><tr><th>ID</th><th>主机</th><th>端口</th><th>区域</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead><tbody>';
      for (var i = 0; i < list.length; i++) {
        var r = list[i];
        html += '<tr><td>' + r.id + '</td><td class="mono">' + esc(r.host) + '</td><td>' + r.port + '</td><td>' + esc(r.region || '-') + '</td>' +
          '<td>' + (r.enabled ? badge('启用', 'ok') : badge('停用', 'off')) + '</td><td>' + fmtTime(r.created_at) + '</td>' +
          '<td><button class="link" data-ract="edit" data-id="' + r.id + '">编辑</button><button class="link danger" data-ract="del" data-id="' + r.id + '">删除</button></td></tr>';
      }
      if (!list.length) html += '<tr><td colspan="7" class="empty">暂无中继服务器</td></tr>';
      html += '</tbody></table></div></div>';
      view.innerHTML = html;
      document.getElementById('btn-new-relay').addEventListener('click', function () { relayModal(null); });
      var btns = view.querySelectorAll('button[data-ract]');
      for (var b = 0; b < btns.length; b++) {
        btns[b].addEventListener('click', function () {
          var id = Number(this.getAttribute('data-id'));
          var r = list.filter(function (z) { return z.id === id; })[0];
          if (this.getAttribute('data-ract') === 'edit') relayModal(r);
          else {
            if (!confirm('确定删除中继 ' + r.host + '？')) return;
            api('/api/admin/relays/' + id, { method: 'DELETE' }).then(function () { toast('已删除'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
          }
        });
      }
    });
  };
  function relayModal(relay) {
    var editing = !!relay;
    var m = openModal(
      '<h3>' + (editing ? '编辑中继' : '添加中继') + '</h3>' +
      '<label class="field"><span>主机名或 IP</span><input id="r-host" value="' + esc(editing ? relay.host : '') + '"></label>' +
      '<div class="row"><label class="field grow"><span>端口</span><input id="r-port" type="number" value="' + (editing ? relay.port : 21117) + '"></label>' +
      '<label class="field grow"><span>区域（可选）</span><input id="r-region" value="' + esc(editing ? relay.region : '') + '"></label></div>' +
      '<label class="checks"><input type="checkbox" id="r-enabled"' + (!editing || relay.enabled ? ' checked' : '') + '><span>启用</span></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">保存</button></div>');
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      var body = { host: m.querySelector('#r-host').value.trim(), port: Number(m.querySelector('#r-port').value || 21117), region: m.querySelector('#r-region').value.trim(), enabled: m.querySelector('#r-enabled').checked };
      var req = editing ? api('/api/admin/relays/' + relay.id, { method: 'PUT', body: body }) : api('/api/admin/relays', { method: 'POST', body: body });
      req.then(function () { closeModal(m); toast('已保存'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
    });
  }

  VIEWS.deploy = function (view) {
    setTitle('部署令牌', '<button class="primary" id="btn-new-token">生成令牌</button>');
    return api('/api/admin/deploy-tokens').then(function (d) {
      var list = d.data || [];
      var html = '<div class="panel"><p class="muted" style="margin-top:0">部署令牌用于客户端 / 设备预注册（device_deploy、device_cli 接口），令牌只显示一次。</p>' +
        '<div class="table-wrap"><table><thead><tr><th>ID</th><th>名称</th><th>创建时间</th><th>过期时间</th><th>状态</th><th>操作</th></tr></thead><tbody>';
      for (var i = 0; i < list.length; i++) {
        var t = list[i];
        var st = t.revoked ? badge('已撤销', 'danger') : (t.expired ? badge('已过期', 'off') : badge('有效', 'ok'));
        html += '<tr><td>' + t.id + '</td><td>' + esc(t.name || '-') + '</td><td>' + fmtTime(t.created_at) + '</td><td>' + fmtTime(t.expires_at) + '</td><td>' + st + '</td>' +
          '<td>' + (t.revoked ? '' : '<button class="link danger" data-tact="revoke" data-id="' + t.id + '">撤销</button>') + '</td></tr>';
      }
      if (!list.length) html += '<tr><td colspan="6" class="empty">暂无令牌</td></tr>';
      html += '</tbody></table></div></div>';
      view.innerHTML = html;
      document.getElementById('btn-new-token').addEventListener('click', function () { tokenModal(); });
      var btns = view.querySelectorAll('button[data-tact]');
      for (var b = 0; b < btns.length; b++) {
        btns[b].addEventListener('click', function () {
          if (!confirm('确定撤销该令牌？')) return;
          api('/api/admin/deploy-tokens/' + this.getAttribute('data-id') + '/revoke', { method: 'POST' }).then(function () { toast('已撤销'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
        });
      }
    });
  };
  function tokenModal() {
    var m = openModal(
      '<h3>生成部署令牌</h3>' +
      '<label class="field"><span>名称</span><input id="t-name" placeholder="例如：办公电脑预注册"></label>' +
      '<label class="field"><span>有效期（天）</span><input id="t-days" type="number" value="30" min="1" max="3650"></label>' +
      '<div class="modal-foot"><button id="cancel">取消</button><button class="primary" id="save">生成</button></div>');
    m.querySelector('#cancel').addEventListener('click', function () { closeModal(m); });
    m.querySelector('#save').addEventListener('click', function () {
      api('/api/admin/deploy-tokens', { method: 'POST', body: { name: m.querySelector('#t-name').value.trim(), expires_in_days: Number(m.querySelector('#t-days').value || 30) } })
        .then(function (d) {
          closeModal(m);
          var m2 = openModal(
            '<h3>令牌已生成</h3><p class="muted">请立即复制并妥善保存，关闭后将无法再次查看。</p>' +
            '<div class="secret">' + esc(d.token) + '</div>' +
            '<div class="modal-foot"><button id="copy">复制</button><button class="primary" id="ok">我已保存</button></div>');
          m2.querySelector('#copy').addEventListener('click', function () {
            if (navigator.clipboard) navigator.clipboard.writeText(d.token).then(function () { toast('已复制'); }, function () { toast('复制失败，请手动复制', true); });
            else toast('请手动复制', true);
          });
          m2.querySelector('#ok').addEventListener('click', function () { closeModal(m2); renderRoute(); });
        })
        .catch(function (e) { toast(e.message, true); });
    });
  }

  VIEWS.client = function (view) {
    setTitle('客户端生成', '');
    var html = '<div class="panel"><h3>自托管客户端配置</h3><p class="muted">生成可预置服务器地址、中继、API 与公钥的配置脚本。Windows 便携版通过文件名识别配置；Linux / macOS 通过 rustdesk --option 写入，需要本机已安装官方客户端。</p>' +
      '<div class="row"><label class="field grow"><span>服务器地址（ID / 中继主机）</span><input id="g-server" placeholder="desk.example.com"></label>' +
      '<label class="field grow"><span>中继地址（留空与服务器相同）</span><input id="g-relay" placeholder="relay.example.com"></label></div>' +
      '<div class="row"><label class="field grow"><span>API 地址</span><input id="g-api" placeholder="https://desk.example.com"></label>' +
      '<label class="field grow"><span>客户端名称标识（字母、数字、.-_）</span><input id="g-name" placeholder="Company"></label></div>' +
      '<div class="row"><button class="primary" id="g-run">生成配置</button><span class="muted" id="g-msg"></span></div></div>' +
      '<div id="g-result"></div>';
    view.innerHTML = html;
    function copy(text) { if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () { toast('已复制'); }, function () { toast('复制失败，请手动复制', true); }); else toast('请手动复制', true); }
    function fill(d) {
      document.getElementById('g-server').value = d.server || '';
      document.getElementById('g-relay').value = d.relay || '';
      document.getElementById('g-api').value = d.api || '';
      document.getElementById('g-name').value = d.name || '';
      var r = document.getElementById('g-result');
      r.innerHTML = '<div class="panel"><h3>Windows 便携版</h3><p class="muted">' + esc(d.windows.rename_note) + '</p>' +
        '<div class="pre mono">' + esc(d.windows.portable_filename) + '</div>' +
        '<div class="row" style="margin-top:10px"><button id="g-copy-win">复制文件名</button></div>' +
        '<h3 style="margin-top:18px">Windows 选项脚本（PowerShell）</h3><div class="pre">' + esc(d.windows.options_script) + '</div>' +
        '<div class="row" style="margin-top:10px"><button id="g-dl-ps1">下载 windows-options.ps1</button><button id="g-copy-ps1">复制</button></div></div>' +
        '<div class="panel"><h3>Linux</h3><div class="pre">' + esc(d.linux.script) + '</div>' +
        '<div class="row" style="margin-top:10px"><button id="g-dl-linux">下载 ' + esc(d.linux.filename) + '</button><button id="g-copy-linux">复制</button></div></div>' +
        '<div class="panel"><h3>macOS</h3><div class="pre">' + esc(d.macos.script) + '</div>' +
        '<div class="row" style="margin-top:10px"><button id="g-dl-macos">下载 ' + esc(d.macos.filename) + '</button><button id="g-copy-macos">复制</button></div>' +
        '<p class="muted" style="margin-bottom:0">' + esc(d.note) + (d.has_key ? '' : ' 当前服务端未提供公钥，客户端可能无法连接；请在服务器设置 RUSTDESK_PUBLIC_KEY 或放置 id_ed25519.pub。') + '</p></div>';
      document.getElementById('g-copy-win').addEventListener('click', function () { copy(d.windows.portable_filename); });
      document.getElementById('g-copy-ps1').addEventListener('click', function () { copy(d.windows.options_script); });
      document.getElementById('g-copy-linux').addEventListener('click', function () { copy(d.linux.script); });
      document.getElementById('g-copy-macos').addEventListener('click', function () { copy(d.macos.script); });
      document.getElementById('g-dl-ps1').addEventListener('click', function () { downloadText('windows-options.ps1', d.windows.options_script); });
      document.getElementById('g-dl-linux').addEventListener('click', function () { downloadText(d.linux.filename, d.linux.script); });
      document.getElementById('g-dl-macos').addEventListener('click', function () { downloadText(d.macos.filename, d.macos.script); });
    }
    function load() {
      var msg = document.getElementById('g-msg');
      msg.textContent = '生成中…';
      var params = [];
      ['server', 'relay', 'api', 'name'].forEach(function (k) {
        var v = document.getElementById('g-' + k).value.trim();
        if (v) params.push(k + '=' + encodeURIComponent(v));
      });
      return api('/api/admin/client-generator' + (params.length ? '?' + params.join('&') : '')).then(function (d) { msg.textContent = ''; fill(d); })
        .catch(function (e) { msg.textContent = ''; toast(e.message, true); });
    }
    document.getElementById('g-run').addEventListener('click', load);
    return load();
  };

  VIEWS.settings = function (view) {
    setTitle('系统设置', '');
    return api('/api/admin/settings').then(function (s) {
      var html = '<div class="panel"><h3>常规</h3>' +
        '<label class="field"><span>站点名称</span><input id="s-site" value="' + esc(s.site_name || '') + '"></label>' +
        '<div class="row"><label class="field grow"><span>单个通讯录最大地址数</span><input id="s-max" type="number" min="1" max="100000" value="' + esc(s.max_peer_one_ab || 1000) + '"></label>' +
        '<label class="checks" style="margin-top:18px"><input type="checkbox" id="s-reg"' + (s.allow_registration ? ' checked' : '') + '><span>允许自主注册</span></label></div></div>';
      html += '<div class="panel"><h3>客户端默认策略（strategy JSON）</h3><label class="field"><span>对象格式，例如 {"config_options":{},"extra":{}}</span><textarea id="s-strategy" style="min-height:130px">' + esc(JSON.stringify(s.strategy || {}, null, 2)) + '</textarea></label></div>';
      html += '<div class="panel"><h3>OIDC 身份提供商（JSON 数组）</h3><label class="field"><span>每项字段：name、enabled、issuer 或 authorization_endpoint/token_endpoint/userinfo_endpoint、client_id、client_secret、scopes、redirect_uri（可选）</span><textarea id="s-oidc" style="min-height:150px">' + esc(JSON.stringify(s.oidc_providers || [], null, 2)) + '</textarea></label>' +
        '<p class="muted" style="margin:0">回调地址：<span class="mono">https://你的服务地址/api/oidc/callback</span>（需与提供商配置一致）。客户端登录选项会自动显示已启用的提供商。</p></div>';
      html += '<div class="panel"><h3>LDAP 目录（JSON 对象）</h3><label class="field"><span>字段：enabled、host、port、base_dn、bind_dn、bind_password、user_filter（{0} 为用户名占位）、use_tls、starttls、username_attr、email_attr、display_name_attr</span><textarea id="s-ldap" style="min-height:150px">' + esc(JSON.stringify(s.ldap || {}, null, 2)) + '</textarea></label></div>';
      html += '<div class="row"><button class="primary" id="s-save">保存设置</button><button id="s-reload">重新加载</button></div>';
      view.innerHTML = html;
      document.getElementById('s-reload').addEventListener('click', function () { renderRoute(); });
      document.getElementById('s-save').addEventListener('click', function () {
        var strategy, oidc, ldap;
        try { strategy = JSON.parse(document.getElementById('s-strategy').value || '{}'); } catch (e) { toast('策略 JSON 格式错误', true); return; }
        try { oidc = JSON.parse(document.getElementById('s-oidc').value || '[]'); } catch (e) { toast('OIDC JSON 格式错误', true); return; }
        try { ldap = JSON.parse(document.getElementById('s-ldap').value || '{}'); } catch (e) { toast('LDAP JSON 格式错误', true); return; }
        if (!oidc || oidc.constructor !== Array) { toast('OIDC 配置必须是数组', true); return; }
        if (!ldap || ldap.constructor !== Object) { toast('LDAP 配置必须是对象', true); return; }
        api('/api/admin/settings', { method: 'PUT', body: {
          site_name: document.getElementById('s-site').value.trim(),
          allow_registration: document.getElementById('s-reg').checked,
          max_peer_one_ab: Number(document.getElementById('s-max').value || 1000),
          strategy: strategy, oidc_providers: oidc, ldap: ldap
        } }).then(function () { toast('设置已保存'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
      });
    });
  };

  VIEWS.account = function (view) {
    setTitle('账户安全', '');
    return api('/api/admin/me').then(function (me) {
      S.me = me;
      var html = '<div class="panel"><h3>当前账户</h3><div class="row muted">用户名：<b>' + esc(me.name) + '</b> ｜ 显示名称：' + esc(me.display_name) + ' ｜ 邮箱：' + esc(me.email || '-') + ' ｜ 角色：管理员</div></div>';
      html += '<div class="panel"><h3>修改密码</h3>' +
        '<label class="field"><span>当前密码</span><input id="a-old" type="password" autocomplete="current-password"></label>' +
        '<label class="field"><span>新密码（至少 4 位）</span><input id="a-new" type="password" autocomplete="new-password"></label>' +
        '<button class="primary" id="a-change">修改密码</button></div>';
      html += '<div class="panel"><h3>双因素认证（TOTP）</h3>';
      if (me.totp_enabled) {
        html += '<p class="muted">已启用。禁用时需要验证码或当前密码。</p>' +
          '<label class="field"><span>验证码（或使用密码）</span><input id="a-code" placeholder="6 位验证码"></label>' +
          '<label class="field"><span>当前密码（可选）</span><input id="a-pw" type="password"></label>' +
          '<button class="danger" id="a-disable">禁用双因素认证</button>';
      } else {
        html += '<p class="muted">未启用。点击生成密钥后，将密钥添加到认证器应用并输入 6 位验证码完成启用。</p>' +
          '<button class="primary" id="a-setup">生成 TOTP 密钥</button><div id="a-setup-box" style="margin-top:14px"></div>';
      }
      html += '</div>';
      view.innerHTML = html;
      document.getElementById('a-change').addEventListener('click', function () {
        api('/api/admin/me/password', { method: 'POST', body: { oldPassword: document.getElementById('a-old').value, newPassword: document.getElementById('a-new').value } })
          .then(function () { toast('密码已修改'); document.getElementById('a-old').value = ''; document.getElementById('a-new').value = ''; }).catch(function (e) { toast(e.message, true); });
      });
      if (me.totp_enabled) {
        document.getElementById('a-disable').addEventListener('click', function () {
          if (!confirm('确定禁用双因素认证？')) return;
          api('/api/admin/me/2fa/disable', { method: 'POST', body: { code: document.getElementById('a-code').value.trim(), password: document.getElementById('a-pw').value } })
            .then(function () { toast('已禁用'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
        });
      } else {
        document.getElementById('a-setup').addEventListener('click', function () {
          api('/api/admin/me/2fa/setup', { method: 'POST' }).then(function (d) {
            var box = document.getElementById('a-setup-box');
            box.innerHTML = '<p class="muted">密钥（手动添加到认证器）：</p><div class="secret">' + esc(d.secret) + '</div>' +
              '<p class="muted" style="margin-top:10px">otpauth 链接：</p><div class="pre">' + esc(d.otpauth_url) + '</div>' +
              '<div class="row" style="margin-top:10px"><div class="grow"><input id="a-enable-code" placeholder="6 位验证码"></div><button class="primary" id="a-enable">启用</button></div>';
            document.getElementById('a-enable').addEventListener('click', function () {
              api('/api/admin/me/2fa/enable', { method: 'POST', body: { code: document.getElementById('a-enable-code').value.trim() } })
                .then(function () { toast('双因素认证已启用'); renderRoute(); }).catch(function (e) { toast(e.message, true); });
            });
          }).catch(function (e) { toast(e.message, true); });
        });
      }
    });
  };

  if (S.token) {
    api('/api/admin/me').then(function (me) { S.me = me; renderShell(); }).catch(function () { logout(); });
  } else {
    renderLogin();
  }
})();
