/* FiberHome CPE Center — Shared Web/PWA SPA */
(function () {
  const { fmtBytes, fmtBps, dualLineChart, stackedBarChart, donutChart } = window.CpeCharts;

  const state = {
    page: 'overview',
    range: 'today',
    sortKey: 'totalBytes',
    sortDir: -1,
    trafficRows: [],
    trafficTotals: {},
    speedTxHist: [],
    speedRxHist: [],
    speedLabels: [],
    onlineDevices: [],
    smsThreads: [],
    activeSmsPhone: '',
    modalMac: '',
    hourlyDay: '',
    hourlyUserPickedDay: false,
    hourlyData: null,
    hourlySelectedHour: -1,
    modalChartMode: 'hourly',
    modalHourlyDay: '',
    modalDailyHist: [],
    rqStartMs: 0,
    rqEndMs: 0,
    rqPreset: '1800',
    rqInited: false,
    rqSeq: 0,
    wtTarget: 'start',
    wtH: 0,
    wtM: 0,
    wtS: 0,
    wtInited: false,
    flowMac: '',
    flowRange: 'today',
    flowGroupBy: 'app',
    flowQuery: '',
    flowDrilled: false,
    flowSeq: 0,
    flowSearchTimer: null,
    diagTimer: null,
    pollTimer: null,
  };

  const PAGE_TITLES = {
    overview: '总览监控',
    traffic: '设备流量审计',
    devices: '终端管理',
    signal: '5G 信号 & SIM',
    sms: '短信中心',
    control: 'CPE 深度管理',
    settings: '设置 & OpenWrt 探针',
  };

  const NR_BANDS = ['1', '3', '5', '8', '28', '38', '40', '41', '75', '77', '78', '79'];
  const LTE_BANDS = ['1', '3', '5', '7', '8', '20', '28', '34', '38', '39', '40', '41'];

  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function fmtDur(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}天 ${h}小时 ${m}分`;
    if (h > 0) return `${h}小时 ${m}分`;
    return `${m}分 ${s % 60}秒`;
  }

  function localTodayStr() {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
  }

  function fmtTime(ts) {
    if (!ts) return '-';
    const d = new Date(Number(ts));
    return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise((resolve, reject) => {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        if (ok) resolve();
        else reject(new Error('浏览器拒绝复制'));
      } catch (e) {
        reject(e);
      }
    });
  }

  function toast(msg, type = '') {
    const wrap = $('toastWrap');
    const el = document.createElement('div');
    el.className = 'toast ' + type;
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function fmtUptime(val) {
    if (val === null || val === undefined || val === '' || val === '-') return '-';
    const num = Number(val);
    if (Number.isFinite(num) && num >= 0) return fmtDur(num);
    return String(val);
  }

  function bindAsync(el, event, fn) {
    if (!el) return;
    el[event] = async (ev) => {
      try {
        if ('disabled' in el) el.disabled = true;
        await fn(ev);
      } catch (e) {
        toast('操作失败: ' + (e.message || e), 'err');
      } finally {
        if ('disabled' in el) el.disabled = false;
      }
    };
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  // ---------- Theme & Navigation ----------
  function initTheme() {
    const saved = localStorage.getItem('cpe_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
    $('btnTheme').onclick = () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('cpe_theme', next);
    };
  }

  function switchPage(page) {
    state.page = page;
    document.querySelectorAll('.section').forEach((s) => s.classList.toggle('active', s.id === `sec-${page}`));
    document.querySelectorAll('[data-nav]').forEach((b) => b.classList.toggle('active', b.dataset.nav === page));
    $('pageTitle').textContent = PAGE_TITLES[page] || page;
    loadPage(page);
  }

  async function loadPage(page, silent = false) {
    try {
      if (page === 'overview') await loadOverview();
      else if (page === 'traffic') await loadTraffic();
      else if (page === 'devices') await loadOnlineDevices();
      else if (page === 'signal') await loadSignalPage();
      else if (page === 'sms') await loadSms();
      else if (page === 'control') await loadControlPane(document.querySelector('#ctrlTabs .tab.active')?.dataset.ctab || 'mobile');
      else if (page === 'settings') await loadSettings();
    } catch (e) {
      console.warn('loadPage error:', page, e.message);
      if (!silent) toast(`加载失败: ${e.message || e}`, 'err');
    }
  }

  // ---------- Status Bar ----------
  async function loadStatus() {
    try {
      const st = await api('/api/status');
      const pill = $('cpeStatusPill');
      pill.className = 'pill ' + (st.state === 'ONLINE' ? 'online' : st.state === 'STANDBY_POWER_OFF' ? 'standby' : 'error');
      const labelMap = {
        ONLINE: 'CPE 在线采集中',
        STANDBY_POWER_OFF: '熄灯断电待机',
        AUTH_ERROR: '认证失败',
        CONFLICT_COOLDOWN: '后台占用退避',
        CONNECTING: '正在连接 CPE',
      };
      $('cpeStatusText').textContent = labelMap[st.state] || st.state || '未知';
      $('authSetupBanner').style.display = st.state === 'AUTH_ERROR' ? 'block' : 'none';
      const srcMap = {
        cpe_api: 'LG6151M API',
        openwrt_push: 'OpenWrt 精确模式',
        hybrid: '混合模式',
      };
      $('sourcePill').textContent = srcMap[st.sourceMode] || st.sourceMode || 'LG6151M API';
      if (st.lanUrl) $('sbLanUrl').textContent = `局域网: ${st.lanUrl}`;
      if (st.lastSampleTs) $('sbLastUpdate').textContent = `最近采样: ${fmtTime(st.lastSampleTs)}`;
      if (st.unreadSms > 0) {
        $('smsBadge').style.display = 'inline-block';
        $('smsBadge').textContent = st.unreadSms;
      } else {
        $('smsBadge').style.display = 'none';
      }
      if (st.model) $('sbModel').textContent = `${st.model} · ${st.firmware || '5G CPE'}`;
    } catch (e) {
      $('cpeStatusPill').className = 'pill error';
      $('cpeStatusText').textContent = '服务离线';
    }
  }

  // ---------- 1. Overview ----------
  async function loadOverview() {
    const sum = await api('/api/traffic/summary');
    const cpe = sum.cpe || {};
    const txToday = Number(cpe.todayTx || 0);
    const rxToday = Number(cpe.todayRx || 0);
    const totToday = Number(cpe.todayTotal || txToday + rxToday);
    $('ovTodayTotal').textContent = fmtBytes(totToday);
    $('ovTodayTx').textContent = fmtBytes(txToday);
    $('ovTodayRx').textContent = fmtBytes(rxToday);
    if (sum.todayLimitBytes > 0) {
      const pct = Math.min(100, (totToday / sum.todayLimitBytes) * 100);
      $('ovTodayPct').textContent = `${pct.toFixed(1)}%`;
      $('ovTodayBar').className = 'progress' + (pct >= 85 ? ' warn' : '');
      $('ovTodayBar').firstElementChild.style.width = `${pct}%`;
    } else {
      $('ovTodayPct').textContent = '未设上限';
      $('ovTodayBar').firstElementChild.style.width = '18%';
    }

    const txMonth = Number(cpe.monthTx || 0);
    const rxMonth = Number(cpe.monthRx || 0);
    const totMonth = Number(cpe.monthTotal || txMonth + rxMonth);
    $('ovMonthLabel').textContent = `本账单月流量 (每月${cpe.monthStartDay || 1}日)`;
    $('ovMonthTotal').textContent = fmtBytes(totMonth);
    $('ovMonthTx').textContent = fmtBytes(txMonth);
    $('ovMonthRx').textContent = fmtBytes(rxMonth);
    if (sum.monthLimitBytes > 0) {
      const pct = Math.min(100, (totMonth / sum.monthLimitBytes) * 100);
      $('ovMonthPct').textContent = `${pct.toFixed(1)}%`;
      $('ovMonthBar').className = 'progress' + (pct >= 85 ? ' warn' : '');
      $('ovMonthBar').firstElementChild.style.width = `${pct}%`;
    } else {
      $('ovMonthPct').textContent = '本月累计';
      $('ovMonthBar').firstElementChild.style.width = '28%';
    }

    const liveUpBps = Number(sum.liveTxBps || 0);
    const liveDnBps = Number(sum.liveRxBps || 0);
    $('ovLiveDown').textContent = fmtBps(liveDnBps);
    $('ovLiveUp').textContent = fmtBps(liveUpBps);
    $('ovOnlineCnt').textContent = `${sum.onlineCount || 0} 在线`;
    $('ovWanIp').textContent = `WAN: ${sum.wanIp || '-'}`;

    // Signal snapshot
    const sig = sum.signal || {};
    $('ovModeTag').textContent = sig.workMode || sum.networkMode || '-';
    $('ovRsrp').textContent = sig.rsrp ? `${sig.rsrp} dBm` : '-';
    $('ovSinr').textContent = sig.sinr ? `${sig.sinr} dB` : '-';
    $('ovBand').textContent = sig.band ? `N${sig.band}` : '-';
    $('ovTemp').textContent = sum.tempC ? `${Number(sum.tempC).toFixed(1)} ℃` : '-';
    $('ovUptime').textContent = `运行时间: ${fmtUptime(sum.uptime)}`;

    // Live speed ring buffer
    const lbl = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    if (Array.isArray(sum.speedHistory) && sum.speedHistory.length >= 2 && state.speedLabels.length === 0) {
      state.speedTxHist = sum.speedHistory.map((p) => p.txBps);
      state.speedRxHist = sum.speedHistory.map((p) => p.rxBps);
      state.speedLabels = sum.speedHistory.map((p) => new Date(p.ts).toLocaleTimeString('zh-CN', { hour12: false }));
    } else {
      state.speedTxHist.push(liveUpBps);
      state.speedRxHist.push(liveDnBps);
      state.speedLabels.push(lbl);
      if (state.speedTxHist.length > 40) {
        state.speedTxHist.shift();
        state.speedRxHist.shift();
        state.speedLabels.shift();
      }
    }
    dualLineChart($('chartLiveSpeed'), state.speedTxHist, state.speedRxHist, { labels: state.speedLabels, height: 220 });

    // Top consumers donut (month)
    const devRes = await api('/api/traffic/devices?range=month');
    const donutItems = (devRes.devices || [])
      .filter((d) => !d.isUnattributed)
      .slice(0, 6)
      .map((d) => ({ label: d.alias || d.devName || d.hostName || d.mac, value: d.totalBytes }));
    donutChart($('chartTopDonut'), donutItems);

    // Active devices list
    const onl = (sum.activeDevices || []).slice(0, 8);
    if (!onl.length) {
      $('ovActiveList').innerHTML = '<div class="empty">当前暂无在线终端</div>';
    } else {
      $('ovActiveList').innerHTML = onl.map((d) => `
        <div class="event-item" style="align-items:center;cursor:pointer" data-open-mac="${esc(d.mac)}">
          <div style="flex:1;min-width:0">
            <div style="font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(d.alias || d.devName || d.hostName || d.mac)}</div>
            <div class="dev-meta">${esc(d.ip || '-')} · ${esc(d.mac)}</div>
          </div>
          <div style="text-align:right;font-size:11.5px;white-space:nowrap;font-variant-numeric:tabular-nums">
            <div class="c-up">↑ ${fmtBps(d.upBps || 0)}</div>
            <div class="c-down">↓ ${fmtBps(d.downBps || 0)}</div>
          </div>
        </div>`).join('');
      $('ovActiveList').querySelectorAll('[data-open-mac]').forEach((el) => {
        el.onclick = () => openDeviceModal(el.dataset.openMac);
      });
    }

    // Power events
    const evs = sum.events || [];
    if (!evs.length) {
      $('ovEventList').innerHTML = '<div class="empty">暂无断电/恢复事件</div>';
    } else {
      $('ovEventList').innerHTML = evs.slice(0, 12).map((e) => {
        const cls = e.eventType === 'POWER_OFF' ? 'amber' : e.eventType === 'POWER_ON' ? 'green' : e.eventType === 'ALERT' ? 'red' : 'blue';
        return `<div class="event-item"><span class="tag ${cls}">${esc(e.eventType)}</span><span style="flex:1">${esc(e.message)}</span><span class="event-time">${fmtTime(e.ts)}</span></div>`;
      }).join('');
    }
  }

  // ---------- 2. Traffic Analytics ----------
  async function loadTraffic() {
    let qs = `range=${encodeURIComponent(state.range)}`;
    if (state.range === 'custom') {
      const s = $('tfStart').value, e = $('tfEnd').value;
      if (s && e) qs += `&start=${encodeURIComponent(s)}&end=${encodeURIComponent(e)}`;
    }
    const [data, daily, cpeCfg, wifiStat] = await Promise.all([
      api(`/api/traffic/devices?${qs}`),
      api('/api/traffic/daily?days=14'),
      api('/api/traffic/cpe-settings').catch(() => ({})),
      api('/api/traffic/wifi-stats').catch(() => ({ ssids: [] })),
      loadTrafficHourly(),
      loadRangeTraffic(),
      loadTrafficFlows(),
    ]);

    const t = data.totals || {};
    const cpeOff = data.cpeOfficial || {};
    const offTx = state.range === 'today' ? Number(cpeOff.todayTx || 0) : state.range === 'month' ? Number(cpeOff.monthTx || 0) : Number(t.officialTx || 0);
    const offRx = state.range === 'today' ? Number(cpeOff.todayRx || 0) : state.range === 'month' ? Number(cpeOff.monthRx || 0) : Number(t.officialRx || 0);
    const offTot = state.range === 'today' ? Number(cpeOff.todayTotal || offTx + offRx) : state.range === 'month' ? Number(cpeOff.monthTotal || offTx + offRx) : Number(t.officialTotal || 0);
    $('tfSumTx').textContent = fmtBytes(t.attributedTx || 0);
    $('tfSumRx').textContent = fmtBytes(t.attributedRx || 0);
    $('tfSumAll').textContent = fmtBytes(t.attributedTotal || 0);
    $('tfUnattrInfo').textContent = `未归属/短突发: ${fmtBytes((t.unattributedTx || 0) + (t.unattributedRx || 0))}`;
    $('tfOfficialTotal').textContent = fmtBytes(offTot || t.officialTotal || 0);
    $('tfSumTxCpe').textContent = `官方总上传: ${fmtBytes(offTx || t.officialTx || 0)}`;
    $('tfSumRxCpe').textContent = `官方总下载: ${fmtBytes(offRx || t.officialRx || 0)}`;
    const denom = offTot > 0 ? offTot : (t.officialTotal || 0);
    const cov = denom > 0 ? ((t.attributedTotal / denom) * 100).toFixed(1) : '100.0';
    $('tfCoverage').textContent = `本平台覆盖率: ${cov}%`;

    state.trafficRows = data.devices || [];
    state.trafficTotals = t;
    renderTrafficTable(t);

    const chartItems = (daily.days || []).map((d) => ({
      label: String(d.day).slice(5),
      txBytes: d.txBytes,
      rxBytes: d.rxBytes,
    }));
    stackedBarChart($('chartDailyStack'), chartItems, { height: 240 });

    if (cpeCfg && Object.keys(cpeCfg).length) {
      $('ctDaySwitch').checked = String(cpeCfg.DayTrafficSwitch) === '1';
      $('ctDayMb').value = cpeCfg.dayLimitMb ?? '';
      $('ctMonthSwitch').checked = String(cpeCfg.MonthTrafficSwitch) === '1';
      $('ctMonthGb').value = cpeCfg.monthLimitGb ?? '';
      $('ctStartDay').value = cpeCfg.MonthStartDay ?? 1;
    }

    const ssids = wifiStat.ssids || [];
    if (ssids.length) {
      $('wifiStatList').innerHTML = ssids.map((s) => `
        <div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border)">
          <span>${esc(s.ssid || s.name)} ${String(s.enable) === '1' ? '<span class="tag green">开</span>' : '<span class="tag">关</span>'}</span>
          <span style="font-variant-numeric:tabular-nums">↑ ${fmtBytes(s.txBytes)} / ↓ ${fmtBytes(s.rxBytes)}</span>
        </div>`).join('');
    } else {
      $('wifiStatList').textContent = '暂无 Wi-Fi 统计数据';
    }
  }

  function pad2(n) { return String(n).padStart(2, '0'); }

  function formatDatePart(ms) {
    const d = new Date(ms);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  }

  function formatHmsPart(ms) {
    const d = new Date(ms);
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function applyRangePreset(preset) {
    const now = new Date();
    now.setMilliseconds(0);
    state.rqEndMs = now.getTime();
    if (preset === 'today') {
      const z = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0, 0, 0);
      state.rqStartMs = z.getTime();
    } else {
      state.rqStartMs = state.rqEndMs - (Number(preset) || 1800) * 1000;
    }
    state.rqPreset = preset;
    state.rqInited = true;
    updateRangeButtons();
  }

  function initDefaultRange() {
    if (state.rqInited) return;
    applyRangePreset('1800');
  }

  function updateRangeButtons() {
    if (!$('rqStartDate')) return;
    $('rqStartDate').textContent = formatDatePart(state.rqStartMs);
    $('rqStartHms').textContent = formatHmsPart(state.rqStartMs);
    $('rqEndDate').textContent = formatDatePart(state.rqEndMs);
    $('rqEndHms').textContent = formatHmsPart(state.rqEndMs);
  }

  function initWheelPickers() {
    if (state.wtInited) return;
    const ITEM_H = 44;
    const buildCol = (el, maxVal, key) => {
      if (!el) return;
      el.innerHTML = '<div class="wheel-spacer"></div>' + Array.from({ length: maxVal + 1 }, (_, v) => `<div class="wheel-item" data-val="${v}">${pad2(v)}</div>`).join('') + '<div class="wheel-spacer"></div>';
      const updateVisual = () => {
        const idx = Math.max(0, Math.min(maxVal, Math.round(el.scrollTop / ITEM_H)));
        state[key] = idx;
        el.querySelectorAll('.wheel-item').forEach((item, i) => {
          item.classList.toggle('active', i === idx);
          item.classList.toggle('near', Math.abs(i - idx) === 1);
        });
        updateWheelPreview();
      };
      let raf = 0;
      el.addEventListener('scroll', () => {
        if (raf) return;
        raf = requestAnimationFrame(() => {
          raf = 0;
          updateVisual();
        });
      }, { passive: true });
      el.addEventListener('click', (ev) => {
        const item = ev.target.closest('.wheel-item');
        if (!item) return;
        const v = Number(item.dataset.val);
        el.scrollTo({ top: v * ITEM_H, behavior: 'smooth' });
      });
      el.addEventListener('wheel', (ev) => {
        ev.preventDefault();
        const dir = ev.deltaY > 0 ? 1 : -1;
        const cur = Math.max(0, Math.min(maxVal, Math.round(el.scrollTop / ITEM_H)));
        const next = Math.max(0, Math.min(maxVal, cur + dir));
        el.scrollTo({ top: next * ITEM_H, behavior: 'smooth' });
      }, { passive: false });
      let dragging = false;
      let moved = false;
      let startY = 0;
      let startScroll = 0;
      el.addEventListener('pointerdown', (ev) => {
        if (ev.pointerType !== 'mouse') return;
        dragging = true;
        moved = false;
        startY = ev.clientY;
        startScroll = el.scrollTop;
      });
      el.addEventListener('pointermove', (ev) => {
        if (!dragging) return;
        const dy = ev.clientY - startY;
        if (!moved) {
          if (Math.abs(dy) <= 4) return;
          moved = true;
          el.style.scrollSnapType = 'none';
          try { el.setPointerCapture(ev.pointerId); } catch (_) {}
        }
        el.scrollTop = startScroll - dy;
      });
      const stopDrag = (ev) => {
        if (!dragging) return;
        dragging = false;
        if (moved) {
          try { el.releasePointerCapture(ev.pointerId); } catch (_) {}
          el.style.scrollSnapType = '';
          const idx = Math.max(0, Math.min(maxVal, Math.round(el.scrollTop / ITEM_H)));
          el.scrollTo({ top: idx * ITEM_H, behavior: 'smooth' });
        }
      };
      el.addEventListener('pointerup', stopDrag);
      el.addEventListener('pointercancel', stopDrag);
    };
    buildCol($('wheelH'), 23, 'wtH');
    buildCol($('wheelM'), 59, 'wtM');
    buildCol($('wheelS'), 59, 'wtS');
    state.wtInited = true;
  }

  function setWheelValues(h, m, s, smooth = false) {
    const ITEM_H = 44;
    state.wtH = Math.max(0, Math.min(23, h));
    state.wtM = Math.max(0, Math.min(59, m));
    state.wtS = Math.max(0, Math.min(59, s));
    const apply = (el, val, maxVal) => {
      if (!el) return;
      if (smooth) {
        el.scrollTo({ top: val * ITEM_H, behavior: 'smooth' });
      } else {
        el.style.scrollSnapType = 'none';
        el.scrollTop = val * ITEM_H;
        requestAnimationFrame(() => { el.style.scrollSnapType = ''; });
      }
      el.querySelectorAll('.wheel-item').forEach((item, i) => {
        item.classList.toggle('active', i === val);
        item.classList.toggle('near', Math.abs(i - val) === 1);
      });
    };
    apply($('wheelH'), state.wtH, 23);
    apply($('wheelM'), state.wtM, 59);
    apply($('wheelS'), state.wtS, 59);
    updateWheelPreview();
  }

  function updateWheelPreview() {
    if (!$('wtPreview')) return;
    const dStr = $('wtDate')?.value || localTodayStr();
    $('wtPreview').innerHTML = `已选择: <b>${esc(dStr)} ${pad2(state.wtH)}:${pad2(state.wtM)}:${pad2(state.wtS)}</b>`;
  }

  function openWheelPicker(target) {
    initWheelPickers();
    state.wtTarget = target;
    $('wtTitle').textContent = target === 'start' ? '选择开始时间 (24h)' : '选择结束时间 (24h)';
    const curMs = target === 'start' ? state.rqStartMs : state.rqEndMs;
    const d = new Date(curMs || Date.now());
    const today = localTodayStr();
    $('wtDate').max = today;
    $('wtDate').value = formatDatePart(d.getTime());
    $('wheelTimeModal').classList.add('open');
    requestAnimationFrame(() => {
      setWheelValues(d.getHours(), d.getMinutes(), d.getSeconds(), false);
    });
  }

  async function loadRangeTraffic() {
    initDefaultRange();
    if (state.rqPreset) applyRangePreset(state.rqPreset);
    if (!$('rqTbody')) return;
    const reqId = ++state.rqSeq;
    const sMs = state.rqStartMs;
    const eMs = state.rqEndMs;
    try {
      const res = await api(`/api/traffic/range?startMs=${encodeURIComponent(sMs)}&endMs=${encodeURIComponent(eMs)}`);
      if (reqId !== state.rqSeq) return;
      const badge = $('rqPrecisionBadge');
      const note = $('rqPrecisionNote');
      if (res.precision === 'second') {
        badge.className = 'tag green';
        badge.textContent = '秒级精度 (1–2s)';
        note.textContent = res.secondDataSinceMs ? `秒级数据始于 ${fmtTime(res.secondDataSinceMs)}` : '精准按秒聚合';
      } else if (res.precision === 'hybrid') {
        badge.className = 'tag amber';
        badge.textContent = '混合精度 (历史+秒)';
        note.textContent = res.secondDataSinceMs ? `${fmtTime(res.secondDataSinceMs)} 起精确到秒` : '前半段历史粒度 / 后半段秒级';
      } else if (res.precision === 'hour') {
        badge.className = 'tag blue';
        badge.textContent = '小时级回退';
        note.textContent = res.secondDataSinceMs ? `秒级数据始于 ${fmtTime(res.secondDataSinceMs)}` : '升级前历史自动回退为小时级';
      } else {
        badge.className = 'tag blue';
        badge.textContent = '分钟级回退';
        note.textContent = res.secondDataSinceMs ? `秒级数据始于 ${fmtTime(res.secondDataSinceMs)}` : '升级前历史自动回退为分钟级';
      }

      const totals = res.totals || {};
      const grand = Number(totals.grandTotal) || 0;
      const totalTxAll = (Number(totals.attributedTx) || 0) + (Number(totals.unattributedTx) || 0);
      const totalRxAll = (Number(totals.attributedRx) || 0) + (Number(totals.unattributedRx) || 0);
      const unattr = (Number(totals.unattributedTx) || 0) + (Number(totals.unattributedRx) || 0);
      const spanSec = Math.max(1, Math.round((eMs - sMs) / 1000));
      $('rqSumTx').textContent = fmtBytes(totalTxAll);
      $('rqSumRx').textContent = fmtBytes(totalRxAll);
      $('rqSumTotal').textContent = fmtBytes(grand);
      $('rqRangeMeta').textContent = `跨度 ${fmtDur(spanSec)} · ${(res.devices || []).length} 项记录`;
      $('rqUnattrNote').textContent = `未归属/校准差额: ${fmtBytes(unattr)}`;

      stackedBarChart($('chartRangeStack'), res.series || [], { height: 200 });

      const devs = res.devices || [];
      if (!devs.length) {
        $('rqTbody').innerHTML = '<tr><td colspan="5" class="empty">该时间段暂无流量记录（提示：升级 v1.0.3 后新采集的数据才会精确到秒）</td></tr>';
        $('rqTfoot').innerHTML = '';
        return;
      }
      const denom = Math.max(1, grand);
      $('rqTbody').innerHTML = devs.map((d) => {
        const displayName = d.isUnattributed ? '未归属 / 短突发流量' : (d.alias || d.devName || d.hostName || d.mac);
        const pct = Math.min(100, ((Number(d.totalBytes) || 0) / denom) * 100);
        const txPct = d.totalBytes > 0 ? (d.txBytes / d.totalBytes) * 100 : 0;
        return `<tr class="${d.isUnattributed ? 'unattr-row' : ''}" ${d.isUnattributed ? '' : `style="cursor:pointer" data-open-mac="${esc(d.mac)}"`}>
          <td><div class="dev-name-cell">
            <div class="dev-primary">${esc(displayName)} ${d.online ? '<span class="tag green">在线</span>' : ''}</div>
            <div class="dev-meta">${d.isUnattributed ? '轮询间隙突发/路由器自身消耗' : `${esc(d.mac)} · ${esc(d.ip || '-')}`}</div>
          </div></td>
          <td class="num c-up">${fmtBytes(d.txBytes)}</td>
          <td class="num c-down">${fmtBytes(d.rxBytes)}</td>
          <td class="num"><b>${fmtBytes(d.totalBytes)}</b></td>
          <td>
            <div style="display:flex;align-items:center;gap:8px">
              <div class="share-bar" title="橙色=上传 蓝色=下载"><span class="tx" style="width:${txPct.toFixed(1)}%"></span><span class="rx" style="width:${(100 - txPct).toFixed(1)}%"></span></div>
              <span style="font-size:11.5px;font-variant-numeric:tabular-nums">${pct.toFixed(1)}%</span>
            </div>
          </td>
        </tr>`;
      }).join('');
      $('rqTbody').querySelectorAll('[data-open-mac]').forEach((el) => {
        el.onclick = () => openDeviceModal(el.dataset.openMac);
      });
      $('rqTfoot').innerHTML = `<tr class="summary-row">
        <td>该时段合计</td>
        <td class="num c-up">${fmtBytes((totals.attributedTx || 0) + (totals.unattributedTx || 0))}</td>
        <td class="num c-down">${fmtBytes((totals.attributedRx || 0) + (totals.unattributedRx || 0))}</td>
        <td class="num c-total">${fmtBytes(grand)}</td>
        <td>100.0%</td>
      </tr>`;
    } catch (e) {
      if (reqId !== state.rqSeq) return;
      $('rqTbody').innerHTML = `<tr><td colspan="5" class="empty">查询失败: ${esc(e.message)}</td></tr>`;
      $('rqTfoot').innerHTML = '';
    }
  }

  async function loadTrafficFlows() {
    if (!$('flowTbody')) return;
    const reqId = ++state.flowSeq;
    const qs = new URLSearchParams({
      range: state.flowRange,
      groupBy: state.flowGroupBy,
    });
    if (state.flowMac) qs.set('mac', state.flowMac);
    if (state.flowQuery) qs.set('q', state.flowQuery);
    try {
      const res = await api(`/api/traffic/flows?${qs.toString()}`);
      if (reqId !== state.flowSeq) return;

      // Sync device selector while preserving current selection
      const sel = $('flowDevSelect');
      if (sel) {
        const cur = state.flowMac;
        const devs = res.devices || [];
        let opts = '<option value="">全部设备</option>';
        for (const d of devs) {
          const name = d.alias || d.devName || d.hostName || d.mac;
          opts += `<option value="${esc(d.mac)}">${esc(name)} (${fmtBytes(d.totalBytes || 0)})</option>`;
        }
        sel.innerHTML = opts;
        sel.value = cur;
        if (sel.value !== cur && cur) {
          const extra = document.createElement('option');
          extra.value = cur;
          extra.textContent = cur;
          sel.appendChild(extra);
          sel.value = cur;
        }
      }

      const fmtEndpoint = (ip, port) => {
        const s = String(ip || '');
        if (!s) return '-';
        if (!port || Number(port) <= 0) return s;
        return s.includes(':') ? `[${s}]:${port}` : `${s}:${port}`;
      };
      const apps = res.apps || [];
      donutChart(
        $('chartFlowDonut'),
        apps.map((a) => ({ label: a.appName, value: a.totalBytes })),
        { emptyText: '暂无软件流向占比数据', otherLabel: '其他软件/服务' }
      );

      const tot = Number(res.totalBytes) || 0;
      const totTx = Number(res.totalTxBytes) || 0;
      const totRx = Number(res.totalRxBytes) || 0;
      const proxyTot = Number(res.proxyTotalBytes) || 0;
      const proxyRx = Number(res.proxyRxBytes) || 0;
      const proxyPct = tot > 0 ? ((proxyTot / tot) * 100).toFixed(1) : '0.0';
      const p2pTot = Number(res.p2pTotalBytes) || 0;
      const p2pRx = Number(res.p2pRxBytes) || 0;
      const p2pPct = tot > 0 ? ((p2pTot / tot) * 100).toFixed(1) : '0.0';
      const unresCnt = Number(res.unresolvedIpCount) || 0;
      const topDl = [...apps].sort((a, b) => (Number(b.rxBytes) || 0) - (Number(a.rxBytes) || 0))[0];

      if (!res.hasFlowData) {
        $('flowInsightsBox').innerHTML = `
          <div style="font-weight:700;margin-bottom:6px">尚未收到 OpenWrt 流向数据</div>
          <div class="card-sub" style="line-height:1.7">
            请将 TR3000 上的 <code>openwrt-probe</code> 更新并运行 <code>install.sh</code>（自动开启内存 <code>nf_conntrack_acct</code> 与 <code>dnsmasq</code> 查询日志，<b>零闪存写入</b>），几秒后这里就会显示每款软件、精确域名与代理节点流量。
          </div>`;
      } else {
        const topDlHtml = topDl
          ? `下载头号大户：<b class="c-down">${esc(topDl.appName)}</b>（下载 ${fmtBytes(topDl.rxBytes || 0)}，占总下载 ${totRx > 0 ? ((topDl.rxBytes / totRx) * 100).toFixed(1) : '0.0'}%${topDl.isP2pSuspect ? ' · <span class="tag blue">疑似 P2P/PCDN</span>' : topDl.isProxySuspect ? ' · <span class="tag amber">疑似代理/VPN</span>' : ''}）`
          : '暂无下载大户记录';
        const p2pLine = p2pTot > 0
          ? `<div>P2P / PCDN 多节点嫌疑：<b>${fmtBytes(p2pTot)}</b>（占 <b>${p2pPct}%</b>，其中下载 ${fmtBytes(p2pRx)}）</div>`
          : '';
        const unresHint = unresCnt > 0
          ? `<div class="card-sub" style="margin-top:4px">仍有 <b>${unresCnt}</b> 个未解析公网 IP 待归属查询（系统后台会自动分批识别，也可点击右上角「🌐 补查 IP 归属」立即补查）。</div>`
          : '';
        const proxyWarn = Number(proxyPct) >= 35
          ? `<span class="tag amber">占比偏高</span> 代理隧道内真实 App 域名在路由器侧不可见，请结合手机代理软件日志或 <b>iPhone 设置 → 隐私与安全性 → App 隐私报告</b> 对照定位。`
          : '直连流量已通过 DNS CNAME、离线 CIDR 与 IP 归属（ASN/运营商/PTR）综合归类。';
        $('flowInsightsBox').innerHTML = `
          <div>已追踪总流量：<b>${fmtBytes(tot)}</b>（上传 <span class="c-up">${fmtBytes(totTx)}</span> / 下载 <span class="c-down">${fmtBytes(totRx)}</span>）</div>
          <div>${topDlHtml}</div>
          <div>代理/VPN 隧道嫌疑：<b>${fmtBytes(proxyTot)}</b>（占 <b>${proxyPct}%</b>，其中下载 ${fmtBytes(proxyRx)}）</div>
          ${p2pLine}
          <div class="card-sub mt-12" style="line-height:1.55">${proxyWarn}</div>
          ${unresHint}
          <div class="card-sub" style="margin-top:4px">最近上报：${res.lastFlowTs ? fmtTime(res.lastFlowTs) : '-'}</div>`;
      }

      // Live flows strip
      const live = res.liveFlows || [];
      if (live.length) {
        $('flowLiveWrap').style.display = 'block';
        $('flowLiveList').innerHTML = live.slice(0, 10).map((f) => {
          const ep = fmtEndpoint(f.dstIp, f.dstPort);
          const lbl = f.domain || ep;
          const cls = f.isProxySuspect ? 'amber' : 'blue';
          const infoTip = f.ipInfo ? ` · ${f.ipInfo}` : '';
          return `<span class="tag ${cls}" title="${esc(f.appName)} · ${esc(ep)} ${esc(f.proto)}${esc(infoTip)}">${esc(f.appName)} · ${esc(lbl)} ↓${fmtBytes(f.rxBytes)}</span>`;
        }).join('');
      } else {
        $('flowLiveWrap').style.display = 'none';
      }

      const items = res.items || [];
      if (!items.length) {
        $('flowTbody').innerHTML = `<tr><td colspan="7" class="empty">${res.hasFlowData ? '当前筛选条件下暂无流量记录' : '尚未收到 OpenWrt 流向数据（请升级探针至 v2）'}</td></tr>`;
        $('flowTfoot').innerHTML = '';
        return;
      }
      const denom = Math.max(1, tot);
      $('flowTbody').innerHTML = items.map((it) => {
        const pct = Math.min(100, ((Number(it.totalBytes) || 0) / denom) * 100);
        const txPct = it.totalBytes > 0 ? (it.txBytes / it.totalBytes) * 100 : 0;
        const proxyTag = it.isP2pSuspect
          ? ' <span class="tag blue">疑似 P2P/PCDN</span>'
          : it.isProxySuspect
            ? ' <span class="tag amber">代理/隧道嫌疑</span>'
            : '';
        const clickable = state.flowGroupBy === 'app';
        const epBase = it.dstPort > 0
          ? `${fmtEndpoint(it.dstIp, it.dstPort)}${it.proto ? ' / ' + it.proto.toUpperCase() : ''}`
          : (it.dstIp || '-');
        const epText = (state.flowGroupBy === 'domain' && (it.endpointsCount || 0) > 1)
          ? `${epBase} (+${it.endpointsCount - 1})`
          : epBase;
        const subText = state.flowGroupBy === 'app'
          ? (it.domain ? `示例域名: ${it.domain}${it.domainsCount > 3 ? ' ...' : ''}` : `共 ${it.endpointsCount || 0} 个目标 IP`)
          : (it.domain || '未解析到域名（直连 IP / 加密 DNS）');
        const ipInfoLine = it.ipInfo ? `<div class="dev-meta" style="color:var(--primary)">${esc(it.ipInfo)}</div>` : '';
        return `<tr ${clickable ? `style="cursor:pointer" data-drill-app="${esc(it.appName)}"` : ''}>
          <td><div class="dev-name-cell">
            <div class="dev-primary">${esc(it.appName)}${proxyTag}</div>
            <div class="dev-meta">${esc(subText)}</div>
            ${ipInfoLine}
          </div></td>
          <td class="dev-meta" style="white-space:nowrap">${esc(epText)}${it.mac ? `<br>${esc(it.mac)}` : ''}</td>
          <td class="num c-up">${fmtBytes(it.txBytes)}</td>
          <td class="num c-down">${fmtBytes(it.rxBytes)}</td>
          <td class="num"><b>${fmtBytes(it.totalBytes)}</b></td>
          <td>
            <div style="display:flex;align-items:center;gap:8px">
              <div class="share-bar"><span class="tx" style="width:${txPct.toFixed(1)}%"></span><span class="rx" style="width:${(100 - txPct).toFixed(1)}%"></span></div>
              <span style="font-size:11.5px;font-variant-numeric:tabular-nums">${pct.toFixed(1)}%</span>
            </div>
          </td>
          <td class="num" style="font-size:11px;color:var(--text-dim)">${it.lastSeen ? esc(new Date(it.lastSeen).toLocaleTimeString('zh-CN', { hour12: false })) : '-'}</td>
        </tr>`;
      }).join('');

      if (state.flowGroupBy === 'app') {
        $('flowTbody').querySelectorAll('[data-drill-app]').forEach((tr) => {
          tr.onclick = () => {
            state.flowGroupBy = 'domain';
            state.flowQuery = tr.dataset.drillApp;
            state.flowDrilled = true;
            $('flowSearch').value = state.flowQuery;
            document.querySelectorAll('#flowGroupTabs .tab').forEach((t) => {
              t.classList.toggle('active', t.dataset.fgroup === 'domain');
            });
            loadTrafficFlows();
          };
        });
      }

      $('flowTfoot').innerHTML = `<tr class="summary-row">
        <td>当前筛选合计（Top ${items.length}）</td>
        <td>-</td>
        <td class="num c-up">${fmtBytes(totTx)}</td>
        <td class="num c-down">${fmtBytes(totRx)}</td>
        <td class="num c-total">${fmtBytes(tot)}</td>
        <td colspan="2">代理嫌疑 ${proxyPct}%${p2pTot > 0 ? ` · P2P ${p2pPct}%` : ''}</td>
      </tr>`;
    } catch (e) {
      if (reqId !== state.flowSeq) return;
      $('flowTbody').innerHTML = `<tr><td colspan="7" class="empty">加载流向分析失败: ${esc(e.message)}</td></tr>`;
      $('flowTfoot').innerHTML = '';
    }
  }

  async function loadTrafficHourly(dayStr) {
    const sel = $('tfHourlyHourSelect');
    if (sel && sel.options.length === 0) {
      sel.innerHTML = Array.from({ length: 24 }, (_, h) => {
        const hh = String(h).padStart(2, '0');
        return `<option value="${h}">${hh}:00 - ${hh}:59</option>`;
      }).join('');
    }
    const today = localTodayStr();
    if ($('tfHourlyDate')) $('tfHourlyDate').max = today;
    if (dayStr !== undefined) {
      if (dayStr && dayStr !== today) {
        state.hourlyUserPickedDay = true;
        state.hourlyDay = dayStr;
      } else {
        state.hourlyUserPickedDay = false;
        state.hourlyDay = today;
      }
    } else if (!state.hourlyUserPickedDay || !state.hourlyDay) {
      if (state.hourlyDay && state.hourlyDay !== today) state.hourlySelectedHour = -1;
      state.hourlyDay = today;
    }
    const day = state.hourlyDay;
    if ($('tfHourlyDate') && $('tfHourlyDate').value !== day) $('tfHourlyDate').value = day;
    const reqDay = day;
    try {
      const res = await api(`/api/traffic/hourly?day=${encodeURIComponent(reqDay)}`);
      if (state.hourlyDay !== reqDay) return;
      state.hourlyData = res;
      const hours = res.hours || [];
      if (state.hourlySelectedHour < 0 || state.hourlySelectedHour > 23) {
        let latestActive = -1;
        for (let i = hours.length - 1; i >= 0; i--) {
          if ((Number(hours[i].totalBytes) || 0) > 0) { latestActive = i; break; }
        }
        state.hourlySelectedHour = latestActive >= 0 ? latestActive : new Date().getHours();
      }
      renderTrafficHourly();
    } catch (e) {
      if ($('tfHourlyTbody')) {
        $('tfHourlyTbody').innerHTML = `<tr><td colspan="5" class="empty">加载小时明细失败: ${esc(e.message)}</td></tr>`;
      }
    }
  }

  function renderTrafficHourly() {
    const data = state.hourlyData;
    const hours = data?.hours || [];
    if (!hours.length) {
      $('chartHourlyStack').innerHTML = '<div class="empty">暂无小时级数据</div>';
      $('tfHourlySelectedTitle').textContent = '暂无小时级数据';
      $('tfHourlyTbody').innerHTML = '<tr><td colspan="5" class="empty">当前日期暂无分钟级流量记录（系统保留近 7 天明细）</td></tr>';
      $('tfHourlyTfoot').innerHTML = '';
      return;
    }
    const idx = Math.max(0, Math.min(23, Number(state.hourlySelectedHour) || 0));
    state.hourlySelectedHour = idx;
    if ($('tfHourlyHourSelect')) $('tfHourlyHourSelect').value = String(idx);
    stackedBarChart(
      $('chartHourlyStack'),
      hours.map((h) => ({ label: h.label, txBytes: h.txBytes, rxBytes: h.rxBytes })),
      {
        height: 220,
        selectedIdx: idx,
        onBarClick: (barIdx) => {
          state.hourlySelectedHour = barIdx;
          renderTrafficHourly();
        },
      }
    );
    const cur = hours[idx] || { label: `${String(idx).padStart(2, '0')}:00`, txBytes: 0, rxBytes: 0, totalBytes: 0, devices: [] };
    const hh = String(idx).padStart(2, '0');
    const devs = cur.devices || [];
    const total = Number(cur.totalBytes) || 0;
    $('tfHourlySelectedTitle').textContent = `${data.day || state.hourlyDay} ${hh}:00 - ${hh}:59 · 共 ${devs.length} 项记录 · 上传 ${fmtBytes(cur.txBytes || 0)} / 下载 ${fmtBytes(cur.rxBytes || 0)} / 合计 ${fmtBytes(total)}`;
    if (!devs.length) {
      $('tfHourlyTbody').innerHTML = `<tr><td colspan="5" class="empty">${hh}:00 - ${hh}:59 时段暂无流量记录</td></tr>`;
      $('tfHourlyTfoot').innerHTML = '';
      return;
    }
    const denom = Math.max(1, total);
    $('tfHourlyTbody').innerHTML = devs.map((d) => {
      const displayName = d.isUnattributed ? '未归属 / 短突发流量' : (d.alias || d.devName || d.hostName || d.mac);
      const pct = Math.min(100, ((Number(d.totalBytes) || 0) / denom) * 100);
      const txPct = d.totalBytes > 0 ? (d.txBytes / d.totalBytes) * 100 : 0;
      return `<tr class="${d.isUnattributed ? 'unattr-row' : ''}" ${d.isUnattributed ? '' : `style="cursor:pointer" data-open-mac="${esc(d.mac)}"`}>
        <td><div class="dev-name-cell">
          <div class="dev-primary">${esc(displayName)}</div>
          <div class="dev-meta">${d.isUnattributed ? '轮询间隙突发/路由器自身消耗' : `${esc(d.mac)} · ${esc(d.ip || '-')}`}</div>
        </div></td>
        <td class="num c-up">${fmtBytes(d.txBytes)}</td>
        <td class="num c-down">${fmtBytes(d.rxBytes)}</td>
        <td class="num"><b>${fmtBytes(d.totalBytes)}</b></td>
        <td>
          <div style="display:flex;align-items:center;gap:8px">
            <div class="share-bar" title="橙色=上传 蓝色=下载"><span class="tx" style="width:${txPct.toFixed(1)}%"></span><span class="rx" style="width:${(100 - txPct).toFixed(1)}%"></span></div>
            <span style="font-size:11.5px;font-variant-numeric:tabular-nums">${pct.toFixed(1)}%</span>
          </div>
        </td>
      </tr>`;
    }).join('');
    $('tfHourlyTbody').querySelectorAll('[data-open-mac]').forEach((el) => {
      el.onclick = () => openDeviceModal(el.dataset.openMac);
    });
    $('tfHourlyTfoot').innerHTML = `<tr class="summary-row">
      <td>该小时合计</td>
      <td class="num c-up">${fmtBytes(cur.txBytes || 0)}</td>
      <td class="num c-down">${fmtBytes(cur.rxBytes || 0)}</td>
      <td class="num c-total">${fmtBytes(total)}</td>
      <td>100.0%</td>
    </tr>`;
  }

  function renderTrafficTable(totals) {
    const rows = [...state.trafficRows];
    const grandTotal = Math.max(1, Number(totals?.officialTotal || totals?.attributedTotal || 1));
    rows.sort((a, b) => {
      if (a.isUnattributed && !b.isUnattributed) return 1;
      if (!a.isUnattributed && b.isUnattributed) return -1;
      const k = state.sortKey;
      const av = k === 'name' ? (a.alias || a.devName || a.hostName || a.mac).toLowerCase() : k === 'liveTotal' ? (a.upBps + a.downBps) : Number(a[k] || 0);
      const bv = k === 'name' ? (b.alias || b.devName || b.hostName || b.mac).toLowerCase() : k === 'liveTotal' ? (b.upBps + b.downBps) : Number(b[k] || 0);
      if (av < bv) return -state.sortDir;
      if (av > bv) return state.sortDir;
      return 0;
    });

    if (!rows.length) {
      $('trafficTbody').innerHTML = '<tr><td colspan="7" class="empty">当前时间段暂无流量记录（采集启动后将自动累计）</td></tr>';
      $('trafficTfoot').innerHTML = '';
      return;
    }

    $('trafficTbody').innerHTML = rows.map((d) => {
      const displayName = d.isUnattributed ? '未归属 / 短突发流量' : (d.alias || d.devName || d.hostName || d.mac);
      const pct = Math.min(100, ((Number(d.totalBytes) || 0) / grandTotal) * 100);
      const txPct = d.totalBytes > 0 ? (d.txBytes / d.totalBytes) * 100 : 0;
      const srcTag = d.source === 'openwrt' ? '<span class="tag green">OpenWrt 精确</span>' : d.isUnattributed ? '<span class="tag">系统校准差额</span>' : '<span class="tag blue">CPE 速率积分</span>';
      return `<tr class="${d.isUnattributed ? 'unattr-row' : ''}" ${d.isUnattributed ? '' : `style="cursor:pointer" data-open-mac="${esc(d.mac)}"`}>
        <td><div class="dev-name-cell">
          <div class="dev-primary">${esc(displayName)} ${d.online ? '<span class="tag green">在线</span>' : ''}</div>
          <div class="dev-meta">${d.isUnattributed ? '轮询间隙突发/路由器自身消耗' : `${esc(d.mac)} · ${esc(d.ip || '-')}`}</div>
        </div></td>
        <td class="num c-up">${fmtBytes(d.txBytes)}</td>
        <td class="num c-down">${fmtBytes(d.rxBytes)}</td>
        <td class="num"><b>${fmtBytes(d.totalBytes)}</b></td>
        <td>
          <div style="display:flex;align-items:center;gap:8px">
            <div class="share-bar" title="橙色=上传 蓝色=下载"><span class="tx" style="width:${txPct.toFixed(1)}%"></span><span class="rx" style="width:${(100 - txPct).toFixed(1)}%"></span></div>
            <span style="font-size:11.5px;font-variant-numeric:tabular-nums">${pct.toFixed(1)}%</span>
          </div>
        </td>
        <td class="num" style="font-size:11.5px">${d.isUnattributed ? '-' : `<span class="c-up">↑${fmtBps(d.upBps || 0)}</span><br><span class="c-down">↓${fmtBps(d.downBps || 0)}</span>`}</td>
        <td>${srcTag}</td>
      </tr>`;
    }).join('');

    $('trafficTbody').querySelectorAll('[data-open-mac]').forEach((el) => {
      el.onclick = () => openDeviceModal(el.dataset.openMac);
    });

    const t = totals || {};
    $('trafficTfoot').innerHTML = `
      <tr class="summary-row">
        <td>合计（已归属 + 未归属 = 官方总账）</td>
        <td class="num c-up">${fmtBytes(t.officialTx || t.attributedTx || 0)}</td>
        <td class="num c-down">${fmtBytes(t.officialRx || t.attributedRx || 0)}</td>
        <td class="num c-total">${fmtBytes(t.officialTotal || t.attributedTotal || 0)}</td>
        <td colspan="3">设备归属 ${fmtBytes(t.attributedTotal || 0)} · 未归属 ${fmtBytes((t.unattributedTx || 0) + (t.unattributedRx || 0))}</td>
      </tr>`;
  }

  // ---------- 3. Devices ----------
  async function loadOnlineDevices() {
    const res = await api('/api/devices/online');
    state.onlineDevices = res.devices || [];
    renderOnlineDevices();
  }

  function renderOnlineDevices() {
    const q = ($('devSearch').value || '').trim().toLowerCase();
    const list = state.onlineDevices.filter((d) => {
      if (!q) return true;
      return [d.alias, d.devName, d.hostName, d.ip, d.mac].some((v) => String(v || '').toLowerCase().includes(q));
    });
    if (!list.length) {
      $('devOnlineBody').innerHTML = '<tr><td colspan="6" class="empty">没有匹配的在线设备</td></tr>';
      return;
    }
    $('devOnlineBody').innerHTML = list.map((d) => {
      const upLim = Number(d.maxUsKbps || 0) > 0 ? `${Math.round(d.maxUsKbps / 1024)}M` : '不限';
      const dnLim = Number(d.maxDsKbps || 0) > 0 ? `${Math.round(d.maxDsKbps / 1024)}M` : '不限';
      const conn = d.connectionType === '0' ? '有线' : d.rssi ? `Wi-Fi (${d.rssi}dBm)` : '无线';
      return `<tr>
        <td><div class="dev-name-cell">
          <div class="dev-primary">${esc(d.alias || d.devName || d.hostName || d.mac)}</div>
          <div class="dev-meta">${esc(d.mac)}</div>
        </div></td>
        <td><div>${esc(d.ip || '-')}</div><div class="dev-meta">${esc(conn)}</div></td>
        <td class="num">${esc(fmtDur(d.onlineTime || 0))}</td>
        <td class="num" style="font-size:11.5px"><span class="c-up">↑ ${fmtBps(d.upBps || 0)}</span><br><span class="c-down">↓ ${fmtBps(d.downBps || 0)}</span></td>
        <td><span class="tag blue">限速 ↑${upLim}/↓${dnLim}</span> ${String(d.internetAccess) === '1' ? '<span class="tag red">已断网</span>' : '<span class="tag green">正常</span>'}</td>
        <td><button class="btn btn-sm" data-manage-mac="${esc(d.mac)}">管理/详情</button></td>
      </tr>`;
    }).join('');
    $('devOnlineBody').querySelectorAll('[data-manage-mac]').forEach((b) => {
      b.onclick = () => openDeviceModal(b.dataset.manageMac);
    });
  }

  async function loadOfflineDevices() {
    const res = await api('/api/devices/offline');
    const list = res.devices || [];
    if (!list.length) {
      $('devOfflineBody').innerHTML = '<tr><td colspan="4" class="empty">暂无离线设备记录</td></tr>';
      return;
    }
    $('devOfflineBody').innerHTML = list.map((d) => `<tr>
      <td><div class="dev-name-cell"><div class="dev-primary">${esc(d.alias || d.devName || d.hostName || d.mac)}</div><div class="dev-meta">${esc(d.mac)}</div></div></td>
      <td>${esc(d.ip || '-')}</td>
      <td>${esc(d.connectionType === '0' ? '有线' : '无线')}</td>
      <td><button class="btn btn-danger btn-sm" data-del-idx="${esc(d.index)}">删除</button></td>
    </tr>`).join('');
    $('devOfflineBody').querySelectorAll('[data-del-idx]').forEach((b) => {
      bindAsync(b, 'onclick', async () => {
        await api('/api/devices/offline/delete', { method: 'POST', body: JSON.stringify({ indexes: [b.dataset.delIdx] }) });
        toast('已删除离线设备', 'ok');
        await loadOfflineDevices();
      });
    });
  }

  // ---------- Device Detail Modal ----------
  async function openDeviceModal(mac) {
    const prevMac = state.modalMac;
    state.modalMac = mac;
    if (mac !== prevMac) state.modalHourlyDay = localTodayStr();
    $('deviceModal').classList.add('open');
    $('dmTitle').textContent = '加载中...';
    try {
      const d = await api(`/api/traffic/device/${encodeURIComponent(mac)}`);
      $('dmTitle').textContent = d.alias || d.devName || d.hostName || mac;
      $('dmSub').textContent = `${mac} · IPv4 ${d.ip || '-'} ${d.ipv6 ? '· ' + d.ipv6 : ''}`;
      $('dmTx').textContent = fmtBytes(d.monthTxBytes || 0);
      $('dmRx').textContent = fmtBytes(d.monthRxBytes || 0);
      $('dmTotal').textContent = fmtBytes((d.monthTxBytes || 0) + (d.monthRxBytes || 0));
      $('dmAliasInput').value = d.alias || '';
      $('dmLimitUp').value = Math.round((Number(d.maxUsKbps) || 0) / 1024);
      $('dmLimitDown').value = Math.round((Number(d.maxDsKbps) || 0) / 1024);
      $('dmExtraInfo').textContent = `今日 ↑${fmtBytes(d.todayTxBytes || 0)} / ↓${fmtBytes(d.todayRxBytes || 0)}`;
      const isOnline = Boolean(d.childNodeIdx);
      $('dmSaveLimit').disabled = !isOnline;
      $('dmToggleBlock').disabled = !isOnline;
      const tip = isOnline ? '' : '设备当前不在线，无法下发 CPE 限速/断网';
      $('dmSaveLimit').title = tip;
      $('dmToggleBlock').title = tip;
      $('dmToggleBlock').dataset.blocked = String(d.internetAccess) === '1' ? '1' : '0';
      $('dmToggleBlock').textContent = String(d.internetAccess) === '1' ? '恢复上网' : '拉黑断网';
      $('dmToggleBlock').dataset.idx = d.childNodeIdx || '';
      $('dmBindDhcp').dataset.ip = d.ip || '';
      state.modalDailyHist = (d.history || []).map((h) => ({ label: h.label, txBytes: h.txBytes, rxBytes: h.rxBytes }));
      const today = localTodayStr();
      if (!state.modalHourlyDay) state.modalHourlyDay = today;
      $('dmHourlyDate').max = today;
      $('dmHourlyDate').value = state.modalHourlyDay;
      await renderDeviceModalChart();
    } catch (e) {
      toast('加载设备详情失败: ' + e.message, 'err');
    }
  }

  async function renderDeviceModalChart() {
    document.querySelectorAll('#dmChartTabs .tab').forEach((t) => {
      t.classList.toggle('active', t.dataset.dmmode === state.modalChartMode);
    });
    if (state.modalChartMode === 'flows') {
      $('dmHourlyDate').style.display = 'none';
      $('dmHourlyTableWrap').style.display = 'none';
      $('dmChart').style.display = 'none';
      $('dmFlowWrap').style.display = 'block';
      $('dmFlowTbody').innerHTML = '<tr><td colspan="4" class="empty">加载中...</td></tr>';
      const reqMac = state.modalMac;
      const reqMode = state.modalChartMode;
      const res = await api(`/api/traffic/flows?mac=${encodeURIComponent(reqMac)}&range=today&groupBy=domain`);
      if (state.modalMac !== reqMac || state.modalChartMode !== reqMode) return;
      const items = (res.items || []).slice(0, 30);
      if (!items.length) {
        $('dmFlowTbody').innerHTML = `<tr><td colspan="4" class="empty">${res.hasFlowData ? '今日该设备暂无流向记录' : '尚未收到 OpenWrt 流向数据（请安装探针 v2）'}</td></tr>`;
        return;
      }
      $('dmFlowTbody').innerHTML = items.map((it) => {
        const ep = it.dstIp && it.dstPort > 0
          ? (String(it.dstIp).includes(':') ? `[${it.dstIp}]:${it.dstPort}` : `${it.dstIp}:${it.dstPort}`)
          : (it.dstIp || '-');
        const sub = it.domain || ep;
        const proxyTag = it.isP2pSuspect
          ? ' <span class="tag blue">P2P</span>'
          : it.isProxySuspect
            ? ' <span class="tag amber">代理</span>'
            : '';
        const infoHtml = it.ipInfo ? `<div class="dev-meta" style="color:var(--primary)">${esc(it.ipInfo)}</div>` : '';
        return `<tr>
          <td><div class="dev-primary" style="font-size:12px">${esc(it.appName)}${proxyTag}</div><div class="dev-meta">${esc(sub)}</div>${infoHtml}</td>
          <td class="num c-up">${fmtBytes(it.txBytes)}</td>
          <td class="num c-down">${fmtBytes(it.rxBytes)}</td>
          <td class="num"><b>${fmtBytes(it.totalBytes)}</b></td>
        </tr>`;
      }).join('');
      return;
    }
    $('dmChart').style.display = 'block';
    $('dmFlowWrap').style.display = 'none';
    if (state.modalChartMode === 'daily') {
      $('dmHourlyDate').style.display = 'none';
      $('dmHourlyTableWrap').style.display = 'none';
      stackedBarChart($('dmChart'), state.modalDailyHist || [], { height: 170 });
      return;
    }
    $('dmHourlyDate').style.display = 'inline-block';
    $('dmHourlyTableWrap').style.display = 'block';
    const day = state.modalHourlyDay || localTodayStr();
    const reqMac = state.modalMac;
    const reqMode = state.modalChartMode;
    const reqDay = day;
    const res = await api(`/api/traffic/hourly?day=${encodeURIComponent(reqDay)}&mac=${encodeURIComponent(reqMac)}`);
    if (state.modalMac !== reqMac || state.modalChartMode !== reqMode || state.modalHourlyDay !== reqDay) return;
    const hours = res.hours || [];
    stackedBarChart(
      $('dmChart'),
      hours.map((h) => ({ label: h.label, txBytes: h.txBytes, rxBytes: h.rxBytes })),
      { height: 170 }
    );
    const active = hours.filter((h) => (Number(h.totalBytes) || 0) > 0);
    if (!active.length) {
      $('dmHourlyTbody').innerHTML = `<tr><td colspan="4" class="empty">${esc(day)} 该设备暂无小时流量记录</td></tr>`;
      $('dmHourlyTfoot').innerHTML = '';
      return;
    }
    let dayTx = 0;
    let dayRx = 0;
    $('dmHourlyTbody').innerHTML = active.map((h) => {
      const hh = String(h.hour).padStart(2, '0');
      const tx = Number(h.txBytes) || 0;
      const rx = Number(h.rxBytes) || 0;
      dayTx += tx;
      dayRx += rx;
      return `<tr>
        <td>${hh}:00 - ${hh}:59</td>
        <td class="num c-up">${fmtBytes(tx)}</td>
        <td class="num c-down">${fmtBytes(rx)}</td>
        <td class="num"><b>${fmtBytes(tx + rx)}</b></td>
      </tr>`;
    }).join('');
    $('dmHourlyTfoot').innerHTML = `<tr class="summary-row">
      <td>当日合计</td>
      <td class="num c-up">${fmtBytes(dayTx)}</td>
      <td class="num c-down">${fmtBytes(dayRx)}</td>
      <td class="num c-total">${fmtBytes(dayTx + dayRx)}</td>
    </tr>`;
  }

  // ---------- 4. 5G Signal & SIM ----------
  async function loadSignalPage() {
    const [sig, ca, sim, net] = await Promise.all([
      api('/api/signal'),
      api('/api/ca').catch(() => ({ carriers: [] })),
      api('/api/sim').catch(() => ({})),
      api('/api/network').catch(() => ({})),
    ]);
    const rf = sig.current || {};
    $('sigWorkMode').textContent = rf.workMode || '-';
    const tiles = [
      ['RSRP', rf.rsrp, 'dBm', '参考信号接收功率'],
      ['RSRQ', rf.rsrq, 'dB', '参考信号接收质量'],
      ['SINR', rf.sinr, 'dB', '信噪比'],
      ['RSSI', rf.rssi, 'dBm', '接收信号强度'],
      ['频段 Band', rf.band ? 'N' + rf.band : '-', '', rf.workMode || ''],
      ['PCI', rf.pci, '', '物理小区标识'],
      ['Cell ID', rf.cellId, '', 'NCGI / ECGI'],
      ['TAC', rf.tac, '', '跟踪区码'],
      ['CQI / QCI', `${rf.cqi || '-'} / ${rf.qci || '-'}`, '', '信道/QoS等级'],
      ['发射功率', rf.txPower, 'dBm', 'UE TxPower'],
      ['AMBR DL/UL', `${rf.dlAmbr || '-'} / ${rf.ulAmbr || '-'}`, 'Mbps', '签约速率'],
    ];
    $('rfMetrics').innerHTML = tiles.map(([k, v, u, s]) => `<div class="metric-tile"><div class="k">${k}</div><div class="v">${esc(v ?? '-')}<small style="font-size:11px;font-weight:500"> ${u}</small></div><div class="s">${esc(s)}</div></div>`).join('');

    const hist = sig.history || [];
    dualLineChart(
      $('chartSignalHist'),
      hist.map((h) => h.sinr),
      hist.map((h) => h.rsrp),
      {
        colorA: '#22c55e',
        colorB: '#38bdf8',
        autoMin: true,
        fill: false,
        fmtY: (v) => v.toFixed(0),
        labels: hist.map((h) => new Date(h.ts).toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })),
        height: 220,
      }
    );

    const carriers = ca.carriers || [];
    $('caTbody').innerHTML = carriers.length ? carriers.map((c) => `<tr>
      <td><b>${esc(c.name)}</b></td>
      <td><span class="tag ${c.state === 'activated' ? 'green' : ''}">${esc(c.state || '-')}</span></td>
      <td>${esc(c.band || '-')}</td>
      <td>${esc(c.dlBandwidth || '-')}</td>
      <td>${esc(c.ulBandwidth || '-')}</td>
    </tr>`).join('') : '<tr><td colspan="5" class="empty">暂无载波信息</td></tr>';

    const simTiles = [
      ['运营商', sim.carrierName || '-'],
      ['网络制式', sim.networkModeLabel || '-'],
      ['卡状态', sim.simStatusLabel || '-'],
      ['注册状态', sim.registerStatusLabel || '-'],
      ['IMEI', sim.imei || '-'],
      ['IMSI', sim.imsi || '-'],
      ['ICCID', sim.iccid || '-'],
      ['PLMN', sim.plmn || '-'],
    ];
    $('simMetrics').innerHTML = simTiles.map(([k, v]) => `<div class="metric-tile"><div class="k">${k}</div><div class="v" style="font-size:13px;word-break:break-all">${esc(v)}</div></div>`).join('');

    const wans = net.wans || [];
    $('wanInfoBox').innerHTML = wans.length ? wans.map((w) => `
      <div class="metric-tile mb-12">
        <div class="inline-row" style="justify-content:space-between"><b>${esc(w.name || 'WAN')}</b><span class="tag green">${esc(w.status || '-')}</span></div>
        <div class="mt-12" style="line-height:1.8">
          IPv4: <b>${esc(w.ipv4 || '-')}</b> / ${esc(w.mask || '-')}<br>
          网关: ${esc(w.gateway || '-')} · DNS: ${esc(w.dns || '-')}<br>
          IPv6: ${esc(w.ipv6 || '-')}<br>
          IPv6 DNS: ${esc(w.ipv6Dns || '-')}
        </div>
      </div>`).join('') : '<div class="empty">暂无 WAN 信息</div>';
  }

  // ---------- 5. SMS ----------
  async function loadSms() {
    const res = await api('/api/sms/inbox');
    state.smsThreads = res.threads || [];
    $('smsEnableSwitch').checked = res.smsEnabled !== false;
    if (!state.smsThreads.length) {
      $('smsThreads').innerHTML = '<div class="empty">暂无短信会话</div>';
      $('smsMsgs').innerHTML = '<div class="empty">暂无消息</div>';
      return;
    }
    if (!state.activeSmsPhone) state.activeSmsPhone = state.smsThreads[0].phone;
    renderSmsThreads();
    renderSmsMsgs();
  }

  function renderSmsThreads() {
    $('smsThreads').innerHTML = state.smsThreads.map((t) => `
      <div class="sms-thread ${t.phone === state.activeSmsPhone ? 'active' : ''}" data-phone="${esc(t.phone)}">
        <div class="sms-thread-head"><span>${esc(t.phone)}</span>${t.unread > 0 ? `<span class="tag red">${t.unread}</span>` : ''}</div>
        <div class="sms-thread-preview">${esc(t.latestText || '')}</div>
      </div>`).join('');
    $('smsThreads').querySelectorAll('[data-phone]').forEach((el) => {
      el.onclick = () => {
        state.activeSmsPhone = el.dataset.phone;
        $('smsNewPhoneRow').style.display = 'none';
        renderSmsThreads();
        renderSmsMsgs();
      };
    });
  }

  function renderSmsMsgs() {
    const thread = state.smsThreads.find((t) => t.phone === state.activeSmsPhone);
    if (!thread) return;
    $('smsActivePhone').textContent = thread.phone;
    $('btnDelThread').style.display = 'inline-flex';
    const sortedMsgs = [...(thread.messages || [])].sort((a, b) => String(a.time || '').localeCompare(String(b.time || '')));
    $('smsMsgs').innerHTML = sortedMsgs.map((m) => `
      <div class="sms-bubble ${m.direction === 'send' ? 'send' : 'recv'}">
        <div>${esc(m.content)}</div>
        <div class="sms-bubble-meta"><span>${esc(m.time || '')}</span><a href="#" data-del-sms="${esc(m.id)}" data-dir="${esc(m.direction)}">删除</a></div>
      </div>`).join('');
    $('smsMsgs').scrollTop = $('smsMsgs').scrollHeight;
    $('smsMsgs').querySelectorAll('[data-del-sms]').forEach((a) => {
      bindAsync(a, 'onclick', async (e) => {
        e.preventDefault();
        await api('/api/sms/delete', { method: 'POST', body: JSON.stringify({ id: a.dataset.delSms, direction: a.dataset.dir }) });
        toast('短信已删除', 'ok');
        await loadSms();
      });
    });
    const unreadIds = (thread.messages || []).filter((m) => m.direction === 'recv' && String(m.isOpened) === '0').map((m) => m.id);
    if (unreadIds.length) {
      api('/api/sms/mark-read', { method: 'POST', body: JSON.stringify({ ids: unreadIds }) }).catch(() => {});
    }
  }

  function syncEndcOptions() {
    const mode = $('mnMode').value;
    const endcSel = $('mnEndc');
    const saOnly = mode === '2';
    Array.from(endcSel.options).forEach((opt) => {
      if (opt.value === '2' || opt.value === '3') opt.disabled = saOnly;
    });
    if (saOnly) endcSel.value = '1';
  }

  // ---------- 6. CPE Control ----------
  async function loadControlPane(tab) {
    document.querySelectorAll('.ctrl-pane').forEach((p) => { p.style.display = p.id === `ctrl-${tab}` ? 'block' : 'none'; });
    if (tab === 'mobile') {
      const [mn, apn] = await Promise.all([api('/api/control/mobile'), api('/api/control/apn')]);
      $('mnMode').value = mn.networkMode ?? '3';
      $('mnEndc').value = mn.endc ?? '3';
      syncEndcOptions();
      $('mnData').checked = String(mn.dataEnable) === '1';
      $('mnRoaming').checked = String(mn.roamingEnable) === '1';
      $('mnCa').checked = String(mn.caEnable) === '1';
      $('mnAirplane').checked = String(mn.airplaneEnable) === '1';
      const list = apn.list || [];
      $('apnList').innerHTML = list.length ? list.map((a) => `
        <div class="event-item" style="justify-content:space-between;align-items:center">
          <div><b>${esc(a.profileName)}</b> · <span class="dev-meta">${esc(a.apn)}</span> ${String(a.enable) === '1' ? '<span class="tag green">启用</span>' : ''}</div>
          <button class="btn btn-danger btn-sm" data-del-apn="${esc(a.index)}">删除</button>
        </div>`).join('') : '<div class="empty">暂无自定义 APN</div>';
      $('apnList').querySelectorAll('[data-del-apn]').forEach((b) => {
        bindAsync(b, 'onclick', async () => {
          await api('/api/control/apn/delete', { method: 'POST', body: JSON.stringify({ index: b.dataset.delApn }) });
          toast('APN 已删除', 'ok');
          await loadControlPane('mobile');
        });
      });
    } else if (tab === 'dev') {
      const [bands, cells, area] = await Promise.all([
        api('/api/developer/bands'),
        api('/api/developer/cells'),
        api('/api/developer/wifi-area'),
      ]);
      $('lbEnable').checked = String(bands.enable) === '1';
      const nrSel = new Set((bands.nrBands || '').split(',').filter(Boolean));
      const lteSel = new Set((bands.lteBands || '').split(',').filter(Boolean));
      $('nrBandGrid').innerHTML = NR_BANDS.map((b) => `<label class="band-chip"><input type="checkbox" value="${b}" ${nrSel.has(b) ? 'checked' : ''}>N${b}</label>`).join('');
      $('lteBandGrid').innerHTML = LTE_BANDS.map((b) => `<label class="band-chip"><input type="checkbox" value="${b}" ${lteSel.has(b) ? 'checked' : ''}>B${b}</label>`).join('');
      $('lcEnable').checked = String(cells.enable) === '1';
      const cl = cells.list || [];
      $('lockCellList').innerHTML = cl.length ? cl.map((c) => `
        <div class="event-item" style="justify-content:space-between;align-items:center">
          <span><span class="tag blue">${c.act === '2' ? '5G NR' : '4G LTE'}</span> ARFCN <b>${esc(c.arfcn)}</b> · PCI <b>${esc(c.pci)}</b></span>
          <button class="btn btn-danger btn-sm" data-del-cell="${esc(c.index)}">移除</button>
        </div>`).join('') : '<div class="empty">暂无锁定小区</div>';
      $('lockCellList').querySelectorAll('[data-del-cell]').forEach((b) => {
        bindAsync(b, 'onclick', async () => {
          await api('/api/developer/cells/delete', { method: 'POST', body: JSON.stringify({ index: b.dataset.delCell }) });
          toast('已移除锁定小区', 'ok');
          await loadControlPane('dev');
        });
      });
      if (area.code) $('wifiAreaSelect').value = area.code;
    } else if (tab === 'wifi') {
      const w = await api('/api/wifi/all');
      $('w24Enable').checked = String(w.wifi24?.radioEnable) === '1';
      $('w24Ssid').value = w.wifi24?.ssid || '';
      $('w24Pwd').value = w.wifi24?.password || '';
      $('w24Hide').checked = String(w.wifi24?.hide) === '0';
      $('w5Enable').checked = String(w.wifi5?.radioEnable) === '1';
      $('w5Ssid').value = w.wifi5?.ssid || '';
      $('w5Pwd').value = w.wifi5?.password || '';
      $('w5Hide').checked = String(w.wifi5?.hide) === '0';
      $('wBandSteer').checked = String(w.bandSteering) === '1';
      $('wGuestEnable').checked = String(w.guest?.enable) === '1';
      $('wGuestSsid').value = w.guest?.ssid || '';
      $('wGuestPwd').value = w.guest?.password || '';
      $('wMloEnable').checked = String(w.mlo?.enable) === '1';
      $('wMloSsid').value = w.mlo?.ssid || '';
      $('wMloPwd').value = w.mlo?.password || '';
    } else if (tab === 'hw') {
      const hw = await api('/api/system/info');
      $('hwLed').checked = String(hw.ledSwitch) === '1';
      $('hwFan').value = String(hw.fanMode ?? '1');
      $('trEnable').checked = String(hw.timedReboot?.enable) === '1';
      $('trTime').value = hw.timedReboot?.time || '04:00';
      if (hw.timedReboot?.repeatDays && [...$('trDays').options].some((o) => o.value === hw.timedReboot.repeatDays)) {
        $('trDays').value = hw.timedReboot.repeatDays;
      }
      $('hwDevInfo').innerHTML = `<div class="metric-tile">
        <div class="card-sub" style="line-height:1.8">
          型号: <b>${esc(hw.model || '-')}</b> · 固件: <b>${esc(hw.softwareVersion || '-')}</b><br>
          硬件: ${esc(hw.hardwareVersion || '-')} · SN: ${esc(hw.serialNumber || '-')}<br>
          5G 芯片温度: <b>${hw.tempC ? Number(hw.tempC).toFixed(1) + ' ℃' : '-'}</b> · 运行时间: ${esc(fmtUptime(hw.uptime))}
        </div>
      </div>`;
    }
  }

  // ---------- 7. Settings & OpenWrt Probe ----------
  async function loadSettings() {
    const cfg = await api('/api/settings');
    $('cfgHost').value = cfg.cpeHost || 'http://192.168.8.1';
    $('cfgUser').value = cfg.cpeUser || 'admin';
    $('cfgPass').value = '';
    $('cfgPollSec').value = cfg.pollIntervalSec || 2;
    $('cfgStandbySec').value = cfg.standbyIntervalSec || 60;
    $('cfgBillDay').value = cfg.billingStartDay || 1;
    $('cfgAlertDayGb').value = cfg.alertDayGb ?? 0;
    $('cfgAlertMonthGb').value = cfg.alertMonthGb ?? 0;
    $('cfgAlertDevGb').value = cfg.alertDeviceDayGb ?? 0;
    $('cfgSourceMode').value = cfg.sourceMode || 'cpe_api';

    const lanUrl = cfg.lanUrl || location.origin;
    const ingestUrl = `${lanUrl}/api/openwrt/ingest`;
    $('owUrl').textContent = ingestUrl;
    $('owToken').value = cfg.probeToken || '';
    $('owInstallCmd').textContent = `sh install.sh "${ingestUrl}" "${cfg.probeToken || ''}" 10`;
    $('owHeartbeat').textContent = cfg.lastProbeTs
      ? `探针状态: 正常在线（最近上报 ${fmtTime(cfg.lastProbeTs)}，累计 ${cfg.probePackets || 0} 次）`
      : '探针状态: 尚未收到 Cudy TR3000 上报';
  }

  // ---------- Wire All Events ----------
  function bindEvents() {
    document.querySelectorAll('[data-nav]').forEach((b) => { b.onclick = () => switchPage(b.dataset.nav); });
    document.querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => switchPage(b.dataset.goto); });
    $('btnRefreshNow').onclick = () => { loadStatus(); loadPage(state.page); toast('已刷新', 'ok'); };

    // Traffic tabs & sort
    document.querySelectorAll('#trafficRangeTabs .tab').forEach((t) => {
      t.onclick = () => {
        document.querySelectorAll('#trafficRangeTabs .tab').forEach((x) => x.classList.remove('active'));
        t.classList.add('active');
        state.range = t.dataset.range;
        $('customDateWrap').style.display = state.range === 'custom' ? 'inline-flex' : 'none';
        if (state.range !== 'custom') loadTraffic();
      };
    });
    $('btnApplyCustomRange').onclick = loadTraffic;
    $('btnPickStart').onclick = () => openWheelPicker('start');
    $('btnPickEnd').onclick = () => openWheelPicker('end');
    bindAsync($('btnRunRangeQuery'), 'onclick', loadRangeTraffic);
    $('flowDevSelect').onchange = () => {
      state.flowMac = $('flowDevSelect').value;
      loadTrafficFlows();
    };
    document.querySelectorAll('#flowRangeTabs .tab').forEach((t) => {
      t.onclick = () => {
        document.querySelectorAll('#flowRangeTabs .tab').forEach((x) => x.classList.remove('active'));
        t.classList.add('active');
        state.flowRange = t.dataset.frange;
        loadTrafficFlows();
      };
    });
    document.querySelectorAll('#flowGroupTabs .tab').forEach((t) => {
      t.onclick = () => {
        document.querySelectorAll('#flowGroupTabs .tab').forEach((x) => x.classList.remove('active'));
        t.classList.add('active');
        const nextGroup = t.dataset.fgroup;
        if (nextGroup === 'app' && state.flowDrilled) {
          state.flowQuery = '';
          $('flowSearch').value = '';
          state.flowDrilled = false;
        }
        state.flowGroupBy = nextGroup;
        loadTrafficFlows();
      };
    });
    $('flowSearch').oninput = () => {
      state.flowDrilled = false;
      if (state.flowSearchTimer) clearTimeout(state.flowSearchTimer);
      state.flowSearchTimer = setTimeout(() => {
        state.flowQuery = $('flowSearch').value.trim();
        loadTrafficFlows();
      }, 250);
    };
    bindAsync($('btnEnrichFlows'), 'onclick', async () => {
      const r = await api('/api/traffic/flows/enrich', {
        method: 'POST',
        body: JSON.stringify({ mac: state.flowMac, range: state.flowRange }),
      });
      const rem = Number(r.remaining) || 0;
      if (r.resolved > 0) {
        const suffix = rem > 0 ? `（剩余 ${rem} 个可再点一次或等后台自动补全）` : '';
        toast(`已补查识别 ${r.resolved} 个公网 IP 归属${suffix}`, 'ok');
      } else {
        toast(rem > 0 ? `暂未查到新结果（仍有 ${rem} 个待查，可能网络繁忙）` : '当前没有新的待补查公网 IP（或已全部缓存）', '');
      }
      await loadTrafficFlows();
    });
    bindAsync($('btnReloadFlows'), 'onclick', loadTrafficFlows);
    document.querySelectorAll('#rqPresets .rq-chip').forEach((chip) => {
      bindAsync(chip, 'onclick', async () => {
        document.querySelectorAll('#rqPresets .rq-chip').forEach((c) => c.classList.remove('active'));
        chip.classList.add('active');
        applyRangePreset(chip.dataset.rqpreset);
        await loadRangeTraffic();
      });
    });
    $('wtCancel').onclick = () => $('wheelTimeModal').classList.remove('open');
    $('wheelTimeModal').onclick = (e) => { if (e.target === $('wheelTimeModal')) $('wheelTimeModal').classList.remove('open'); };
    $('wtDate').onchange = updateWheelPreview;
    $('wtNow').onclick = () => {
      const n = new Date();
      $('wtDate').value = formatDatePart(n.getTime());
      setWheelValues(n.getHours(), n.getMinutes(), n.getSeconds(), true);
    };
    $('wtZero').onclick = () => setWheelValues(0, 0, 0, true);
    $('wtEndOfDay').onclick = () => setWheelValues(23, 59, 59, true);
    bindAsync($('wtConfirm'), 'onclick', async () => {
      const ITEM_H = 44;
      const liveH = Math.max(0, Math.min(23, Math.round($('wheelH').scrollTop / ITEM_H)));
      const liveM = Math.max(0, Math.min(59, Math.round($('wheelM').scrollTop / ITEM_H)));
      const liveS = Math.max(0, Math.min(59, Math.round($('wheelS').scrollTop / ITEM_H)));
      state.wtH = liveH; state.wtM = liveM; state.wtS = liveS;
      const dStr = $('wtDate').value || localTodayStr();
      const [yy, mm, dd] = dStr.split('-').map(Number);
      const picked = new Date(yy, (mm || 1) - 1, dd || 1, liveH, liveM, liveS, 0).getTime();
      if (state.wtTarget === 'start') state.rqStartMs = picked;
      else state.rqEndMs = picked;
      if (state.rqStartMs > state.rqEndMs) {
        const tmp = state.rqStartMs;
        state.rqStartMs = state.rqEndMs;
        state.rqEndMs = tmp;
        toast('开始时间晚于结束时间，已自动对调', '');
      }
      state.rqPreset = '';
      document.querySelectorAll('#rqPresets .rq-chip').forEach((c) => c.classList.remove('active'));
      state.rqInited = true;
      updateRangeButtons();
      $('wheelTimeModal').classList.remove('open');
      await loadRangeTraffic();
    });
    bindAsync($('tfHourlyDate'), 'onchange', async () => {
      state.hourlySelectedHour = -1;
      await loadTrafficHourly($('tfHourlyDate').value);
    });
    $('tfHourlyHourSelect').onchange = () => {
      state.hourlySelectedHour = Number($('tfHourlyHourSelect').value);
      renderTrafficHourly();
    };
    document.querySelectorAll('#dmChartTabs .tab').forEach((t) => {
      bindAsync(t, 'onclick', async () => {
        state.modalChartMode = t.dataset.dmmode;
        await renderDeviceModalChart();
      });
    });
    bindAsync($('dmHourlyDate'), 'onchange', async () => {
      state.modalHourlyDay = $('dmHourlyDate').value || localTodayStr();
      await renderDeviceModalChart();
    });
    $('btnExportCsv').onclick = () => {
      let url = `/api/traffic/export.csv?range=${encodeURIComponent(state.range)}`;
      if (state.range === 'custom' && $('tfStart').value && $('tfEnd').value) {
        url += `&start=${encodeURIComponent($('tfStart').value)}&end=${encodeURIComponent($('tfEnd').value)}`;
      }
      location.href = url;
    };
    document.querySelectorAll('#trafficTable th[data-sort]').forEach((th) => {
      th.onclick = () => {
        if (state.sortKey === th.dataset.sort) state.sortDir *= -1;
        else { state.sortKey = th.dataset.sort; state.sortDir = -1; }
        renderTrafficTable(state.trafficTotals);
      };
    });

    bindAsync($('btnSaveCpeTraffic'), 'onclick', async () => {
      await api('/api/traffic/cpe-settings', {
        method: 'POST',
        body: JSON.stringify({
          daySwitch: $('ctDaySwitch').checked ? '1' : '0',
          dayLimitMb: Number($('ctDayMb').value || 0),
          monthSwitch: $('ctMonthSwitch').checked ? '1' : '0',
          monthLimitGb: Number($('ctMonthGb').value || 0),
          monthStartDay: Number($('ctStartDay').value || 1),
        }),
      });
      toast('官方流量阈值已保存', 'ok');
    });
    bindAsync($('btnCalibTraffic'), 'onclick', async () => {
      const gb = Number($('ctCalibGb').value);
      if (!Number.isFinite(gb) || gb < 0) return toast('请输入有效的 GB 数值', 'err');
      await api('/api/traffic/calibrate', { method: 'POST', body: JSON.stringify({ gb }) });
      toast('已完成月流量校准', 'ok');
      await loadTraffic();
    });
    bindAsync($('btnClearCpeTraffic'), 'onclick', async () => {
      if (!confirm('确认清空 LG6151M 官方流量统计？（本平台历史数据库不会被清空）')) return;
      await api('/api/traffic/clear', { method: 'POST' });
      toast('官方统计已清空', 'ok');
      await loadTraffic();
    });

    // Devices tabs
    document.querySelectorAll('#deviceTabs .tab').forEach((t) => {
      t.onclick = () => {
        document.querySelectorAll('#deviceTabs .tab').forEach((x) => x.classList.remove('active'));
        t.classList.add('active');
        const isOn = t.dataset.dtab === 'online';
        $('devOnlineWrap').style.display = isOn ? 'block' : 'none';
        $('devOfflineWrap').style.display = isOn ? 'none' : 'block';
        $('btnCleanOffline').style.display = isOn ? 'none' : 'inline-flex';
        if (isOn) loadOnlineDevices(); else loadOfflineDevices();
      };
    });
    $('devSearch').oninput = renderOnlineDevices;
    bindAsync($('btnCleanOffline'), 'onclick', async () => {
      if (!confirm('确认删除所有离线设备历史记录？')) return;
      const off = await api('/api/devices/offline');
      const indexes = (off.devices || []).map((d) => d.index);
      if (!indexes.length) return toast('没有可删除的离线记录');
      await api('/api/devices/offline/delete', { method: 'POST', body: JSON.stringify({ indexes }) });
      toast('已批量删除离线记录', 'ok');
      await loadOfflineDevices();
    });

    // Device Modal
    $('dmClose').onclick = () => $('deviceModal').classList.remove('open');
    $('deviceModal').onclick = (e) => { if (e.target === $('deviceModal')) $('deviceModal').classList.remove('open'); };
    bindAsync($('dmSaveAlias'), 'onclick', async () => {
      await api('/api/devices/alias', {
        method: 'POST',
        body: JSON.stringify({ mac: state.modalMac, alias: $('dmAliasInput').value.trim(), syncCpe: true }),
      });
      toast('备注已保存', 'ok');
      await openDeviceModal(state.modalMac);
      if (state.page === 'traffic') await loadTraffic();
      if (state.page === 'devices') await loadOnlineDevices();
    });
    bindAsync($('dmSaveLimit'), 'onclick', async () => {
      await api('/api/devices/limit', {
        method: 'POST',
        body: JSON.stringify({ mac: state.modalMac, upMbps: Number($('dmLimitUp').value || 0), downMbps: Number($('dmLimitDown').value || 0) }),
      });
      toast('单设备限速已下发', 'ok');
      await openDeviceModal(state.modalMac);
    });
    bindAsync($('dmToggleBlock'), 'onclick', async () => {
      const blocked = $('dmToggleBlock').dataset.blocked === '1';
      await api('/api/devices/blacklist', {
        method: 'POST',
        body: JSON.stringify({ mac: state.modalMac, block: !blocked }),
      });
      toast(blocked ? '已恢复上网' : '已拉黑断网', 'ok');
      await openDeviceModal(state.modalMac);
    });
    bindAsync($('dmBindDhcp'), 'onclick', async () => {
      await api('/api/devices/dhcp', {
        method: 'POST',
        body: JSON.stringify({ mac: state.modalMac, ip: $('dmBindDhcp').dataset.ip, bind: true }),
      });
      toast('已绑定静态 DHCP', 'ok');
    });

    // SMS
    $('btnReloadSms').onclick = loadSms;
    $('btnNewSms').onclick = () => {
      $('smsNewPhoneRow').style.display = 'flex';
      $('smsActivePhone').textContent = '新建短信';
      $('btnDelThread').style.display = 'none';
      $('smsMsgs').innerHTML = '<div class="empty">输入号码与内容后发送</div>';
      $('smsToInput').focus();
    };
    bindAsync($('btnSendSms'), 'onclick', async () => {
      const to = $('smsNewPhoneRow').style.display === 'flex' ? $('smsToInput').value.trim() : state.activeSmsPhone;
      const content = $('smsContentInput').value.trim();
      if (!to || !content) return toast('请填写收件人和短信内容', 'err');
      await api('/api/sms/send', { method: 'POST', body: JSON.stringify({ phone: to, content }) });
      $('smsContentInput').value = '';
      $('smsNewPhoneRow').style.display = 'none';
      state.activeSmsPhone = to;
      toast('短信已发送', 'ok');
      await loadSms();
    });
    bindAsync($('btnDelThread'), 'onclick', async () => {
      if (!state.activeSmsPhone || !confirm(`删除与 ${state.activeSmsPhone} 的全部短信？`)) return;
      await api('/api/sms/delete-session', { method: 'POST', body: JSON.stringify({ phone: state.activeSmsPhone }) });
      state.activeSmsPhone = '';
      toast('会话已删除', 'ok');
      await loadSms();
    });
    bindAsync($('smsEnableSwitch'), 'onchange', async () => {
      await api('/api/sms/switch', { method: 'POST', body: JSON.stringify({ enable: $('smsEnableSwitch').checked }) });
      toast('短信接收开关已更新', 'ok');
    });

    // Control tabs & actions
    document.querySelectorAll('#ctrlTabs .tab').forEach((t) => {
      t.onclick = () => {
        document.querySelectorAll('#ctrlTabs .tab').forEach((x) => x.classList.remove('active'));
        t.classList.add('active');
        loadControlPane(t.dataset.ctab);
      };
    });
    $('mnMode').onchange = syncEndcOptions;
    bindAsync($('btnSaveMobile'), 'onclick', async () => {
      await api('/api/control/mobile', {
        method: 'POST',
        body: JSON.stringify({
          networkMode: $('mnMode').value,
          endc: $('mnEndc').value,
          dataEnable: $('mnData').checked ? '1' : '0',
          roamingEnable: $('mnRoaming').checked ? '1' : '0',
          caEnable: $('mnCa').checked ? '1' : '0',
          airplaneEnable: $('mnAirplane').checked ? '1' : '0',
        }),
      });
      toast('移动网络设置已应用', 'ok');
    });
    bindAsync($('btnAddApn'), 'onclick', async () => {
      await api('/api/control/apn/add', {
        method: 'POST',
        body: JSON.stringify({
          profileName: $('apnProfile').value.trim(),
          apn: $('apnName').value.trim(),
          username: $('apnUser').value.trim(),
          password: $('apnPass').value,
        }),
      });
      toast('APN 已添加', 'ok');
      await loadControlPane('mobile');
    });
    bindAsync($('btnRestoreApn'), 'onclick', async () => {
      await api('/api/control/apn/restore', { method: 'POST' });
      toast('已恢复默认 APN', 'ok');
      await loadControlPane('mobile');
    });
    bindAsync($('btnSaveBands'), 'onclick', async () => {
      const nr = Array.from($('nrBandGrid').querySelectorAll('input:checked')).map((i) => i.value).join(',');
      const lte = Array.from($('lteBandGrid').querySelectorAll('input:checked')).map((i) => i.value).join(',');
      await api('/api/developer/bands', {
        method: 'POST',
        body: JSON.stringify({ enable: $('lbEnable').checked ? '1' : '0', nrBands: nr, lteBands: lte }),
      });
      toast('锁频配置已保存', 'ok');
    });
    bindAsync($('lcEnable'), 'onchange', async () => {
      await api('/api/developer/cells/toggle', { method: 'POST', body: JSON.stringify({ enable: $('lcEnable').checked ? '1' : '0' }) });
      toast('锁小区开关已更新', 'ok');
    });
    bindAsync($('btnAddCell'), 'onclick', async () => {
      await api('/api/developer/cells/add', {
        method: 'POST',
        body: JSON.stringify({ act: $('lcAct').value, arfcn: $('lcArfcn').value.trim(), pci: $('lcPci').value.trim() }),
      });
      toast('已添加锁定小区', 'ok');
      await loadControlPane('dev');
    });
    bindAsync($('btnSaveWifiArea'), 'onclick', async () => {
      await api('/api/developer/wifi-area', { method: 'POST', body: JSON.stringify({ code: $('wifiAreaSelect').value }) });
      toast('Wi-Fi 地区码已更新', 'ok');
    });
    bindAsync($('btnSaveW24'), 'onclick', async () => {
      await api('/api/wifi/basic', {
        method: 'POST',
        body: JSON.stringify({ is5g: false, radioEnable: $('w24Enable').checked ? '1' : '0', ssid: $('w24Ssid').value.trim(), password: $('w24Pwd').value, hide: $('w24Hide').checked ? '0' : '1' }),
      });
      toast('2.4G Wi-Fi 已保存', 'ok');
    });
    bindAsync($('btnSaveW5'), 'onclick', async () => {
      await api('/api/wifi/basic', {
        method: 'POST',
        body: JSON.stringify({ is5g: true, radioEnable: $('w5Enable').checked ? '1' : '0', ssid: $('w5Ssid').value.trim(), password: $('w5Pwd').value, hide: $('w5Hide').checked ? '0' : '1' }),
      });
      toast('5G Wi-Fi 已保存', 'ok');
    });
    bindAsync($('btnSaveBS'), 'onclick', async () => {
      await api('/api/wifi/band-steering', { method: 'POST', body: JSON.stringify({ enable: $('wBandSteer').checked ? '1' : '0' }) });
      toast('双频合一已更新', 'ok');
    });
    bindAsync($('btnSaveGuest'), 'onclick', async () => {
      await api('/api/wifi/guest', { method: 'POST', body: JSON.stringify({ enable: $('wGuestEnable').checked ? '1' : '0', ssid: $('wGuestSsid').value.trim(), password: $('wGuestPwd').value }) });
      toast('访客 Wi-Fi 已保存', 'ok');
    });
    bindAsync($('btnSaveMlo'), 'onclick', async () => {
      await api('/api/wifi/mlo', { method: 'POST', body: JSON.stringify({ enable: $('wMloEnable').checked ? '1' : '0', ssid: $('wMloSsid').value.trim(), password: $('wMloPwd').value }) });
      toast('Wi-Fi 7 MLO 已保存', 'ok');
    });
    bindAsync($('btnSaveLed'), 'onclick', async () => {
      await api('/api/system/led', { method: 'POST', body: JSON.stringify({ enable: $('hwLed').checked ? '1' : '0' }) });
      toast('LED 灯光已切换', 'ok');
    });
    bindAsync($('btnSaveFan'), 'onclick', async () => {
      await api('/api/system/fan', { method: 'POST', body: JSON.stringify({ mode: $('hwFan').value }) });
      toast('风扇策略已更新', 'ok');
    });
    bindAsync($('btnSaveTimedReboot'), 'onclick', async () => {
      await api('/api/system/timed-reboot', { method: 'POST', body: JSON.stringify({ enable: $('trEnable').checked ? '1' : '0', time: $('trTime').value.trim(), repeatDays: $('trDays').value }) });
      toast('定时重启已保存', 'ok');
    });
    bindAsync($('btnRebootNow'), 'onclick', async () => {
      if (!confirm('确认立即重启 LG6151M？网络将中断约 60 秒。')) return;
      await api('/api/system/reboot', { method: 'POST' });
      toast('已发送重启指令', 'ok');
    });
    $('btnRunPing').onclick = () => runDiag('ping');
    $('btnRunTrace').onclick = () => runDiag('traceroute');

    // Settings
    bindAsync($('btnSaveSettings'), 'onclick', async () => {
      const payload = {
        cpeHost: $('cfgHost').value.trim(),
        cpeUser: $('cfgUser').value.trim(),
        pollIntervalSec: Number($('cfgPollSec').value || 2),
        standbyIntervalSec: Number($('cfgStandbySec').value || 60),
        billingStartDay: Number($('cfgBillDay').value || 1),
        alertDayGb: Number($('cfgAlertDayGb').value || 0),
        alertMonthGb: Number($('cfgAlertMonthGb').value || 0),
        alertDeviceDayGb: Number($('cfgAlertDevGb').value || 0),
        sourceMode: $('cfgSourceMode').value,
      };
      if ($('cfgPass').value) payload.cpePass = $('cfgPass').value;
      await api('/api/settings', { method: 'POST', body: JSON.stringify(payload) });
      toast('配置已保存并立即生效', 'ok');
      await loadStatus();
      await loadSettings();
    });
    bindAsync($('btnTestConn'), 'onclick', async () => {
      const res = await api('/api/settings/test', { method: 'POST' });
      toast(`连接成功: ${res.model || 'LG6151M'} (${res.softwareVersion || ''})`, 'ok');
    });
    bindAsync($('btnRegenToken'), 'onclick', async () => {
      await api('/api/settings', { method: 'POST', body: JSON.stringify({ regenProbeToken: true }) });
      toast('探针 Token 已重新生成', 'ok');
      await loadSettings();
    });
    $('btnGoSetup').onclick = () => {
      switchPage('settings');
      setTimeout(() => $('cfgPass')?.focus(), 120);
    };
    $('btnCopyOwCmd').onclick = () => {
      copyText($('owInstallCmd').textContent)
        .then(() => toast('已复制安装命令', 'ok'))
        .catch(() => toast('自动复制失败，请手动选中命令复制', 'err'));
    };
  }

  async function runDiag(kind) {
    const host = $('diagHost').value.trim();
    if (!host) return toast('请输入目标地址', 'err');
    $('diagOut').textContent = `正在启动 ${kind} ${host} ...`;
    if (state.diagTimer) clearInterval(state.diagTimer);
    try {
      await api(`/api/system/${kind}`, { method: 'POST', body: JSON.stringify({ host }) });
      let tries = 0;
      state.diagTimer = setInterval(async () => {
        tries++;
        try {
          const res = await api(`/api/system/${kind}/result`);
          $('diagOut').textContent = res.output || JSON.stringify(res, null, 2);
          if (res.done || tries >= 25) clearInterval(state.diagTimer);
        } catch (err) {
          if (tries >= 25) {
            $('diagOut').textContent = '诊断超时: ' + (err.message || err);
            clearInterval(state.diagTimer);
          } else {
            $('diagOut').textContent = `路由器繁忙，正在重试获取结果 (${tries})...`;
          }
        }
      }, 2000);
    } catch (e) {
      $('diagOut').textContent = '诊断失败: ' + e.message;
    }
  }

  // ---------- Boot ----------
  initTheme();
  bindEvents();
  loadStatus();
  loadPage('overview', true);
  let tickCount = 0;
  state.pollTimer = setInterval(() => {
    tickCount++;
    loadStatus();
    if (state.page === 'overview') loadOverview();
    else if (state.page === 'devices' && $('devOnlineWrap').style.display !== 'none') loadOnlineDevices();
    else if (state.page === 'traffic' && tickCount % 3 === 0 && state.range !== 'custom') {
      const modalOpen = $('wheelTimeModal')?.classList.contains('open') || $('deviceModal')?.classList.contains('open');
      const activeEl = document.activeElement;
      const editing = activeEl && $('sec-traffic').contains(activeEl) && /^(INPUT|SELECT|TEXTAREA)$/.test(activeEl.tagName);
      if (!editing && !modalOpen) loadTraffic().catch(() => {});
    }
  }, 3000);
})();
