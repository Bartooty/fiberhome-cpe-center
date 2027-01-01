/* Lightweight zero-dependency SVG chart renderer for FiberHome CPE Center */
(function (global) {
  function escXml(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[c]));
  }

  function fmtBytes(b) {
    const n = Math.max(0, Number(b) || 0);
    if (n >= 1099511627776) return (n / 1099511627776).toFixed(2) + ' TB';
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(2) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return Math.round(n) + ' B';
  }

  function fmtBps(bps) {
    const n = Math.max(0, Number(bps) || 0);
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' Gbps';
    if (n >= 1048576) return (n / 1048576).toFixed(2) + ' Mbps';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' Kbps';
    return Math.round(n) + ' bps';
  }

  function dualLineChart(container, seriesA, seriesB, opts = {}) {
    if (!container) return;
    const w = Math.max(280, container.clientWidth || 560);
    const h = opts.height || parseInt(container.style.height, 10) || 220;
    const padL = opts.padL ?? 54, padR = 14, padT = 14, padB = 26;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;
    const n = Math.max(seriesA.length, seriesB.length);
    if (n < 2) {
      container.innerHTML = '<div class="empty">正在采集曲线数据...</div>';
      return;
    }

    const colorA = opts.colorA || '#f59e0b';
    const colorB = opts.colorB || '#38bdf8';
    const allVals = [...seriesA, ...seriesB].filter((v) => v !== null && Number.isFinite(Number(v))).map(Number);
    if (!allVals.length) {
      container.innerHTML = '<div class="empty">正在采集曲线数据...</div>';
      return;
    }
    let minV = opts.autoMin ? Math.min(...allVals) : 0;
    let maxV = Math.max(...allVals, minV + 1);
    if (opts.autoMin) {
      const span = Math.max(4, maxV - minV);
      minV = Math.floor(minV - span * 0.12);
      maxV = Math.ceil(maxV + span * 0.12);
    } else {
      maxV = maxV * 1.15;
    }
    const range = Math.max(1e-6, maxV - minV);
    const xAt = (i) => padL + (i / (n - 1)) * innerW;
    const yAt = (v) => padT + innerH - ((Number(v) - minV) / range) * innerH;

    const pathOf = (arr) => arr.map((v, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(v ?? minV).toFixed(1)}`).join(' ');
    const areaOf = (arr) => {
      if (!arr.length) return '';
      const p = pathOf(arr);
      return `${p} L${xAt(arr.length - 1).toFixed(1)},${(padT + innerH).toFixed(1)} L${xAt(0).toFixed(1)},${(padT + innerH).toFixed(1)} Z`;
    };

    const fmtY = opts.fmtY || fmtBps;
    let grid = '';
    for (let i = 0; i <= 3; i++) {
      const val = minV + (range * i) / 3;
      const y = yAt(val).toFixed(1);
      grid += `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(148,163,184,0.16)" stroke-dasharray="3,4"/>`;
      grid += `<text x="${padL - 7}" y="${Number(y) + 4}" text-anchor="end" font-size="10" fill="#94a3b8">${fmtY(val)}</text>`;
    }

    const labels = opts.labels || [];
    let xLabels = '';
    if (labels.length >= 2) {
      const step = Math.max(1, Math.floor(labels.length / 5));
      for (let i = 0; i < labels.length; i += step) {
        xLabels += `<text x="${xAt(i).toFixed(1)}" y="${h - 7}" text-anchor="middle" font-size="10" fill="#64748b">${escXml(labels[i])}</text>`;
      }
    }

    const uid = 'cg' + Math.random().toString(36).slice(2, 7);
    container.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}">
      <defs>
        <linearGradient id="${uid}a" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${colorA}" stop-opacity="0.28"/><stop offset="100%" stop-color="${colorA}" stop-opacity="0"/></linearGradient>
        <linearGradient id="${uid}b" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${colorB}" stop-opacity="0.3"/><stop offset="100%" stop-color="${colorB}" stop-opacity="0"/></linearGradient>
      </defs>
      ${grid}
      ${opts.fill !== false ? `<path d="${areaOf(seriesB)}" fill="url(#${uid}b)"/><path d="${areaOf(seriesA)}" fill="url(#${uid}a)"/>` : ''}
      <path d="${pathOf(seriesB)}" fill="none" stroke="${colorB}" stroke-width="2.2" stroke-linejoin="round"/>
      <path d="${pathOf(seriesA)}" fill="none" stroke="${colorA}" stroke-width="2" stroke-linejoin="round"/>
      ${xLabels}
    </svg>`;
  }

  function stackedBarChart(container, items, opts = {}) {
    if (!container) return;
    if (!items || !items.length) {
      container.innerHTML = '<div class="empty">暂无历史数据</div>';
      return;
    }
    const w = Math.max(280, container.clientWidth || 540);
    const h = opts.height || parseInt(container.style.height, 10) || 230;
    const padL = 56, padR = 12, padT = 14, padB = 28;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;
    const maxV = Math.max(...items.map((d) => (Number(d.txBytes) || 0) + (Number(d.rxBytes) || 0)), 1024);
    const slotW = innerW / items.length;
    const barW = Math.min(28, Math.max(5, slotW * 0.62));

    let grid = '';
    for (let i = 0; i <= 3; i++) {
      const val = (maxV * i) / 3;
      const y = padT + innerH - (val / maxV) * innerH;
      grid += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${w - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.16)" stroke-dasharray="3,4"/>`;
      grid += `<text x="${padL - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10" fill="#94a3b8">${fmtBytes(val)}</text>`;
    }

    let bars = '';
    const maxLabels = Math.max(4, Math.floor(innerW / 44));
    const labelStep = Math.max(1, Math.ceil(items.length / maxLabels));
    const lastRegular = Math.floor((items.length - 1) / labelStep) * labelStep;
    const showLast = (items.length - 1 - lastRegular) >= Math.max(2, Math.ceil(labelStep * 0.6));
    const hasClick = typeof opts.onBarClick === 'function';
    const selectedIdx = Number.isInteger(opts.selectedIdx) ? opts.selectedIdx : -1;
    items.forEach((d, idx) => {
      const tx = Math.max(0, Number(d.txBytes) || 0);
      const rx = Math.max(0, Number(d.rxBytes) || 0);
      const rxH = (rx / maxV) * innerH;
      const txH = (tx / maxV) * innerH;
      const slotX = padL + idx * slotW;
      const cx = slotX + slotW / 2;
      const x = cx - barW / 2;
      const yRx = padT + innerH - rxH;
      const yTx = yRx - txH;
      const tip = escXml(`${d.label}: 上传 ${fmtBytes(tx)} / 下载 ${fmtBytes(rx)} / 总 ${fmtBytes(tx + rx)}`);
      const gAttrs = hasClick ? ` data-bar-idx="${idx}" style="cursor:pointer"` : '';
      bars += `<g${gAttrs}><title>${tip}</title>`;
      if (idx === selectedIdx) {
        bars += `<rect x="${(slotX + 1).toFixed(1)}" y="${padT}" width="${Math.max(4, slotW - 2).toFixed(1)}" height="${innerH}" rx="4" fill="rgba(56,189,248,0.14)" stroke="rgba(56,189,248,0.45)" stroke-width="1"/>`;
      }
      if (hasClick) {
        bars += `<rect x="${slotX.toFixed(1)}" y="${padT}" width="${slotW.toFixed(1)}" height="${innerH}" fill="transparent"/>`;
      }
      if (rxH > 0) bars += `<rect x="${x.toFixed(1)}" y="${yRx.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1, rxH).toFixed(1)}" rx="3" fill="#38bdf8"/>`;
      if (txH > 0) bars += `<rect x="${x.toFixed(1)}" y="${yTx.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1, txH).toFixed(1)}" rx="3" fill="#f59e0b"/>`;
      bars += `</g>`;
      if (idx % labelStep === 0 || (idx === items.length - 1 && showLast)) {
        bars += `<text x="${cx.toFixed(1)}" y="${h - 8}" text-anchor="middle" font-size="10" fill="${idx === selectedIdx ? '#38bdf8' : '#64748b'}" font-weight="${idx === selectedIdx ? '700' : '400'}">${escXml(d.label)}</text>`;
      }
    });

    container.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}">${grid}${bars}</svg>`;
    if (hasClick) {
      container.querySelectorAll('[data-bar-idx]').forEach((g) => {
        g.onclick = () => {
          const i = Number(g.dataset.barIdx);
          if (Number.isInteger(i) && items[i]) opts.onBarClick(i, items[i]);
        };
      });
    }
  }

  function donutChart(container, items, opts = {}) {
    if (!container) return;
    const filtered = (items || []).filter((d) => (Number(d.value) || 0) > 0);
    if (!filtered.length) {
      container.innerHTML = `<div class="empty">${escXml(opts.emptyText || '正在累计各设备流量...')}</div>`;
      return;
    }
    const palette = ['#38bdf8', '#a78bfa', '#f59e0b', '#22c55e', '#f43f5e', '#14b8a6', '#64748b'];
    const total = filtered.reduce((s, d) => s + Number(d.value), 0);
    const size = 148, r = 52, cx = 74, cy = 74, circ = 2 * Math.PI * r;
    let offset = 0;
    let segs = '';
    const legendRows = [];

    const display = filtered.length > 6
      ? [
          ...filtered.slice(0, 5),
          { label: opts.otherLabel || '其他设备', value: filtered.slice(5).reduce((s, d) => s + Number(d.value), 0) },
        ]
      : filtered;

    display.forEach((d, idx) => {
      const pct = Number(d.value) / total;
      const dash = Math.max(0, pct * circ);
      const col = palette[idx % palette.length];
      const safeLabel = escXml(d.label);
      segs += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${col}" stroke-width="20" stroke-dasharray="${dash.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})"><title>${safeLabel}: ${fmtBytes(d.value)} (${(pct * 100).toFixed(1)}%)</title></circle>`;
      offset += dash;
      legendRows.push(`<div style="display:flex;align-items:center;gap:6px;font-size:11.5px;margin:4px 0;min-width:0">
        <i style="width:8px;height:8px;border-radius:3px;background:${col};flex-shrink:0"></i>
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1">${safeLabel}</span>
        <b style="font-variant-numeric:tabular-nums">${(pct * 100).toFixed(0)}%</b>
      </div>`);
    });

    container.innerHTML = `<div style="display:flex;align-items:center;gap:14px;height:100%;flex-wrap:nowrap">
      <svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" style="flex-shrink:0">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="20"/>
        ${segs}
        <text x="${cx}" y="${cy - 3}" text-anchor="middle" font-size="11" fill="#94a3b8">总计</text>
        <text x="${cx}" y="${cy + 14}" text-anchor="middle" font-size="12" font-weight="800" fill="currentColor">${fmtBytes(total)}</text>
      </svg>
      <div style="flex:1;min-width:0;overflow:hidden">${legendRows.join('')}</div>
    </div>`;
  }

  global.CpeCharts = { fmtBytes, fmtBps, dualLineChart, stackedBarChart, donutChart };
})(window);
