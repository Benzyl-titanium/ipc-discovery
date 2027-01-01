(function () {
  'use strict';

  const PROTOCOL_META = {
    'onvif-wsdiscovery': { label: 'ONVIF', cls: 'proto-onvif' },
    'onvif-http': { label: 'ONVIF-HTTP', cls: 'proto-onvif' },
    'uniview-wsdiscovery': { label: 'UNV', cls: 'proto-unv' },
    'uniview-lapi': { label: 'UNV-LAPI', cls: 'proto-unv' },
    'hikvision-sadp': { label: 'SADP', cls: 'proto-sadp' },
    'hikvision-csadp': { label: 'SADP-L2', cls: 'proto-sadp' },
    'hikvision-isapi': { label: 'HIK-ISAPI', cls: 'proto-sadp' },
    'dahua-dvrip': { label: 'DVRIP', cls: 'proto-dahua' },
    'dahua-dhip': { label: 'DHIP', cls: 'proto-dahua' },
    'dahua-http': { label: 'DH-HTTP', cls: 'proto-dahua' },
    'xiongmai-dvrip': { label: 'XM', cls: 'proto-xm' },
    'tiandy-nvss': { label: 'NVSS', cls: 'proto-tiandy' },
    'tplink-escp': { label: 'TP-ESCP', cls: 'proto-netdev' },
    'tplink-switch-http': { label: 'TP-Switch', cls: 'proto-netdev' },
    'dahua-switch': { label: 'DH-Switch', cls: 'proto-netdev' },
    'switch-http': { label: 'Switch', cls: 'proto-netdev' },
    'lldp': { label: 'LLDP', cls: 'proto-netdev' },
    'arp': { label: 'ARP', cls: 'proto-l2' },
    'dhcp': { label: 'DHCP', cls: 'proto-l2' }
  };

  const state = {
    running: false,
    scanning: false,
    l3Scanning: false,
    busy: false,
    isRoot: true,
    platform: 'linux',
    npcapAvailable: false,
    interfaces: [],
    devices: [],
    lastResult: null,
    filter: 'all',
    searchQuery: '',
    selectedKeys: new Set(),
    lastClickedKey: null,
    autoRefreshMs: 5000,
    refreshTimer: null
  };

  // DOM references
  const els = {
    versionBadge: document.getElementById('version-badge'),
    privilegeBadge: document.getElementById('privilege-badge'),
    serviceBadge: document.getElementById('service-badge'),
    rootHint: document.getElementById('root-hint'),
    errorBanner: document.getElementById('error-banner'),
    warningsBanner: document.getElementById('warnings-banner'),
    ifaceSelect: document.getElementById('iface-select'),
    refreshIfaceBtn: document.getElementById('refresh-iface-btn'),
    autoRefreshSelect: document.getElementById('auto-refresh-select'),
    scanBtn: document.getElementById('scan-btn'),
    scanSpinner: document.getElementById('scan-spinner'),
    scanBtnText: document.getElementById('scan-btn-text'),
    l3PresetSelect: document.getElementById('l3-preset-select'),
    l3SubnetInput: document.getElementById('l3-subnet-input'),
    l3TempRouteChk: document.getElementById('l3-temp-route-chk'),
    l3GatewayInput: document.getElementById('l3-gateway-input'),
    l3PortsInput: document.getElementById('l3-ports-input'),
    l3ScanBtn: document.getElementById('l3-scan-btn'),
    l3ScanSpinner: document.getElementById('l3-scan-spinner'),
    l3ScanBtnText: document.getElementById('l3-scan-btn-text'),
    l3CancelBtn: document.getElementById('l3-cancel-btn'),
    l3ProgressWrap: document.getElementById('l3-progress-wrap'),
    l3ProgressFill: document.getElementById('l3-progress-fill'),
    l3ProgressText: document.getElementById('l3-progress-text'),
    clearBtn: document.getElementById('clear-btn'),
    toggleServiceBtn: document.getElementById('toggle-service-btn'),
    toggleSettingsBtn: document.getElementById('toggle-settings-btn'),
    settingsPanel: document.getElementById('settings-panel'),
    saveSettingsBtn: document.getElementById('save-settings-btn'),

    cfgProbeInterval: document.getElementById('cfg-probe-interval'),
    cfgScanWait: document.getElementById('cfg-scan-wait'),
    cfgRetries: document.getElementById('cfg-retries'),
    cfgOnlineWindow: document.getElementById('cfg-online-window'),
    cfgCacheTtl: document.getElementById('cfg-cache-ttl'),
    cfgOnvif: document.getElementById('cfg-onvif'),
    cfgUniview: document.getElementById('cfg-uniview'),
    cfgSadp: document.getElementById('cfg-sadp'),
    cfgDahua: document.getElementById('cfg-dahua'),
    cfgXiongmai: document.getElementById('cfg-xiongmai'),
    cfgTiandy: document.getElementById('cfg-tiandy'),
    cfgDirectedBcast: document.getElementById('cfg-directed-bcast'),

    statTotal: document.getElementById('stat-total'),
    statIfaceInfo: document.getElementById('stat-iface-info'),
    statCameras: document.getElementById('stat-cameras'),
    statCandidates: document.getElementById('stat-candidates'),
    statOui: document.getElementById('stat-oui'),
    statOnline: document.getElementById('stat-online'),
    statRecent: document.getElementById('stat-recent'),
    statProbes: document.getElementById('stat-probes'),
    statDgrams: document.getElementById('stat-dgrams'),
    statArp: document.getElementById('stat-arp'),

    tabCountAll: document.getElementById('tab-count-all'),
    tabCountCamera: document.getElementById('tab-count-camera'),
    tabCountNetdev: document.getElementById('tab-count-netdev'),
    tabCountCandidate: document.getElementById('tab-count-candidate'),
    tabCountOnline: document.getElementById('tab-count-online'),

    searchInput: document.getElementById('search-input'),
    selectionSummary: document.getElementById('selection-summary'),
    selectionCountText: document.getElementById('selection-count-text'),
    clearSelectionBtn: document.getElementById('clear-selection-btn'),
    selectAllChk: document.getElementById('select-all-chk'),
    exportCsvBtn: document.getElementById('export-csv-btn'),
    exportJsonBtn: document.getElementById('export-json-btn'),
    deviceTable: document.getElementById('device-table'),
    deviceTbody: document.getElementById('device-tbody'),
    emptyState: document.getElementById('empty-state'),
    emptyStateTitle: document.getElementById('empty-state-title'),
    lastUpdatedText: document.getElementById('last-updated-text'),

    detailModal: document.getElementById('detail-modal'),
    modalTitle: document.getElementById('modal-title'),
    modalBody: document.getElementById('modal-body'),
    modalDeepProbeBtn: document.getElementById('modal-deep-probe-btn'),
    modalCloseBtn: document.getElementById('modal-close-btn')
  };

  /* All camera metadata comes from unauthenticated LAN packets.
   * Always create DOM text nodes rather than setting innerHTML. */
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        if (key === 'className') {
          node.className = attrs[key];
        } else if (key === 'onclick') {
          node.addEventListener('click', attrs[key]);
        } else if (attrs[key] !== undefined && attrs[key] !== null) {
          node.setAttribute(key, String(attrs[key]));
        }
      });
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      list.forEach(function (child) {
        if (child === null || child === undefined) return;
        if (child instanceof Node) {
          node.appendChild(child);
        } else {
          node.appendChild(document.createTextNode(String(child)));
        }
      });
    }
    return node;
  }

  function display(val) {
    if (val === null || val === undefined || val === '') return '-';
    return String(val);
  }

  function formatAge(ageMs) {
    const sec = Math.max(0, Math.floor(Number(ageMs || 0) / 1000));
    if (sec < 60) return sec + ' 秒前';
    if (sec < 3600) return Math.floor(sec / 60) + ' 分钟 ' + (sec % 60) + ' 秒前';
    return Math.floor(sec / 3600) + ' 小时前';
  }

  function formatTimestamp(ms) {
    if (!ms) return '-';
    const d = new Date(Number(ms));
    if (isNaN(d.getTime())) return '-';
    return d.toLocaleString('zh-CN', { hour12: false });
  }

  function ipSortValue(ip) {
    const s = String(ip || '');
    const parts = s.split('.');
    if (parts.length === 4 && parts.every(function (p) { return /^\d{1,3}$/.test(p) && Number(p) <= 255; })) {
      return {
        valid: true,
        num: parts.reduce(function (acc, p) { return acc * 256 + Number(p); }, 0),
        raw: s
      };
    }
    return { valid: false, num: 0, raw: s };
  }

  function sortDevicesByIp(devices) {
    return devices.slice().sort(function (a, b) {
      const ia = ipSortValue(a.ip);
      const ib = ipSortValue(b.ip);
      if (ia.valid !== ib.valid) return ia.valid ? -1 : 1;
      if (ia.valid) return ia.num - ib.num;
      return ia.raw < ib.raw ? -1 : ia.raw > ib.raw ? 1 : 0;
    });
  }

  async function apiRequest(path, options) {
    const opts = Object.assign({
      headers: { 'Accept': 'application/json' }
    }, options || {});
    if (opts.body && typeof opts.body === 'object') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, opts);
    let data;
    try {
      data = await resp.json();
    } catch (err) {
      throw new Error('服务器返回了非 JSON 响应 (HTTP ' + resp.status + ')');
    }
    return data;
  }

  function showError(message) {
    if (!message) {
      els.errorBanner.classList.add('hidden');
      els.errorBanner.textContent = '';
      return;
    }
    els.errorBanner.textContent = '';
    els.errorBanner.appendChild(el('strong', null, '错误：'));
    els.errorBanner.appendChild(document.createTextNode(String(message)));
    els.errorBanner.classList.remove('hidden');
  }

  function renderWarnings(warnings) {
    if (!Array.isArray(warnings) || warnings.length === 0) {
      els.warningsBanner.classList.add('hidden');
      els.warningsBanner.textContent = '';
      return;
    }
    els.warningsBanner.textContent = '';
    els.warningsBanner.appendChild(el('strong', null, '运行警告：'));
    const ul = el('ul');
    warnings.forEach(function (w) {
      ul.appendChild(el('li', null, w));
    });
    els.warningsBanner.appendChild(ul);
    els.warningsBanner.classList.remove('hidden');
  }

  function netmaskToPrefix(netmask) {
    if (!netmask) return -1;
    const maskParts = String(netmask).split('.').map(Number);
    if (maskParts.length !== 4 || maskParts.some(function (n) { return isNaN(n) || n < 0 || n > 255; })) {
      return -1;
    }
    let prefix = 0;
    let zeroSeen = false;
    for (let i = 0; i < 4; i++) {
      for (let b = 7; b >= 0; b--) {
        if ((maskParts[i] >> b) & 1) {
          if (zeroSeen) return -1;
          prefix++;
        } else {
          zeroSeen = true;
        }
      }
    }
    return prefix;
  }

  function subnetCidrFromIface(address, netmask) {
    if (!address || !netmask) return '';
    const ipParts = String(address).split('.').map(Number);
    const maskParts = String(netmask).split('.').map(Number);
    const prefix = netmaskToPrefix(netmask);
    if (ipParts.length !== 4 || maskParts.length !== 4 || prefix < 0) return '';
    if (ipParts.some(isNaN) || maskParts.some(isNaN)) return '';

    // Cap large interface masks (e.g. /16) to /24 around interface IP so preset stays <= /22 limit
    const effPrefix = prefix < 22 ? 24 : prefix;
    const effMask = effPrefix === 24 ? [255, 255, 255, 0] : maskParts;
    const netOctets = ipParts.map(function (octet, idx) { return octet & effMask[idx]; });
    return netOctets.join('.') + '/' + effPrefix;
  }

  function syncControlsState() {
    const hasSubnet = Boolean((els.l3SubnetInput.value || '').trim());
    els.scanBtn.disabled = state.busy || !state.running || state.scanning;
    els.l3ScanBtn.disabled = state.busy || !state.running || state.scanning || !hasSubnet;
    els.l3SubnetInput.disabled = state.busy || !state.running;
    els.l3PresetSelect.disabled = state.busy || !state.running;
    els.l3TempRouteChk.disabled = state.busy || !state.running;
    els.l3GatewayInput.disabled = state.busy || !state.running || !els.l3TempRouteChk.checked;
    if (els.l3PortsInput) els.l3PortsInput.disabled = state.busy || !state.running;
    if (els.l3CancelBtn) {
      els.l3CancelBtn.classList.toggle('hidden', !state.l3Scanning);
    }
    els.clearBtn.disabled = state.busy || !state.running;
    els.toggleServiceBtn.disabled = state.busy;
    els.ifaceSelect.disabled = state.busy;
    els.saveSettingsBtn.disabled = state.busy;

    if (state.scanning && !state.l3Scanning) {
      els.scanSpinner.classList.remove('hidden');
      els.scanBtnText.textContent = '二层扫描中...';
    } else {
      els.scanSpinner.classList.add('hidden');
      els.scanBtnText.textContent = '二层立即扫描';
    }

    if (state.l3Scanning) {
      els.l3ScanSpinner.classList.remove('hidden');
      els.l3ScanBtnText.textContent = '三层探测中...';
    } else {
      els.l3ScanSpinner.classList.add('hidden');
      els.l3ScanBtnText.textContent = '三层扫描选定网段';
    }

    if (state.running) {
      els.toggleServiceBtn.textContent = '停止引擎';
      els.toggleServiceBtn.className = 'btn btn-danger';
      if (state.scanning) {
        els.serviceBadge.textContent = '主动扫描中';
        els.serviceBadge.className = 'status-pill pill-scanning';
      } else {
        els.serviceBadge.textContent = '引擎运行中';
        els.serviceBadge.className = 'status-pill pill-running';
      }
    } else {
      els.toggleServiceBtn.textContent = '启动引擎';
      els.toggleServiceBtn.className = 'btn btn-success';
      els.serviceBadge.textContent = '引擎已停止';
      els.serviceBadge.className = 'status-pill pill-stopped';
    }

    if (state.platform === 'windows') {
      if (state.isRoot) {
        els.privilegeBadge.textContent = state.npcapAvailable ? '管理员权限 · Npcap' : '管理员完整权限';
        els.privilegeBadge.className = 'status-pill pill-neutral';
        els.privilegeBadge.title = state.npcapAvailable
          ? '已具备 Windows 管理员权限并加载 Npcap，支持跨网段临时路由/辅助 IP、海康 CSADP 二层发现与实时二层嗅探'
          : '已具备 Windows 管理员权限，支持跨网段临时路由/辅助 IP；安装 Npcap 后可启用海康 CSADP 二层发现与实时二层嗅探';
        els.rootHint.classList.add('hidden');
      } else {
        els.privilegeBadge.textContent = state.npcapAvailable
          ? '普通用户 · Npcap (路由受限)'
          : '普通用户 (临时路由受限)';
        els.privilegeBadge.className = 'status-pill pill-warn';
        els.privilegeBadge.title = state.npcapAvailable
          ? '已加载 Npcap（支持海康 CSADP 二层发现与实时二层嗅探）；跨网段临时路由/辅助 IP 需要管理员权限'
          : '当前为 Windows 普通用户权限，跨网段临时路由/辅助 IP 需要管理员权限；海康 CSADP 二层发现需安装 Npcap';
        els.rootHint.textContent = '';
        els.rootHint.appendChild(el('strong', null, 'Windows 普通用户模式运行中：'));
        els.rootHint.appendChild(document.createTextNode(
          state.npcapAvailable
            ? 'UDP 主动发现协议、Npcap 实时二层嗅探（含海康 CSADP）与系统 ARP 表均可工作；若 Npcap 启用了仅管理员访问或需使用跨网段自动临时路由与辅助 IP，请使用「管理员模式」启动。'
            : '主动发现协议（ONVIF / 宇视 / 海康 SADP(UDP) / 大华 DVRIP & DHIP / 雄迈 / 天地伟业 NVSS / 交换机 ESCP）与系统 ARP 邻居表均可正常工作；如需海康 CSADP 二层发现与实时二层嗅探请安装 Npcap（Wireshark/海康 SADP 工具自带）；如需跨网段自动临时路由与辅助 IP 请使用「管理员模式」启动。'
        ));
        els.rootHint.classList.remove('hidden');
      }
    } else if (state.isRoot) {
      els.privilegeBadge.textContent = 'root 完整权限';
      els.privilegeBadge.className = 'status-pill pill-neutral';
      els.rootHint.classList.add('hidden');
    } else {
      els.privilegeBadge.textContent = '普通用户 (二层受限)';
      els.privilegeBadge.className = 'status-pill pill-warn';
      els.rootHint.classList.remove('hidden');
    }
  }

  function populateConfigForm(cfg) {
    if (!cfg) return;
    els.cfgProbeInterval.value = cfg.probe_interval;
    els.cfgScanWait.value = cfg.scan_wait;
    els.cfgRetries.value = cfg.retries;
    els.cfgOnlineWindow.value = cfg.online_window;
    els.cfgCacheTtl.value = cfg.cache_ttl;
    els.cfgOnvif.checked = Boolean(cfg.enable_onvif);
    els.cfgUniview.checked = Boolean(cfg.enable_uniview);
    els.cfgUniview.disabled = !cfg.enable_onvif;
    els.cfgSadp.checked = Boolean(cfg.enable_sadp);
    els.cfgDahua.checked = Boolean(cfg.enable_dahua);
    if (els.cfgXiongmai) els.cfgXiongmai.checked = cfg.enable_xiongmai !== false;
    if (els.cfgTiandy) els.cfgTiandy.checked = cfg.enable_tiandy !== false;
    els.cfgDirectedBcast.checked = Boolean(cfg.directed_broadcast);
  }

  async function loadInterfaces() {
    try {
      const data = await apiRequest('/api/interfaces');
      const interfaces = data.interfaces || [];
      const configured = data.configured_interface || '';
      const defName = data.default_interface || '';
      state.isRoot = Boolean(data.is_root);
      if (data.platform) state.platform = String(data.platform);
      if (data.npcap_available !== undefined) state.npcapAvailable = Boolean(data.npcap_available);
      state.interfaces = interfaces;

      const kindLabelMap = {
        ethernet: '有线',
        wifi: 'Wi-Fi',
        bridge: '网桥',
        virtual: '虚拟',
        wan: 'WAN'
      };
      const defObj = interfaces.find(function (x) { return x.name === defName; });
      const defKindTag = defObj && kindLabelMap[defObj.kind] ? ' · ' + kindLabelMap[defObj.kind] : '';

      els.ifaceSelect.textContent = '';
      const autoLabel = defName ? '自动选择 (推荐: ' + defName + defKindTag + ')' : '自动选择网卡';
      els.ifaceSelect.appendChild(el('option', { value: '' }, autoLabel));

      els.l3PresetSelect.textContent = '';
      els.l3PresetSelect.appendChild(el('option', { value: '' }, '-- 选择快速网段或右侧手动输入 --'));

      const seenCidrs = {};
      interfaces.forEach(function (iface) {
        const kTag = kindLabelMap[iface.kind] ? ' [' + kindLabelMap[iface.kind] + ']' : '';
        const prefix = netmaskToPrefix(iface.netmask);
        const ipCidr = prefix >= 0 ? iface.address + '/' + prefix : iface.address;
        const label = iface.name + kTag + ' ' + ipCidr;
        const optAttrs = { value: iface.name };
        if (iface.description && iface.description !== iface.name) {
          optAttrs.title = iface.description;
        }
        els.ifaceSelect.appendChild(el('option', optAttrs, label));

        const cidr = subnetCidrFromIface(iface.address, iface.netmask);
        if (cidr && !seenCidrs[cidr]) {
          seenCidrs[cidr] = true;
          els.l3PresetSelect.appendChild(
            el('option', { value: cidr }, cidr + ' (' + iface.name + kTag + ')')
          );
        }
      });

      els.ifaceSelect.value = configured;
      syncControlsState();
    } catch (err) {
      showError('加载网卡列表失败：' + err.message);
    }
  }

  function applyResultPayload(result) {
    if (!result) return;
    state.lastResult = result;

    if (result.version) {
      els.versionBadge.textContent = 'v' + result.version;
    }

    if (result.service) {
      state.running = Boolean(result.service.running);
      state.scanning = Boolean(result.service.scanning);
      state.isRoot = Boolean(result.service.is_root);
      if (result.service.platform) state.platform = String(result.service.platform);
      if (result.service.npcap_available !== undefined) {
        state.npcapAvailable = Boolean(result.service.npcap_available);
      }
      if (result.service.last_error && !state.running) {
        showError(result.service.last_error);
      }
    }

    if (result.ok === false && result.error) {
      showError(result.error);
    } else if (state.running) {
      showError('');
    }

    renderWarnings(result.warnings || []);

    const devices = Array.isArray(result.devices) ? result.devices : [];
    state.devices = sortDevicesByIp(devices);

    const total = Number(result.count || devices.length || 0);
    const cameras = Number(result.camera_count || 0);
    const netdevs = Number(result.netdev_count || 0);
    const candidates = Number(result.candidate_count || 0);
    const ouiCount = Number(result.oui_match_count || 0);
    const online = Number(result.online_count || 0);
    const recent = Number(result.recent_count || 0);

    const statsObj = result.total_stats || result;
    const probes = Number(statsObj.probes_sent || 0);
    const dgrams = Number(statsObj.datagrams_received || 0);
    const arp = Number(statsObj.arp_packets || 0);

    els.statTotal.textContent = String(total);
    els.statCameras.textContent = String(cameras);
    els.statCandidates.textContent = String(candidates);
    els.statOui.textContent = String(ouiCount);
    els.statOnline.textContent = String(online);
    els.statRecent.textContent = String(recent);
    els.statProbes.textContent = String(probes);
    els.statDgrams.textContent = String(dgrams);
    els.statArp.textContent = String(arp);

    els.tabCountAll.textContent = String(total);
    els.tabCountCamera.textContent = String(cameras);
    if (els.tabCountNetdev) els.tabCountNetdev.textContent = String(netdevs);
    els.tabCountCandidate.textContent = String(candidates);
    els.tabCountOnline.textContent = String(online);

    const iface = result.interface;
    if (iface && iface.name) {
      els.statIfaceInfo.textContent = iface.name + ' (' + iface.address + ')';
    } else if (!state.running) {
      els.statIfaceInfo.textContent = '发现引擎已停止';
    } else {
      els.statIfaceInfo.textContent = '等待绑定网卡';
    }

    let syncMsg = '最后同步：' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    if (Array.isArray(result.temp_routes) && result.temp_routes.length > 0) {
      syncMsg += ' · 本轮临时路由已自动创建并清理 (' + result.temp_routes.join(', ') + ')';
    }
    els.lastUpdatedText.textContent = syncMsg;

    syncControlsState();
    pruneSelections();
    renderTable();
  }

  function deviceKey(device) {
    if (device && device.mac) return 'mac:' + String(device.mac).toLowerCase();
    if (device && device.ip) return 'ip:' + String(device.ip);
    if (device && device.endpoint) return 'ep:' + String(device.endpoint);
    return 'row:' + [
      device && device.manufacturer,
      device && device.model,
      device && device.serial
    ].join('|');
  }

  function pruneSelections() {
    if (state.selectedKeys.size === 0) return;
    const activeKeys = new Set(state.devices.map(deviceKey));
    state.selectedKeys.forEach(function (k) {
      if (!activeKeys.has(k)) state.selectedKeys.delete(k);
    });
    if (state.lastClickedKey && !activeKeys.has(state.lastClickedKey)) {
      state.lastClickedKey = null;
    }
  }

  function getExportDevices() {
    if (state.selectedKeys.size > 0) {
      return state.devices.filter(function (d) {
        return state.selectedKeys.has(deviceKey(d));
      });
    }
    return state.devices.filter(matchesFilterAndSearch);
  }

  function syncSelectionUI(filtered) {
    const list = Array.isArray(filtered) ? filtered : state.devices.filter(matchesFilterAndSearch);
    const totalSelected = state.selectedKeys.size;
    let selectedInView = 0;
    list.forEach(function (d) {
      if (state.selectedKeys.has(deviceKey(d))) selectedInView++;
    });

    if (els.selectAllChk) {
      if (list.length === 0) {
        els.selectAllChk.checked = false;
        els.selectAllChk.indeterminate = false;
        els.selectAllChk.disabled = true;
      } else {
        els.selectAllChk.disabled = false;
        els.selectAllChk.checked = selectedInView === list.length;
        els.selectAllChk.indeterminate = selectedInView > 0 && selectedInView < list.length;
      }
    }

    if (els.selectionSummary && els.selectionCountText) {
      if (totalSelected > 0) {
        els.selectionSummary.classList.remove('hidden');
        if (selectedInView !== totalSelected) {
          els.selectionCountText.textContent = '已选 ' + totalSelected + ' 台（当前页 ' + selectedInView + '）';
        } else {
          els.selectionCountText.textContent = '已选 ' + totalSelected + ' 台';
        }
      } else {
        els.selectionSummary.classList.add('hidden');
      }
    }

    const canExport = totalSelected > 0 || list.length > 0;
    if (els.exportCsvBtn) {
      els.exportCsvBtn.disabled = !canExport;
      els.exportCsvBtn.textContent = totalSelected > 0 ? ('导出 CSV (' + totalSelected + ')') : '导出 CSV';
      els.exportCsvBtn.classList.toggle('btn-export-selected', totalSelected > 0);
      els.exportCsvBtn.title = totalSelected > 0
        ? ('导出已勾选的 ' + totalSelected + ' 台设备为 CSV')
        : '导出当前列表全部设备为 CSV';
    }
    if (els.exportJsonBtn) {
      els.exportJsonBtn.disabled = !canExport;
      els.exportJsonBtn.textContent = totalSelected > 0 ? ('导出 JSON (' + totalSelected + ')') : '导出 JSON';
      els.exportJsonBtn.classList.toggle('btn-export-selected', totalSelected > 0);
      els.exportJsonBtn.title = totalSelected > 0
        ? ('导出已勾选的 ' + totalSelected + ' 台设备为 JSON')
        : '导出当前列表全部设备为 JSON';
    }
  }

  function matchesFilterAndSearch(device) {
    if (state.filter === 'camera' && device.classification !== 'camera') return false;
    if (state.filter === 'netdev' && device.classification !== 'network-device') return false;
    if (state.filter === 'candidate' && device.classification !== 'layer2-candidate') return false;
    if (state.filter === 'online' && device.presence !== 'online') return false;

    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      const haystack = [
        device.ip,
        device.mac,
        device.manufacturer,
        device.oui_vendor,
        device.model,
        device.name,
        device.serial,
        device.firmware,
        (device.protocols || []).join(' ')
      ].join(' ').toLowerCase();
      if (haystack.indexOf(q) === -1) return false;
    }
    return true;
  }

  function renderProtocolTags(protocols) {
    if (!Array.isArray(protocols) || !protocols.length) {
      return document.createTextNode('-');
    }
    const wrap = el('div', { className: 'proto-list' });
    protocols.forEach(function (p) {
      const meta = PROTOCOL_META[p] || { label: p, cls: 'proto-l2' };
      wrap.appendChild(el('span', { className: 'proto-tag ' + meta.cls }, meta.label));
    });
    return wrap;
  }

  function renderManufacturerCell(device) {
    const mfg = device.manufacturer || '';
    const oui = device.oui_vendor || '';
    if (!mfg && !oui) return document.createTextNode('-');

    const frag = document.createDocumentFragment();
    frag.appendChild(document.createTextNode(mfg || oui));
    if (device.manufacturer_source === 'mac-oui') {
      frag.appendChild(el('span', { className: 'vendor-oui-tag', title: '由 MAC 地址 OUI 推断' }, 'OUI'));
    } else if (oui && mfg && oui.toLowerCase() !== mfg.toLowerCase()) {
      frag.appendChild(el('span', { className: 'vendor-oui-tag', title: '网卡 OUI 厂商: ' + oui }, oui));
    }
    return frag;
  }

  function renderModelCell(device) {
    return document.createTextNode(display(device.model));
  }

  function normalizeAdminUrl(device) {
    const raw = String(device.web_url || '').trim();
    if (/^https?:\/\//i.test(raw)) {
      const m = raw.match(/^(https?):\/\/(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?/i);
      if (m) {
        const scheme = m[1].toLowerCase();
        const host = m[2];
        const port = m[3] ? Number(m[3]) : null;
        const defaultPort = scheme === 'https' ? 443 : 80;
        return scheme + '://' + host + (port && port !== defaultPort ? ':' + port : '');
      }
    }
    if (device.ip && device.classification === 'camera') {
      const port = Number(device.http_port || 0);
      return 'http://' + device.ip + (port && port !== 80 ? ':' + port : '');
    }
    return '';
  }

  function renderTable() {
    els.deviceTbody.textContent = '';
    const filtered = state.devices.filter(matchesFilterAndSearch);

    if (filtered.length === 0) {
      els.emptyState.classList.remove('hidden');
      if (!state.running) {
        els.emptyStateTitle.textContent = '发现引擎已停止，不会抓取或发送网络探测报文';
      } else if (state.devices.length > 0) {
        els.emptyStateTitle.textContent = '没有匹配当前筛选条件或搜索关键字的设备';
      } else {
        els.emptyStateTitle.textContent = '当前没有缓存的发现响应或 ARP/DHCP 观察结果';
      }
      syncSelectionUI(filtered);
      return;
    }

    els.emptyState.classList.add('hidden');

    filtered.forEach(function (device, idx) {
      const key = deviceKey(device);
      const isSelected = state.selectedKeys.has(key);

      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.className = 'row-checkbox';
      chk.checked = isSelected;
      chk.setAttribute('aria-label', '选择设备 ' + display(device.ip));

      function applyRowToggle(checked, shiftKey) {
        if (shiftKey && state.lastClickedKey) {
          const anchorIdx = filtered.findIndex(function (d) { return deviceKey(d) === state.lastClickedKey; });
          if (anchorIdx !== -1) {
            const start = Math.min(anchorIdx, idx);
            const end = Math.max(anchorIdx, idx);
            for (let i = start; i <= end; i++) {
              const k = deviceKey(filtered[i]);
              if (checked) state.selectedKeys.add(k);
              else state.selectedKeys.delete(k);
            }
            state.lastClickedKey = key;
            renderTable();
            return;
          }
        }
        if (checked) state.selectedKeys.add(key);
        else state.selectedKeys.delete(key);
        state.lastClickedKey = key;
        tr.classList.toggle('row-selected', checked);
        syncSelectionUI(filtered);
      }

      chk.addEventListener('click', function (e) {
        e.stopPropagation();
        applyRowToggle(chk.checked, e.shiftKey);
      });

      const selectTd = el('td', { className: 'col-select' }, chk);
      selectTd.addEventListener('click', function (e) {
        if (e.target === chk) return;
        chk.checked = !chk.checked;
        applyRowToggle(chk.checked, e.shiftKey);
      });

      const presenceBadge = device.presence === 'online'
        ? el('span', { className: 'badge badge-online' }, '在线')
        : el('span', { className: 'badge badge-recent' }, '最近出现');

      const classBadge = device.classification === 'camera'
        ? el('span', { className: 'badge badge-camera' }, '协议确认')
        : (device.classification === 'network-device'
            ? el('span', { className: 'badge badge-netdev' }, '网络设备')
            : el('span', { className: 'badge badge-candidate' }, '二层候选'));

      const detailCell = (device.classification === 'camera' || device.classification === 'network-device')
        ? el('button', {
            type: 'button',
            className: 'btn-detail',
            onclick: function () { openDeviceModal(device); }
          }, '查看')
        : el('span', { className: 'muted-dash' }, '-');

      const tr = el('tr', { className: isSelected ? 'row-selected' : '' }, [
        selectTd,
        el('td', { className: 'mono', style: 'font-weight: 600' }, display(device.ip)),
        el('td', { className: 'mono' }, display(device.mac)),
        el('td', null, presenceBadge),
        el('td', null, classBadge),
        el('td', { title: formatTimestamp(device.last_seen_ms) }, device.last_seen_ms ? formatAge(device.age_ms) : '-'),
        el('td', null, renderProtocolTags(device.protocols)),
        el('td', null, renderManufacturerCell(device)),
        el('td', null, renderModelCell(device)),
        el('td', { className: 'mono' }, display(device.serial)),
        el('td', { className: 'mono' }, display(device.firmware)),
        el('td', null, detailCell)
      ]);
      els.deviceTbody.appendChild(tr);
    });

    syncSelectionUI(filtered);
  }

  function openDeviceModal(device) {
    els.modalTitle.textContent = '设备详情 — ' + (device.ip || device.mac || '未知地址');
    els.modalBody.textContent = '';

    if (els.modalDeepProbeBtn) {
      if (device.ip && state.running) {
        els.modalDeepProbeBtn.classList.remove('hidden');
        els.modalDeepProbeBtn.disabled = false;
        els.modalDeepProbeBtn.textContent = '深度探测 (HTTP/RTSP)';
        els.modalDeepProbeBtn.dataset.ip = device.ip;
      } else {
        els.modalDeepProbeBtn.classList.add('hidden');
      }
    }

    const capturedRtsp = Array.isArray(device.rtsp_urls) ? device.rtsp_urls : [];
    const hintRtsp = Array.isArray(device.rtsp_url_hints) ? device.rtsp_url_hints : [];

    let rtspDisplayNode;
    if (capturedRtsp.length > 0) {
      rtspDisplayNode = capturedRtsp.join('\n');
    } else if (hintRtsp.length > 0) {
      rtspDisplayNode = el('div', null, [
        el('div', { style: 'color: #64748b; font-size: 11.5px; margin-bottom: 4px; font-family: sans-serif' },
          '报文未直接包含完整路径，按厂商/端口推导常用流地址（供参考，播放通常需认证）：'),
        el('div', null, hintRtsp.join('\n'))
      ]);
    } else {
      rtspDisplayNode = '-';
    }

    const clsText = device.classification === 'camera'
      ? '协议确认摄像机 (' + device.classification_basis + ')'
      : (device.classification === 'network-device'
          ? '网络设备 / 交换机 (' + device.classification_basis + ')'
          : '二层候选设备 (' + device.classification_basis + ')');
    const rtspPortText = device.rtsp_port
      ? String(device.rtsp_port)
      : (device.classification === 'camera' ? '554 (默认未显式上报)' : '-');

    const rows = [
      ['IPv4 地址', display(device.ip)],
      ['子网掩码 / 网关', (device.subnet_mask || '-') + ' / ' + (device.gateway || '-')],
      ['MAC 地址', display(device.mac)],
      ['在线状态', device.presence === 'online' ? '在线' : '最近出现'],
      ['资产分类', clsText],
      ['发现协议', (device.protocols || []).join(', ') || '-'],
      ['制造商', display(device.manufacturer) + (device.manufacturer_source ? ' (来源: ' + device.manufacturer_source + ')' : '')],
      ['OUI 厂商提示', display(device.oui_vendor)],
      ['设备型号', display(device.model)],
      ['设备名称', display(device.name)],
      ['序列号 (SN)', display(device.serial)]
    ];
    if (device.factory_id) {
      rows.push(['出厂编号', display(device.factory_id)]);
    }
    rows.push(
      ['固件版本', display(device.firmware)],
      ['Endpoint / UUID', display(device.endpoint)],
      ['Web 管理地址', normalizeAdminUrl(device) || display(device.web_url)],
      ['HTTP / RTSP / 命令端口', display(device.http_port) + ' / ' + rtspPortText + ' / ' + display(device.command_port)],
      ['RTSP 视频流地址', rtspDisplayNode],
      ['激活状态 / DHCP', (device.activated === null ? '-' : (device.activated ? '已激活' : '未激活')) + ' / ' + (device.dhcp === null ? '-' : (device.dhcp ? '开启' : '关闭'))],
      ['视频通道数', display(device.video_sources)],
      ['首次发现时间', formatTimestamp(device.first_seen_ms)],
      ['最后响应时间', formatTimestamp(device.last_seen_ms) + ' (' + formatAge(device.age_ms) + ')'],
      ['累计报文次数', display(device.responses)],
      ['XAddrs 列表', (device.xaddrs || []).join('\n') || '-'],
      ['ONVIF Scopes', (device.scopes || []).join('\n') || '-']
    );

    const httpOnly = Array.isArray(device.protocols) && device.protocols.every(function (p) {
      return p === 'hikvision-isapi' || p === 'uniview-lapi' || p === 'onvif-http' || p === 'dahua-http';
    });

    const grid = el('div', { className: 'kv-grid' });
    rows.forEach(function (pair) {
      grid.appendChild(el('div', { className: 'kv-key' }, pair[0]));
      grid.appendChild(el('div', { className: 'kv-val mono', style: 'white-space: pre-wrap' }, pair[1]));
    });
    if (httpOnly && (!device.mac || !device.serial)) {
      els.modalBody.appendChild(el('div', {
        className: 'alert alert-info',
        style: 'margin-bottom: 12px; font-size: 12px;'
      }, '说明：该设备跨三层路由器发现，路由器隔离了二层以太网帧（MAC），且该摄像机固件对未登录的 HTTP/ONVIF 查询隐藏了序列号或硬件参数。同二层网段下可通过 SADP / WS-Discovery 获取完整字段。'));
    }
    els.modalBody.appendChild(grid);
    els.detailModal.classList.remove('hidden');
  }

  function closeModal() {
    els.detailModal.classList.add('hidden');
  }

  async function fetchStatus(silent) {
    try {
      const data = await apiRequest('/api/status');
      applyResultPayload(data);
    } catch (err) {
      if (!silent) showError('查询发现状态失败：' + err.message);
    }
  }

  async function triggerScan() {
    if (state.busy || !state.running) return;
    state.busy = true;
    state.scanning = true;
    syncControlsState();
    try {
      const data = await apiRequest('/api/scan', { method: 'POST', body: {} });
      applyResultPayload(data);
    } catch (err) {
      showError('扫描请求失败：' + err.message);
    } finally {
      state.busy = false;
      state.scanning = false;
      syncControlsState();
    }
  }

  function updateProgressUI(prog) {
    if (!els.l3ProgressWrap) return;
    if (prog && prog.active && prog.mode === 'l3' && prog.total > 0) {
      const pct = Math.min(100, Math.round((prog.completed / prog.total) * 100));
      els.l3ProgressWrap.classList.remove('hidden');
      els.l3ProgressFill.style.width = pct + '%';
      els.l3ProgressText.textContent = (prog.cancelled ? '正在取消并清理临时路由... ' : '正在探测 ') +
        (prog.subnet || '') + ' · HTTP ' + prog.completed + ' / ' + prog.total + ' (' + pct + '%)';
    } else if (!state.l3Scanning) {
      els.l3ProgressWrap.classList.add('hidden');
    }
  }

  async function triggerL3Scan() {
    if (state.busy || !state.running) return;
    const subnet = (els.l3SubnetInput.value || '').trim();
    if (!subnet) {
      showError('请先选择或输入需要三层扫描的目标网段（例如 192.168.2.0/24）');
      return;
    }
    const useTempRoute = Boolean(els.l3TempRouteChk.checked);
    const gateway = useTempRoute ? (els.l3GatewayInput.value || '').trim() : '';
    const portsStr = els.l3PortsInput ? (els.l3PortsInput.value || '').trim() : '';

    state.busy = true;
    state.scanning = true;
    state.l3Scanning = true;
    syncControlsState();
    if (els.l3ProgressWrap) {
      els.l3ProgressWrap.classList.remove('hidden');
      els.l3ProgressFill.style.width = '5%';
      els.l3ProgressText.textContent = '正在准备探测 ' + subnet + '...';
    }

    const progTimer = setInterval(async function () {
      try {
        const h = await apiRequest('/api/health');
        if (h && h.service && h.service.scan_progress) {
          updateProgressUI(h.service.scan_progress);
        }
      } catch (_e) {}
    }, 600);

    try {
      const body = {
        subnet: subnet,
        temp_route: useTempRoute,
        gateway: gateway,
        temp_ip: true
      };
      if (portsStr) body.ports = portsStr;
      const data = await apiRequest('/api/l3-scan', {
        method: 'POST',
        body: body
      });
      applyResultPayload(data);
    } catch (err) {
      showError('三层扫描请求失败：' + err.message);
    } finally {
      clearInterval(progTimer);
      state.busy = false;
      state.scanning = false;
      state.l3Scanning = false;
      if (els.l3ProgressWrap) els.l3ProgressWrap.classList.add('hidden');
      syncControlsState();
    }
  }

  async function cancelL3Scan() {
    if (!state.l3Scanning) return;
    if (els.l3CancelBtn) els.l3CancelBtn.disabled = true;
    try {
      await apiRequest('/api/scan/cancel', { method: 'POST', body: {} });
    } catch (_e) {
    } finally {
      if (els.l3CancelBtn) els.l3CancelBtn.disabled = false;
    }
  }

  async function triggerClear() {
    if (state.busy || !state.running) return;
    if (!window.confirm('确定清除全部内存发现缓存吗？')) return;
    state.busy = true;
    syncControlsState();
    try {
      const data = await apiRequest('/api/clear', { method: 'POST', body: {} });
      state.selectedKeys.clear();
      state.lastClickedKey = null;
      applyResultPayload(data);
    } catch (err) {
      showError('清除缓存失败：' + err.message);
    } finally {
      state.busy = false;
      syncControlsState();
    }
  }

  async function toggleService() {
    if (state.busy) return;
    if (state.running) {
      if (!window.confirm('确定停止后台发现引擎吗？内存中的发现缓存将会立即清空。')) return;
      state.busy = true;
      syncControlsState();
      try {
        await apiRequest('/api/service/stop', { method: 'POST', body: {} });
        await fetchStatus(false);
      } catch (err) {
        showError('停止服务失败：' + err.message);
      } finally {
        state.busy = false;
        syncControlsState();
      }
    } else {
      state.busy = true;
      syncControlsState();
      try {
        const res = await apiRequest('/api/service/start', {
          method: 'POST',
          body: { interface: els.ifaceSelect.value }
        });
        if (!res.ok) {
          showError(res.error || '启动发现引擎失败');
        } else {
          showError('');
        }
        await fetchStatus(false);
      } catch (err) {
        showError('启动服务失败：' + err.message);
      } finally {
        state.busy = false;
        syncControlsState();
      }
    }
  }

  async function applyInterfaceChange() {
    const selected = els.ifaceSelect.value;
    state.busy = true;
    syncControlsState();
    try {
      const res = await apiRequest('/api/config', {
        method: 'POST',
        body: { interface: selected, auto_start: true }
      });
      if (!res.ok) {
        showError(res.error || '切换网卡失败');
      } else {
        showError('');
      }
      await fetchStatus(false);
    } catch (err) {
      showError('切换网卡请求失败：' + err.message);
    } finally {
      state.busy = false;
      syncControlsState();
    }
  }

  async function saveAdvancedSettings() {
    const payload = {
      interface: els.ifaceSelect.value,
      probe_interval: Number(els.cfgProbeInterval.value),
      scan_wait: Number(els.cfgScanWait.value),
      retries: Number(els.cfgRetries.value),
      online_window: Number(els.cfgOnlineWindow.value),
      cache_ttl: Number(els.cfgCacheTtl.value),
      enable_onvif: els.cfgOnvif.checked,
      enable_uniview: els.cfgUniview.checked,
      enable_sadp: els.cfgSadp.checked,
      enable_dahua: els.cfgDahua.checked,
      enable_xiongmai: els.cfgXiongmai ? els.cfgXiongmai.checked : true,
      enable_tiandy: els.cfgTiandy ? els.cfgTiandy.checked : true,
      directed_broadcast: els.cfgDirectedBcast.checked
    };
    state.busy = true;
    syncControlsState();
    try {
      const res = await apiRequest('/api/config', { method: 'POST', body: payload });
      if (!res.ok) {
        showError(res.error || '保存配置失败');
      } else {
        showError('');
        if (res.service && res.service.config) {
          populateConfigForm(res.service.config);
        }
        await fetchStatus(false);
      }
    } catch (err) {
      showError('保存配置请求失败：' + err.message);
    } finally {
      state.busy = false;
      syncControlsState();
    }
  }

  function setupAutoRefresh() {
    if (state.refreshTimer) {
      clearInterval(state.refreshTimer);
      state.refreshTimer = null;
    }
    if (state.autoRefreshMs > 0) {
      state.refreshTimer = setInterval(function () {
        if (!state.busy && state.running && !document.hidden) {
          fetchStatus(true);
        }
      }, state.autoRefreshMs);
    }
  }

  function downloadBlob(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function exportJson() {
    const devices = getExportDevices();
    if (devices.length === 0) return;
    const payload = {
      exported_at: new Date().toISOString(),
      interface: state.lastResult && state.lastResult.interface,
      selection_mode: state.selectedKeys.size > 0 ? 'selected' : 'filtered',
      count: devices.length,
      devices: devices
    };
    downloadBlob('ipc-discovery-' + Date.now() + '.json', JSON.stringify(payload, null, 2), 'application/json;charset=utf-8');
  }

  function csvEscape(val) {
    const str = val === null || val === undefined ? '' : String(val);
    if (/[",\r\n]/.test(str)) {
      return '"' + str.replace(/"/g, '""') + '"';
    }
    return str;
  }

  function exportCsv() {
    const devices = getExportDevices();
    if (devices.length === 0) return;
    const headers = ['IP', 'MAC', 'Presence', 'Classification', 'Protocols', 'Manufacturer', 'OUI_Vendor', 'Model', 'Name', 'Serial', 'Firmware', 'Web_URL', 'RTSP_Port', 'RTSP_URLs', 'Command_Port'];
    const lines = [headers.join(',')];
    devices.forEach(function (d) {
      const rtspList = (d.rtsp_urls && d.rtsp_urls.length) ? d.rtsp_urls : (d.rtsp_url_hints || []);
      lines.push([
        d.ip,
        d.mac,
        d.presence,
        d.classification,
        (d.protocols || []).join('|'),
        d.manufacturer,
        d.oui_vendor,
        d.model,
        d.name,
        d.serial,
        d.firmware,
        normalizeAdminUrl(d) || d.web_url,
        d.rtsp_port,
        rtspList.join('|'),
        d.command_port
      ].map(csvEscape).join(','));
    });
    downloadBlob('ipc-discovery-' + Date.now() + '.csv', '\uFEFF' + lines.join('\r\n'), 'text/csv;charset=utf-8');
  }

  function bindEvents() {
    els.scanBtn.addEventListener('click', triggerScan);
    els.l3ScanBtn.addEventListener('click', triggerL3Scan);
    if (els.l3CancelBtn) els.l3CancelBtn.addEventListener('click', cancelL3Scan);
    els.l3PresetSelect.addEventListener('change', function () {
      if (els.l3PresetSelect.value) {
        els.l3SubnetInput.value = els.l3PresetSelect.value;
      }
      syncControlsState();
    });
    els.l3SubnetInput.addEventListener('input', function () {
      if (els.l3PresetSelect.value && els.l3SubnetInput.value.trim() !== els.l3PresetSelect.value) {
        els.l3PresetSelect.value = '';
      }
      syncControlsState();
    });
    els.l3TempRouteChk.addEventListener('change', syncControlsState);
    els.l3GatewayInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !els.l3ScanBtn.disabled) {
        e.preventDefault();
        triggerL3Scan();
      }
    });
    els.l3SubnetInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !els.l3ScanBtn.disabled) {
        e.preventDefault();
        triggerL3Scan();
      }
    });
    els.clearBtn.addEventListener('click', triggerClear);
    els.toggleServiceBtn.addEventListener('click', toggleService);
    els.ifaceSelect.addEventListener('change', applyInterfaceChange);
    els.refreshIfaceBtn.addEventListener('click', loadInterfaces);
    els.saveSettingsBtn.addEventListener('click', saveAdvancedSettings);

    els.cfgOnvif.addEventListener('change', function () {
      els.cfgUniview.disabled = !els.cfgOnvif.checked;
      if (!els.cfgOnvif.checked) {
        els.cfgUniview.checked = false;
      }
    });

    els.toggleSettingsBtn.addEventListener('click', function () {
      const hidden = els.settingsPanel.classList.toggle('hidden');
      els.toggleSettingsBtn.setAttribute('aria-expanded', String(!hidden));
      els.toggleSettingsBtn.textContent = hidden ? '高级设置 ▾' : '收起设置 ▴';
    });

    els.autoRefreshSelect.addEventListener('change', function () {
      state.autoRefreshMs = Number(els.autoRefreshSelect.value) || 0;
      setupAutoRefresh();
    });

    document.querySelectorAll('.filter-tab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        document.querySelectorAll('.filter-tab').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        state.filter = btn.getAttribute('data-filter') || 'all';
        renderTable();
      });
    });

    els.searchInput.addEventListener('input', function () {
      state.searchQuery = els.searchInput.value.trim();
      renderTable();
    });

    els.exportCsvBtn.addEventListener('click', exportCsv);
    els.exportJsonBtn.addEventListener('click', exportJson);

    if (els.selectAllChk) {
      els.selectAllChk.addEventListener('change', function () {
        const filtered = state.devices.filter(matchesFilterAndSearch);
        const checkAll = els.selectAllChk.checked;
        filtered.forEach(function (d) {
          const k = deviceKey(d);
          if (checkAll) state.selectedKeys.add(k);
          else state.selectedKeys.delete(k);
        });
        state.lastClickedKey = null;
        renderTable();
      });
      const selectAllTh = els.selectAllChk.parentElement;
      if (selectAllTh) {
        selectAllTh.addEventListener('click', function (e) {
          if (e.target === els.selectAllChk || els.selectAllChk.disabled) return;
          els.selectAllChk.checked = !els.selectAllChk.checked;
          els.selectAllChk.dispatchEvent(new Event('change'));
        });
      }
    }

    if (els.clearSelectionBtn) {
      els.clearSelectionBtn.addEventListener('click', function () {
        state.selectedKeys.clear();
        state.lastClickedKey = null;
        renderTable();
      });
    }

    els.modalCloseBtn.addEventListener('click', closeModal);
    if (els.modalDeepProbeBtn) {
      els.modalDeepProbeBtn.addEventListener('click', async function () {
        const targetIp = els.modalDeepProbeBtn.dataset.ip;
        if (!targetIp || state.busy) return;
        els.modalDeepProbeBtn.disabled = true;
        els.modalDeepProbeBtn.textContent = '探测中...';
        try {
          const res = await apiRequest('/api/probe-device', {
            method: 'POST',
            body: { ip: targetIp, ports: [80, 8080, 8000] }
          });
          if (res && res.ok) {
            applyResultPayload(res);
            const updated = state.devices.find(function (d) { return d.ip === targetIp; });
            if (updated) openDeviceModal(updated);
          } else {
            showError((res && res.error) || '未探测到 HTTP/RTSP 详情');
          }
        } catch (err) {
          showError('深度探测失败：' + err.message);
        } finally {
          els.modalDeepProbeBtn.disabled = false;
          els.modalDeepProbeBtn.textContent = '深度探测 (HTTP/RTSP)';
        }
      });
    }
    els.detailModal.addEventListener('click', function (e) {
      if (e.target === els.detailModal) closeModal();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !els.detailModal.classList.contains('hidden')) {
        closeModal();
      }
    });
  }

  async function init() {
    bindEvents();
    await loadInterfaces();
    try {
      const cfgResp = await apiRequest('/api/config');
      if (cfgResp && cfgResp.config) {
        populateConfigForm(cfgResp.config);
      }
    } catch (_e) {
      // ignore initial config error, status call will surface issues
    }
    await fetchStatus(false);
    setupAutoRefresh();
  }

  init();
})();
