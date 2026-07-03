const API_BASE = '';
let sessionId = localStorage.getItem('honeypot_session_id') || '';
let sessions = new Set();
let graphChart = null;
let lastResult = null;
let lastEventCount = 0;
let eventObserver = null;

// MITRE 技术中文映射（常用）
const MITRE_CN = {
  'T1046': '网络服务扫描',
  'T1082': '系统信息发现',
  'T1083': '文件目录发现',
  'T1018': '远程系统发现',
  'T1069': '权限组发现',
  'T1057': '进程发现',
  'T1518': '软件发现',
  'T1098.004': 'SSH 授权密钥',
  'T1070.004': '文件删除',
  'T1105': '入口工具转移',
  'T1059.004': 'Unix Shell',
  'T1548.001': 'Setuid/Setgid',
  'T1003.008': 'OS Credential Dumping',
  'T1068': 'Exploitation for Privilege Escalation',
  'T1496': '资源劫持',
  'T1053.003': 'Cron',
  'T1021.004': 'SSH',
  'T1570': '横向工具转移',
  'T1005': '本地数据收集',
  'T1039': '网络共享数据收集',
  'T1041': 'C2 信道外泄',
  'T1567': 'Web 服务外泄',
  'T1190': '利用面向公众的应用',
  'T1071': 'Application Layer Protocol',
  'T1090': 'Proxy',
  'T1572': 'Protocol Tunneling',
  'T1036': 'Masquerading',
  'T1059': '命令与脚本解释器',
  'T1594': '搜索受害者拥有网站',
  'T1552': '不安全的凭证',
  'T1552.001': '文件中的凭证',
  'T1505': '服务器软件组件',
  'T1619': '云服务仪表盘',
  'T1526': '云服务发现',
  'T1078': '有效账户',
};

// 初始化
async function init() {
  if (!sessionId) {
    const res = await fetch(`${API_BASE}/api/session`, { method: 'POST' });
    const data = await res.json();
    sessionId = data.session_id;
    localStorage.setItem('honeypot_session_id', sessionId);
  }
  document.getElementById('session-id').textContent = sessionId.slice(-12);
  sessions.add(sessionId);
  updateSessionSelect();
  refreshHealth();
  refreshEvents();
  refreshScripts();
  refreshGraph();
  refreshPlugins();
  setInterval(refreshEvents, 2000);
  setInterval(refreshHealth, 10000);
  setupTabs();
  setupTerminal();
  setupScrollReveal();
  updatePersonaUI('ubuntu-web');
}

// 健康状态
async function refreshHealth() {
  try {
    const res = await fetch(`${API_BASE}/api/health`);
    const data = await res.json();
    const badge = document.getElementById('llm-status');
    if (data.use_real_llm) {
      badge.className = 'px-3 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/30';
      badge.textContent = `LLM: ${data.model}`;
    } else {
      badge.className = 'px-3 py-1 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/30';
      badge.textContent = 'LLM: 模拟模式';
    }
  } catch (e) {}
}

// 配置面板
function openConfig() {
  document.getElementById('config-modal').classList.remove('hidden');
  document.getElementById('config-modal').classList.add('flex');
}
function closeConfig() {
  document.getElementById('config-modal').classList.add('hidden');
  document.getElementById('config-modal').classList.remove('flex');
}
async function saveConfig() {
  const baseUrl = document.getElementById('cfg-base-url').value;
  const apiKey = document.getElementById('cfg-api-key').value;
  const model = document.getElementById('cfg-model').value;
  const msg = document.getElementById('cfg-message');
  msg.classList.remove('hidden');
  msg.textContent = '测试中...';
  msg.className = 'mt-3 text-sm text-slate-300';

  try {
    const res = await fetch(`${API_BASE}/api/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ base_url: baseUrl, api_key: apiKey, model: model })
    });
    const data = await res.json();
    msg.textContent = data.message || (data.use_real_llm ? '已启用真实 LLM' : '已切换到模拟模式');
    msg.className = data.test_ok ? 'mt-3 text-sm text-emerald-400' : 'mt-3 text-sm text-rose-400';
    refreshHealth();
  } catch (e) {
    msg.textContent = '请求失败：' + e.message;
    msg.className = 'mt-3 text-sm text-rose-400';
  }
}

// 标签页切换
function setupTabs() {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => {
        b.classList.remove('bg-indigo-600', 'text-white');
        b.classList.add('bg-slate-800', 'text-slate-300');
      });
      btn.classList.remove('bg-slate-800', 'text-slate-300');
      btn.classList.add('bg-indigo-600', 'text-white');
      document.querySelectorAll('.tab-content').forEach(c => c.classList.add('hidden'));
      document.getElementById(`tab-${btn.dataset.tab}`).classList.remove('hidden');
      if (btn.dataset.tab === 'graph') refreshGraph();
      if (btn.dataset.tab === 'state') refreshState();
      if (btn.dataset.tab === 'plugins') refreshPlugins();
    });
  });
}

// 终端
function setupTerminal() {
  const input = document.getElementById('terminal-input');
  input.addEventListener('keydown', async (e) => {
    if (e.key === 'Enter') {
      const cmd = input.value.trim();
      if (!cmd) return;
      input.value = '';
      await sendCommand(cmd);
    }
  });
  appendTerminal('AADTH 智能蜜罐终端已就绪。');
  appendTerminal('输入命令观察感知、决策、响应、分析、报告全流程。');
}

function appendTerminal(text) {
  const output = document.getElementById('terminal-output');
  output.textContent += text + '\n';
  output.scrollTop = output.scrollHeight;
}

function runTerminalCmd(cmd) {
  document.getElementById('terminal-input').value = cmd;
  sendCommand(cmd);
}

async function sendCommand(cmd) {
  appendTerminal(`admin@web-server-01:~$ ${cmd}`);
  const res = await fetch(`${API_BASE}/api/interact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ session_id: sessionId, command: cmd, client_info: { ua: navigator.userAgent } })
  });
  const data = await res.json();
  lastResult = data;
  appendTerminal(data.response || '(无输出)');
  updateTerminalInfo(data);
  renderPipelineCards(data);
  refreshState();
}

function updateTerminalInfo(data) {
  const strategyEl = document.getElementById('current-strategy');
  strategyEl.textContent = data.decision.strategy;
  strategyEl.className = 'font-mono px-2 py-0.5 rounded text-xs ' + strategyBadgeClass(data.decision.strategy);
  document.getElementById('current-risk').textContent = data.decision.risk_score;
  document.getElementById('current-phase').textContent = data.analysis.kill_chain_phase;
}

function strategyBadgeClass(strategy) {
  const map = {
    high_fidelity: 'bg-emerald-500/20 text-emerald-300',
    selective_truth: 'bg-blue-500/20 text-blue-300',
    misdirection: 'bg-rose-500/20 text-rose-300',
    ai_counter_deception: 'bg-purple-500/20 text-purple-300',
    delay: 'bg-amber-500/20 text-amber-300',
    alert: 'bg-red-500/20 text-red-300',
  };
  return map[strategy] || 'bg-slate-500/20 text-slate-300';
}

// 流水线卡片：判定摘要
function renderPipelineCards(data) {
  const container = document.getElementById('pipeline-cards');
  const cards = [
    {
      title: '感知智能体',
      color: 'blue',
      summary: data.features.assessment,
      detail: data.features,
    },
    {
      title: '决策智能体',
      color: 'amber',
      summary: data.decision.assessment,
      detail: data.decision,
    },
    {
      title: '响应智能体',
      color: 'emerald',
      summary: '根据决策策略生成了协议合规响应，并更新了蜜罐内部状态以保持欺骗一致性。',
      detail: { strategy: data.decision.strategy, delay_ms: data.decision.delay_ms, response_preview: data.response?.slice(0, 120) },
    },
    {
      title: '分析智能体',
      color: 'rose',
      summary: data.analysis.assessment,
      detail: data.analysis,
    },
    {
      title: '报告智能体',
      color: 'purple',
      summary: '在会话结束或点击“生成防御报告”时，汇总攻击链、攻击者画像、IOC 与防御建议。',
      detail: { note: '可在“智能报告”页选择会话并生成完整报告。' },
    },
  ];

  container.innerHTML = cards.map((c, idx) => `
    <div class="rounded-lg bg-slate-900 border border-slate-700 overflow-hidden">
      <div class="p-4 flex items-start gap-4">
        <div class="w-10 h-10 rounded-full bg-${c.color}-500/20 text-${c.color}-400 flex items-center justify-center font-bold shrink-0">${idx + 1}</div>
        <div class="flex-1">
          <div class="font-semibold text-${c.color}-300 mb-1">${c.title}</div>
          <div class="text-sm text-slate-300">${c.summary}</div>
        </div>
      </div>
      <div class="px-4 pb-3">
        <button onclick="toggleRaw(this)" class="text-xs text-slate-500 hover:text-slate-300 underline">查看原始数据</button>
        <pre class="hidden mt-2 text-xs bg-black rounded p-3 text-slate-400 overflow-auto max-h-40">${JSON.stringify(c.detail, null, 2)}</pre>
      </div>
    </div>
  `).join('');
}

function toggleRaw(btn) {
  const pre = btn.nextElementSibling;
  pre.classList.toggle('hidden');
  btn.textContent = pre.classList.contains('hidden') ? '查看原始数据' : '收起原始数据';
}

// 滚动渐进显示
function setupScrollReveal() {
  eventObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add('revealed');
        eventObserver.unobserve(entry.target);
      }
    });
  }, { threshold: 0.1 });
}

// 事件流：叙事化 + 稳定渲染 + 滚动显示
async function refreshEvents() {
  const res = await fetch(`${API_BASE}/api/events`);
  const events = await res.json();
  const list = document.getElementById('events-list');
  document.getElementById('stat-events').textContent = events.length;
  const aiCount = events.filter(e => e.data?.is_llm_agent).length;
  document.getElementById('stat-ai').textContent = aiCount;

  // 统计不同会话
  events.forEach(e => { if (e.data?.session_id) sessions.add(e.data.session_id); });
  document.getElementById('stat-sessions').textContent = sessions.size;
  updateSessionSelect();

  // 只有事件数量变化或首次才重新渲染，避免闪烁
  if (events.length === lastEventCount && list.children.length > 0) return;
  lastEventCount = events.length;

  const displayEvents = events.slice(-80);
  list.innerHTML = renderTimeline(displayEvents);

  // 为新条目添加滚动显示动画
  list.querySelectorAll('.timeline-row').forEach(row => {
    row.classList.add('event-item');
    eventObserver.observe(row);
  });

  // 保持滚动到底部
  list.scrollTop = list.scrollHeight;
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString('zh-CN', { hour12: false });
}

function formatDate(ts) {
  return new Date(ts).toLocaleDateString('zh-CN');
}

// ---------------------------------------------------------------------------
// 事件时间线：面向非技术用户的“人话”展示
// ---------------------------------------------------------------------------

const TECHNIQUE_LABELS = {
  'T1046': '网络服务扫描', 'T1082': '系统信息发现', 'T1083': '文件目录发现',
  'T1018': '远程系统发现', 'T1069': '权限组发现', 'T1057': '进程发现',
  'T1518': '软件发现', 'T1098.004': 'SSH 授权密钥', 'T1070.004': '文件删除',
  'T1105': '入口工具转移', 'T1059.004': 'Unix Shell', 'T1548.001': 'Setuid/Setgid',
  'T1003.008': 'OS Credential Dumping', 'T1068': '权限提升利用', 'T1496': '资源劫持',
  'T1053.003': 'Cron', 'T1021.004': 'SSH', 'T1570': '横向工具转移',
  'T1005': '本地数据收集', 'T1039': '网络共享数据收集', 'T1041': 'C2 信道外泄',
  'T1567': 'Web 服务外泄', 'T1190': '利用公开应用', 'T1071': '应用层协议',
  'T1090': '代理', 'T1572': '协议隧道', 'T1036': '伪装',
  'T1059': '命令与脚本解释器', 'T1594': '搜索受害者网站',
  'T1552': '不安全的凭证', 'T1552.001': '文件中的凭证',
  'T1505': '服务器软件组件', 'T1619': '云服务仪表盘', 'T1526': '云服务发现',
  'T1078': '有效账户', 'T1614': '位置跟踪',
};

const PHASE_LABELS = {
  'reconnaissance': '侦察', 'discovery': '发现', 'privilege_escalation': '提权',
  'persistence': '持久化', 'execution': '执行', 'command_and_control': '命令控制',
  'exfiltration': '外泄', 'impact': '影响', 'initial_access': '初始访问',
  'credential_access': '凭证访问', 'defense_evasion': '防御规避',
};

function formatIp(ip) {
  if (!ip || ip === '未知') return '未知来源';
  if (ip === '127.0.0.1' || ip === '::1' || ip === 'localhost') return '本地回环';
  if (ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.')) return '内网地址';
  // 隐藏最后一段公网 IP，既保护隐私又便于识别
  const parts = ip.split('.');
  if (parts.length === 4) return `${parts[0]}.${parts[1]}.${parts[2]}.*`;
  return ip;
}

function formatModel(model) {
  if (!model || model === 'unknown' || model === 'galah') return '未知模型';
  if (/gpt|claude|gemini|qwen|llama|mistral|phi|command/i.test(model)) return '生成式 AI 模型';
  return model;
}

function formatTechnique(tid) {
  return TECHNIQUE_LABELS[tid] || tid;
}

function formatTechniques(list) {
  if (!list || !list.length) return ['搜索受害者网站'];
  const labels = list.map(formatTechnique).filter(Boolean);
  return labels.length ? labels : list;
}

function getEventCard(e) {
  const d = e.data || {};
  const base = {
    title: '', subtitle: '', tags: [], icon: '•', color: 'slate',
    dotColor: 'bg-slate-500', bg: 'bg-slate-500/10', border: 'border-slate-500/30', text: 'text-slate-300'
  };

  // 智能体管道事件
  if (e.kind === 'perception') {
    return { ...base, title: '感知到新的攻击动作', subtitle: d.assessment || `命令：${d.command || '-'}`, icon: '👁', color: 'blue' };
  }
  if (e.kind === 'decision') {
    return { ...base, title: '决策智能体选择策略', subtitle: d.assessment || `策略：${d.strategy || '-'}`, icon: '⚖', color: 'amber' };
  }
  if (e.kind === 'response') {
    return { ...base, title: '蜜罐生成响应', subtitle: `生成了 ${(d.response || '').length} 字符的协议响应`, icon: '💬', color: 'emerald' };
  }
  if (e.kind === 'analysis') {
    return { ...base, title: '分析攻击阶段', subtitle: d.assessment || `阶段：${d.kill_chain_phase || '-'}`, icon: '🔍', color: 'rose' };
  }
  if (e.kind === 'simulation_step') {
    return { ...base, title: '执行攻击脚本步骤', subtitle: `命令：${d.command || '-'}`, icon: '▶', color: 'purple' };
  }
  if (e.kind === 'session_created') {
    return { ...base, title: '新的蜜罐会话已创建', subtitle: `场景：${d.persona || '默认'}`, icon: '🔗', color: 'slate' };
  }
  if (e.kind === 'config_update') {
    return { ...base, title: d.use_real_llm ? '已启用真实 LLM' : '已切换到模拟 LLM', subtitle: `模型：${d.model || '-'}`, icon: '⚙', color: 'cyan' };
  }
  if (e.kind === 'graph_node_added') {
    return { ...base, title: '手动添加知识图谱节点', subtitle: `${d.id || ''} ${d.name || ''}`, icon: '➕', color: 'emerald' };
  }
  if (e.kind === 'plugin_toggled') {
    return { ...base, title: `插件${d.status === 'active' ? '已启用' : '已停用'}`, subtitle: d.plugin_id || '', icon: '🔌', color: 'indigo' };
  }
  if (e.kind === 'script_imported') {
    return { ...base, title: '导入自定义攻击脚本', subtitle: d.name || d.id || '', icon: '⤴', color: 'cyan' };
  }

  // galah 真实蜜罐事件
  if (e.kind === 'galah_http_request') {
    const req = d.galah_event?.httpRequest || {};
    const meta = d.galah_event?.responseMetadata || {};
    const info = meta.info || {};
    const path = req.request || '/';
    const scanner = d.known_scanner || d.galah_event?.knownScanner || '';
    const model = formatModel(info.model || d.model);
    const techs = formatTechniques(d.extracted_techniques);
    const title = scanner
      ? `已知互联网扫描器 ${scanner.replace(' scanner', '')} 访问了 ${path}`
      : `外部访问请求：${path}`;
    return {
      ...base, title,
      subtitle: `来源 ${formatIp(d.galah_event?.srcIP || d.src_ip)} · 由 ${model} 驱动 · 识别到 ${techs.join('、')}`,
      tags: techs.map(t => ({ text: t, color: 'amber' })),
      icon: '🤖', color: scanner ? 'rose' : 'blue',
    };
  }
  if (e.kind === 'galah_response_sent') {
    return { ...base, title: '蜜罐已返回欺骗响应', subtitle: `响应长度 ${(d.galah_event?.response || '').length || 0} 字符`, icon: '🛡️', color: 'emerald' };
  }

  // HTTP 蜜罐动态事件
  if (e.kind === 'http_request') {
    const scanner = d.known_scanner || '';
    const title = scanner
      ? `扫描器 ${scanner.replace(' scanner', '')} 命中 HTTP 蜜罐：${d.path}`
      : `HTTP 蜜罐收到请求：${d.path}`;
    return { ...base, title, subtitle: `来源 ${formatIp(d.ip)}`, icon: '🌐', color: scanner ? 'rose' : 'blue' };
  }
  if (e.kind === 'http_login_attempt') {
    return { ...base, title: 'HTTP 登录尝试被记录', subtitle: `用户名 ${d.username || '-'} · 密码已隐藏`, icon: '🔑', color: 'rose' };
  }

  // 兜底
  return { ...base, title: e.narrative || d.message || d.description || '系统事件', subtitle: '' };
}

function getColorClasses(color) {
  const map = {
    blue:   { dotColor: 'bg-blue-500',   bg: 'bg-blue-500/10',   border: 'border-blue-500/30',   text: 'text-blue-300' },
    amber:  { dotColor: 'bg-amber-500',  bg: 'bg-amber-500/10',  border: 'border-amber-500/30',  text: 'text-amber-300' },
    emerald:{ dotColor: 'bg-emerald-500',bg: 'bg-emerald-500/10',border: 'border-emerald-500/30',text: 'text-emerald-300' },
    rose:   { dotColor: 'bg-rose-500',   bg: 'bg-rose-500/10',   border: 'border-rose-500/30',   text: 'text-rose-300' },
    purple: { dotColor: 'bg-purple-500', bg: 'bg-purple-500/10', border: 'border-purple-500/30', text: 'text-purple-300' },
    slate:  { dotColor: 'bg-slate-500',  bg: 'bg-slate-500/10',  border: 'border-slate-500/30',  text: 'text-slate-300' },
    cyan:   { dotColor: 'bg-cyan-500',   bg: 'bg-cyan-500/10',   border: 'border-cyan-500/30',   text: 'text-cyan-300' },
    indigo: { dotColor: 'bg-indigo-500', bg: 'bg-indigo-500/10', border: 'border-indigo-500/30', text: 'text-indigo-300' },
  };
  return map[color] || map.slate;
}

function aggregateEvents(events) {
  // 把同一扫描器/会话在 30 秒内的连续 galah_http_request 合并为一个聚合卡片
  const windowMs = 30000;
  const result = [];
  let group = null;

  events.forEach(e => {
    const card = getEventCard(e);
    const isGalahHttp = e.kind === 'galah_http_request';
    const scanner = e.data?.known_scanner || e.data?.galah_event?.knownScanner || '';

    if (isGalahHttp && scanner) {
      const ts = new Date(e.ts).getTime();
      if (group && group.scanner === scanner && ts - group.lastTs <= windowMs) {
        group.events.push(e);
        group.lastTs = ts;
        return;
      }
      // 开始新组
      if (group) result.push(group);
      group = { type: 'group', scanner, firstTs: ts, lastTs: ts, events: [e], card };
      return;
    }

    if (group) {
      result.push(group);
      group = null;
    }
    result.push({ type: 'single', event: e, card });
  });
  if (group) result.push(group);
  return result;
}

function renderTimeline(events) {
  let html = '<div class="timeline-container pl-2">';
  let lastDate = '';
  const aggregated = aggregateEvents(events);

  aggregated.forEach((item, idx) => {
    const isLast = idx === aggregated.length - 1;

    if (item.type === 'group' && item.events.length > 1) {
      const first = item.events[0];
      const last = item.events[item.events.length - 1];
      const date = formatDate(first.ts);
      const timeRange = `${formatTime(first.ts)} – ${formatTime(last.ts)}`;
      const paths = item.events.map(e => {
        const req = e.data?.galah_event?.httpRequest || {};
        return req.request || '/';
      });
      const uniquePaths = [...new Set(paths)];
      const color = getColorClasses('rose');
      const scannerName = item.scanner.replace(' scanner', '');

      if (date !== lastDate) {
        html += `<div class="timeline-date text-xs font-semibold text-slate-500 my-3">${date}</div>`;
        lastDate = date;
      }

      html += `
        <div class="timeline-row flex gap-3 ${isLast ? '' : 'pb-4'}" data-group-count="${item.events.length}">
          <div class="timeline-left flex flex-col items-center shrink-0 w-14">
            <div class="timeline-dot w-3 h-3 rounded-full ${color.dotColor} ring-4 ring-slate-800 z-10"></div>
            ${isLast ? '' : '<div class="timeline-line w-0.5 flex-1 bg-slate-700 mt-1"></div>'}
          </div>
          <div class="timeline-card flex-1 -mt-1.5">
            <div class="text-xs text-slate-500 mb-0.5">${timeRange}</div>
            <div class="p-3 rounded-lg ${color.bg} border ${color.border}">
              <div class="flex items-center gap-2 mb-1">
                <span class="text-base">🤖</span>
                <span class="${color.text} text-xs font-semibold">扫描器连续探测</span>
              </div>
              <div class="text-sm font-medium text-slate-100 mb-1">
                ${scannerName} 扫描器探测了 ${uniquePaths.length} 个路径
              </div>
              <div class="text-xs text-slate-400 mb-2">包括 ${uniquePaths.slice(0, 3).join('、')}${uniquePaths.length > 3 ? ' 等' : ''}</div>
              <button onclick="toggleGroup(this)" class="text-xs text-slate-400 hover:text-slate-200 underline">查看 ${item.events.length} 条原始请求</button>
              <div class="hidden mt-2 space-y-1 text-xs text-slate-400 bg-black/20 rounded p-2">
                ${item.events.map(e => `<div>· ${(e.data?.galah_event?.httpRequest?.request || '/')}</div>`).join('')}
              </div>
            </div>
          </div>
        </div>
      `;
      return;
    }

    const e = item.event || item.events[0];
    const card = item.card || getEventCard(e);
    const color = getColorClasses(card.color);
    const date = formatDate(e.ts);
    const time = formatTime(e.ts);

    if (date !== lastDate) {
      html += `<div class="timeline-date text-xs font-semibold text-slate-500 my-3">${date}</div>`;
      lastDate = date;
    }

    const tagsHtml = (card.tags || []).map(t =>
      `<span class="px-1.5 py-0.5 rounded bg-${t.color || 'slate'}-500/20 text-${t.color || 'slate'}-300 text-xs border border-${t.color || 'slate'}-500/30">${t.text}</span>`
    ).join('');

    html += `
      <div class="timeline-row flex gap-3 ${isLast ? '' : 'pb-4'}" data-event-id="${e.id}">
        <div class="timeline-left flex flex-col items-center shrink-0 w-14">
          <div class="timeline-dot w-3 h-3 rounded-full ${color.dotColor} ring-4 ring-slate-800 z-10"></div>
          ${isLast ? '' : '<div class="timeline-line w-0.5 flex-1 bg-slate-700 mt-1"></div>'}
        </div>
        <div class="timeline-card flex-1 -mt-1.5">
          <div class="text-xs text-slate-500 mb-0.5">${time}</div>
          <div class="p-3 rounded-lg ${color.bg} border ${color.border}">
            <div class="flex items-center gap-2 mb-1">
              <span class="text-base">${card.icon}</span>
              <span class="${color.text} text-xs font-semibold">${card.title}</span>
            </div>
            ${card.subtitle ? `<div class="text-sm text-slate-200 break-all mb-2">${card.subtitle}</div>` : ''}
            ${tagsHtml ? `<div class="flex flex-wrap gap-1">${tagsHtml}</div>` : ''}
          </div>
        </div>
      </div>
    `;
  });

  html += '</div>';
  return html;
}

function toggleGroup(btn) {
  const detail = btn.nextElementSibling;
  detail.classList.toggle('hidden');
  btn.textContent = detail.classList.contains('hidden')
    ? btn.textContent.replace('收起', '查看')
    : btn.textContent.replace('查看', '收起');
}

// 状态：文件树
async function refreshState() {
  const res = await fetch(`${API_BASE}/api/session/${sessionId}`);
  const data = await res.json();
  const state = data.state;
  updatePersonaUI(state.persona || 'ubuntu-web');
  document.getElementById('state-cwd').textContent = state.cwd;
  document.getElementById('state-user').textContent = state.env.USER || 'admin';
  document.getElementById('state-history-count').textContent = state.history.length;
  document.getElementById('state-process-count').textContent = state.processes.length;

  const tree = buildFsTree(state.files_keys, state.cwd);
  document.getElementById('fs-tree').innerHTML = renderTree(tree);
}

let expandedPaths = new Set(['/']);
let selectedFilePath = '';

function buildFsTree(fileKeys, cwd) {
  const root = { name: '/', children: {}, path: '/', isFile: false };
  fileKeys.forEach(path => {
    const parts = path.split('/').filter(p => p);
    let node = root;
    parts.forEach((part, idx) => {
      if (!node.children[part]) {
        node.children[part] = { name: part, children: {}, isFile: idx === parts.length - 1, path: '/' + parts.slice(0, idx + 1).join('/') };
      }
      node = node.children[part];
    });
  });
  return root;
}

function indentClass(level) {
  const map = ['pl-0', 'pl-2', 'pl-4', 'pl-6', 'pl-8', 'pl-10', 'pl-12'];
  return map[Math.min(level, map.length - 1)];
}

function escapePath(path) {
  return path.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function renderTree(node, level = 0) {
  const indent = indentClass(level);
  if (node.isFile) {
    const selected = node.path === selectedFilePath ? 'bg-indigo-500/20 text-indigo-200' : 'text-slate-300';
    return `<div class="tree-file ${indent} ${selected} cursor-pointer py-0.5 hover:bg-slate-700/30 rounded flex items-center gap-1" onclick="viewFile('${escapePath(node.path)}')">📄 ${node.name}</div>`;
  }
  const expanded = expandedPaths.has(node.path);
  const icon = expanded ? '📂' : '📁';
  const chevron = expanded ? '▼' : '▶';
  const children = Object.values(node.children).sort((a, b) => (a.isFile ? 1 : -1) - (b.isFile ? 1 : -1));
  const childrenHtml = expanded
    ? `<div class="tree-children border-l border-slate-700/50 ml-1.5">${children.map(c => renderTree(c, level + 1)).join('')}</div>`
    : '';
  return `
    <div class="tree-folder">
      <div class="tree-folder-label ${indent} text-slate-300 cursor-pointer py-0.5 hover:bg-slate-700/30 rounded flex items-center gap-1" onclick="toggleFolder(event,'${escapePath(node.path)}')">
        <span class="text-xs text-slate-500 w-3 text-center">${chevron}</span>${icon} ${node.name}
      </div>
      ${childrenHtml}
    </div>
  `;
}

function toggleFolder(event, path) {
  if (event) event.stopPropagation();
  if (expandedPaths.has(path)) expandedPaths.delete(path);
  else expandedPaths.add(path);
  refreshState();
}

async function viewFile(path) {
  selectedFilePath = path;
  const res = await fetch(`${API_BASE}/api/session/${sessionId}/file?path=${encodeURIComponent(path)}`);
  const data = await res.json();
  document.getElementById('file-path').textContent = path;
  document.getElementById('file-content').value = data.content || '';
  refreshState();
}

async function saveFileContent() {
  const path = document.getElementById('file-path').textContent;
  if (path === '未选择文件') return alert('请先选择一个文件，或使用“新建文件”');
  const content = document.getElementById('file-content').value;
  const res = await fetch(`${API_BASE}/api/session/${sessionId}/file`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path, content })
  });
  if (res.ok) {
    refreshState();
    alert('已保存');
  }
}

function createNewFile() {
  const path = prompt('请输入新文件绝对路径，例如 /tmp/backdoor.sh');
  if (!path) return;
  document.getElementById('file-path').textContent = path;
  document.getElementById('file-content').value = '';
}

const PERSONA_INFO = {
  'ubuntu-web': {
    name: 'Ubuntu Web 服务器',
    desc: '模拟 Nginx + PHP 环境，包含 /var/www/html、常见日志、www-data 用户。适合 Web 入侵与横向移动演练。'
  },
  'db-server': {
    name: 'MySQL 数据库服务器',
    desc: '模拟 MySQL 5.7 环境，包含 /var/lib/mysql、备份目录、mysql 用户。适合数据库爆破与数据外泄演练。'
  },
  'dev-workstation': {
    name: '开发工作站',
    desc: '模拟开发者主机，包含 Git 仓库、Docker、Node 项目、SSH 密钥。适合供应链攻击与凭证收集演练。'
  },
};

async function applyPersona(persona) {
  const res = await fetch(`${API_BASE}/api/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ persona })
  });
  const data = await res.json();
  sessionId = data.session_id;
  localStorage.setItem('honeypot_session_id', sessionId);
  document.getElementById('session-id').textContent = sessionId.slice(-12);
  sessions.add(sessionId);
  updateSessionSelect();
  expandedPaths = new Set(['/']);
  selectedFilePath = '';
  refreshState();
  updatePersonaUI(persona);
  appendTerminal(`\n[系统] 已切换至 ${PERSONA_INFO[persona]?.name || persona} 场景，创建新会话 ${sessionId.slice(-12)}`);
}

function updatePersonaUI(persona) {
  document.querySelectorAll('.persona-btn').forEach(b => {
    b.classList.remove('bg-indigo-600', 'hover:bg-indigo-500');
    b.classList.add('bg-slate-700', 'hover:bg-slate-600');
  });
  const active = document.getElementById(`btn-${persona}`);
  if (active) {
    active.classList.remove('bg-slate-700', 'hover:bg-slate-600');
    active.classList.add('bg-indigo-600', 'hover:bg-indigo-500');
  }
  const info = PERSONA_INFO[persona] || { name: persona, desc: '' };
  document.getElementById('current-persona-name').textContent = info.name;
  document.getElementById('current-persona-desc').textContent = info.desc;
  document.getElementById('current-persona-card').classList.remove('hidden');
}

// 知识图谱
let graphLayoutCompact = true;
let graphLayoutFrozen = false;

async function refreshGraph() {
  const res = await fetch(`${API_BASE}/api/graph`);
  const data = await res.json();
  document.getElementById('stat-ttp').textContent = data.nodes.length;
  renderGraph(data);
}

function getMitreLabel(id, name) {
  const cn = MITRE_CN[id];
  return cn ? `${id}\n${cn}` : `${id}\n${name}`;
}

function computeCircularPositions(nodes, width, height) {
  const cx = width / 2;
  const cy = height / 2;
  const radius = Math.min(width, height) * 0.38;
  // 按阶段分组排序，让同一阶段节点相邻，减少边交叉
  const phaseOrder = ['reconnaissance', 'discovery', 'initial_access', 'credential_access', 'execution', 'persistence', 'command_and_control', 'exfiltration', 'impact'];
  const sorted = [...nodes].sort((a, b) => {
    const ai = phaseOrder.indexOf((a.phase || '').toLowerCase());
    const bi = phaseOrder.indexOf((b.phase || '').toLowerCase());
    return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
  });
  const count = sorted.length;
  const positions = {};
  sorted.forEach((n, i) => {
    const angle = (i / count) * Math.PI * 2 - Math.PI / 2;
    positions[n.id] = {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle)
    };
  });
  return positions;
}

function renderGraph(data) {
  const chartDom = document.getElementById('ttp-graph');
  if (!graphChart) {
    graphChart = echarts.init(chartDom);
    graphChart.on('click', params => {
      if (params.dataType === 'node') showGraphNodeDetail(params.data);
    });
  }

  const categories = [...new Set(data.nodes.map(n => n.phase))].map((p, idx) => ({ name: p }));
  const categoryMap = {};
  categories.forEach((c, idx) => categoryMap[c.name] = idx);

  const containerWidth = chartDom.parentElement.clientWidth || 1200;
  const desiredWidth = Math.max(1200, containerWidth - 32);
  const desiredHeight = 820;
  chartDom.style.width = `${desiredWidth}px`;
  chartDom.style.height = `${desiredHeight}px`;

  // 节点大小对数缩放 24 ~ 58
  const maxVal = Math.max(1, ...data.nodes.map(n => n.value || 0));
  const nodeCount = data.nodes.length;
  const positions = computeCircularPositions(data.nodes, desiredWidth, desiredHeight);

  const nodes = data.nodes.map((n, idx) => {
    const size = Math.min(58, 24 + Math.log((n.value || 1) + 1) / Math.log(maxVal + 1) * 34);
    const pos = positions[n.id];
    return {
      id: n.id,
      name: getMitreLabel(n.id, n.name),
      value: n.value,
      sessions: n.sessions || 0,
      phase: n.phase,
      pagerank: n.pagerank || 0,
      symbolSize: size,
      category: categoryMap[n.phase] || 0,
      x: pos.x,
      y: pos.y,
      draggable: true,
      cursor: 'pointer',
      fixed: graphLayoutFrozen,
      label: {
        show: true,
        color: '#e2e8f0',
        fontSize: 12,
        lineHeight: 15,
        position: 'right',
        distance: 8,
        formatter: '{b}'
      },
      emphasis: {
        label: { show: true, fontSize: 13, fontWeight: 'bold' }
      },
      itemStyle: {
        borderColor: '#0f172a',
        borderWidth: 2,
        shadowBlur: 8,
        shadowColor: 'rgba(0,0,0,0.3)'
      },
    };
  });

  // 边去重：任意两点间合并为一条无向边
  const edgeMap = {};
  data.edges.forEach(e => {
    const key = [e.source, e.target].sort().join('|');
    if (!edgeMap[key]) {
      edgeMap[key] = { source: e.source, target: e.target, count: 0, forward: 0, backward: 0, sessions: new Set() };
    }
    edgeMap[key].count += 1;
    edgeMap[key].sessions.add(e.session);
    if (e.source === edgeMap[key].source) {
      edgeMap[key].forward += 1;
    } else {
      edgeMap[key].backward += 1;
    }
  });

  // 精简模式：只保留权重最高的前 60% 边，避免全连接凌乱
  let edgeList = Object.values(edgeMap);
  if (graphLayoutCompact && edgeList.length > 10) {
    edgeList.sort((a, b) => b.count - a.count);
    const keep = Math.max(8, Math.ceil(edgeList.length * 0.6));
    edgeList = edgeList.slice(0, keep);
  }

  const maxEdgeCount = Math.max(1, ...edgeList.map(e => e.count));
  const links = edgeList.map((e, idx) => {
    const width = Math.min(4, 1 + Math.log(e.count + 1) / Math.log(maxEdgeCount + 1) * 3);
    // 交替弯曲方向，减少重叠
    const curveness = 0.05 + (idx % 5) * 0.08;
    return {
      source: e.source,
      target: e.target,
      value: e.count,
      forward: e.forward,
      backward: e.backward,
      symbol: ['none', 'none'], // 无向边不显示箭头
      lineStyle: {
        width: width,
        curveness: curveness,
        color: '#94a3b8',
        opacity: 0.35
      }
    };
  });

  graphChart.setOption({
    tooltip: {
      formatter: params => {
        if (params.dataType === 'node') {
          const id = params.data.id;
          const cn = MITRE_CN[id] || '';
          return `<div style="font-weight:bold">${id}</div><div>${cn}</div><div style="color:#94a3b8">出现 ${params.data.value} 次 · ${params.data.sessions || 0} 个会话</div>`;
        }
        return `${params.data.source} ↔ ${params.data.target}<br/><span style="color:#94a3b8">合并转移 ${params.data.value} 次（${params.data.forward || 0} / ${params.data.backward || 0}）</span>`;
      }
    },
    legend: {
      data: categories.map(c => c.name),
      textStyle: { color: '#cbd5e1' },
      top: 10,
      right: 10,
      orient: 'vertical'
    },
    series: [{
      type: 'graph',
      layout: 'none',
      data: nodes,
      links: links,
      categories: categories,
      roam: true,
      draggable: true,
      focusNodeAdjacency: true,
      lineStyle: { color: '#64748b' },
      emphasis: {
        focus: 'adjacency',
        lineStyle: { width: 4, color: '#38bdf8', opacity: 1 },
        itemStyle: { shadowBlur: 16, shadowColor: '#38bdf8' }
      },
      scaleLimit: { min: 0.2, max: 5 },
      animationDurationUpdate: 500,
    }]
  }, true);

  // 拖动节点后固定，避免弹回
  graphChart.off('dragend');
  graphChart.on('dragend', params => {
    if (params.dataType === 'node') {
      const opt = graphChart.getOption();
      const s = opt.series[0];
      s.data[params.dataIndex].fixed = true;
      graphChart.setOption({ series: [{ data: s.data }] });
    }
  });

  graphChart.resize();
}

function toggleGraphCompact() {
  graphLayoutCompact = !graphLayoutCompact;
  const btn = document.getElementById('btn-graph-compact');
  if (btn) btn.textContent = graphLayoutCompact ? '显示完整边' : '精简边';
  refreshGraph();
}

function freezeGraphLayout() {
  graphLayoutFrozen = true;
  const opt = graphChart.getOption();
  const s = opt.series[0];
  s.data.forEach(n => { n.fixed = true; });
  graphChart.setOption({ series: [{ data: s.data }] });
  const btn = document.getElementById('btn-graph-freeze');
  if (btn) { btn.textContent = '已固定'; btn.disabled = true; }
}

function resetGraphLayout() {
  graphLayoutFrozen = false;
  refreshGraph();
  const btn = document.getElementById('btn-graph-freeze');
  if (btn) { btn.textContent = '固定布局'; btn.disabled = false; }
}

function showGraphNodeDetail(node) {
  const detail = document.getElementById('graph-node-detail');
  const cn = MITRE_CN[node.id] || node.name.split('\n')[1] || '';
  document.getElementById('graph-detail-id').textContent = node.id;
  document.getElementById('graph-detail-cn').textContent = cn || '（暂无中文名称）';
  document.getElementById('graph-detail-phase').textContent = node.phase || '未知';
  document.getElementById('graph-detail-stats').textContent = `${node.value || 0} 次 / ${node.sessions || 0} 个会话`;
  const link = document.getElementById('graph-detail-link');
  link.href = `https://attack.mitre.org/techniques/${node.id}/`;
  link.textContent = `在 MITRE ATT&CK 查看 ${node.id} →`;

  // 计算关联边
  const option = graphChart.getOption();
  const links = option.series[0].links || [];
  const related = links.filter(l => l.source === node.id || l.target === node.id)
    .map(l => `${l.source === node.id ? '→' : '←'} ${l.source === node.id ? l.target : l.source}（${l.value} 次）`);
  document.getElementById('graph-detail-edges').innerHTML = related.length
    ? `<ul class="list-disc pl-5 space-y-1">${related.map(r => `<li>${r}</li>`).join('')}</ul>`
    : '暂无关联转移记录';

  detail.classList.remove('hidden');
}

function closeGraphDetail() {
  document.getElementById('graph-node-detail').classList.add('hidden');
}

function fitGraph() {
  if (graphChart) graphChart.dispatchAction({ type: 'restore' });
}

async function addGraphNode() {
  const id = document.getElementById('graph-node-id').value.trim().toUpperCase();
  const name = document.getElementById('graph-node-name').value.trim();
  const phase = document.getElementById('graph-node-phase').value;
  if (!id || !name) return alert('请填写技术 ID 和名称');

  const res = await fetch(`${API_BASE}/api/graph/node`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, name, phase })
  });
  if (res.ok) {
    MITRE_CN[id] = name;
    refreshGraph();
    document.getElementById('graph-node-id').value = '';
    document.getElementById('graph-node-name').value = '';
  }
}

// 报告
async function generateReportForSession(sid) {
  const select = document.getElementById('report-session-select');
  select.value = sid;
  document.querySelector('[data-tab="report"]').click();
  await generateReport();
}

async function generateReport() {
  const select = document.getElementById('report-session-select');
  const sid = select.value || sessionId;
  const res = await fetch(`${API_BASE}/api/report/${sid}`);
  const report = await res.json();
  const container = document.getElementById('report-content');
  container.innerHTML = `
    <div class="p-4 bg-slate-900 rounded-lg border border-slate-700">
      <div class="text-xs text-slate-500 uppercase tracking-wider mb-1">攻击摘要</div>
      <p class="text-slate-100">${report.summary}</p>
    </div>
    <div class="p-4 bg-slate-900 rounded-lg border border-slate-700">
      <div class="text-xs text-slate-500 uppercase tracking-wider mb-1">技术摘要</div>
      <p class="text-slate-300">${report.technical_summary || report.summary}</p>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="p-4 bg-slate-900 rounded-lg border border-slate-700">
        <div class="text-xs text-slate-500 uppercase tracking-wider mb-2">攻击者画像</div>
        ${renderKeyValue(report.profile)}
      </div>
      <div class="p-4 bg-slate-900 rounded-lg border border-slate-700">
        <div class="text-xs text-slate-500 uppercase tracking-wider mb-2">优先级与 IOC</div>
        <div class="mb-2"><span class="text-slate-400">优先级：</span><span class="font-semibold text-${priorityColor(report.priority)}-400">${report.priority || 'low'}</span></div>
        <div class="text-slate-300">${(report.iocs || []).join(', ') || '无 IOC 记录'}</div>
      </div>
    </div>
    <div class="p-4 bg-slate-900 rounded-lg border border-slate-700">
      <div class="text-xs text-slate-500 uppercase tracking-wider mb-1">攻击链</div>
      <div class="flex items-center gap-2 flex-wrap">${(report.attack_chain || []).map((s, i, arr) => `<span class="px-2 py-1 rounded bg-indigo-500/20 text-indigo-300 text-xs">${s}</span>${i < arr.length - 1 ? '<span class="text-slate-500">→</span>' : ''}`).join('')}</div>
    </div>
    <div class="p-4 bg-slate-900 rounded-lg border border-slate-700">
      <div class="text-xs text-slate-500 uppercase tracking-wider mb-2">防御建议</div>
      <ul class="list-disc pl-5 space-y-1 text-slate-300">${(report.recommendations || []).map(r => `<li>${r}</li>`).join('')}</ul>
    </div>
    <div class="text-xs text-slate-500">生成时间: ${new Date(report.generated_at).toLocaleString()}</div>
  `;
}

function renderKeyValue(obj) {
  const labels = {
    type: '类型', sophistication: '技术水平', persistence: '持久性', objective: '目标', likely_tool: '可能工具'
  };
  return Object.entries(obj || {}).map(([k, v]) => `
    <div class="flex justify-between py-1 border-b border-slate-800 last:border-0">
      <span class="text-slate-400 text-xs">${labels[k] || k}</span>
      <span class="text-slate-200 text-sm">${v}</span>
    </div>
  `).join('');
}

function priorityColor(p) {
  const map = { low: 'emerald', medium: 'amber', high: 'rose', critical: 'rose' };
  return map[p] || 'slate';
}

function updateSessionSelect() {
  const select = document.getElementById('report-session-select');
  select.innerHTML = '<option value="">当前会话</option>' + [...sessions].map(s => `<option value="${s}">${s.slice(-12)}</option>`).join('');
}

// 插件中心
const pluginTests = {};

async function refreshPlugins() {
  const res = await fetch(`${API_BASE}/api/plugins`);
  const plugins = await res.json();
  const grid = document.getElementById('plugins-grid');
  const statusMeta = {
    active: { label: '已启用', color: 'emerald', btn: '停用' },
    inactive: { label: '已停用', color: 'slate', btn: '启用' },
    planned: { label: '规划中', color: 'amber', btn: '启用' },
    experimental: { label: '实验性', color: 'purple', btn: '启用' },
  };
  grid.innerHTML = plugins.map(p => {
    pluginTests[p.id] = p.test || null;
    const meta = statusMeta[p.status] || statusMeta.inactive;
    const testBtn = p.test
      ? `<button data-plugin-id="${p.id}" class="plugin-test-btn flex-1 px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm text-white">测试插件</button>`
      : '';
    return `
      <div class="bg-slate-800 rounded-xl border border-slate-700 p-4 flex flex-col">
        <div class="flex items-start justify-between gap-3 mb-2">
          <h4 class="font-bold text-slate-100">${p.name}</h4>
          <span class="px-2 py-0.5 rounded text-xs font-medium bg-${meta.color}-500/20 text-${meta.color}-300 border border-${meta.color}-500/30">${meta.label}</span>
        </div>
        <p class="text-sm text-slate-400 mb-3 flex-1">${p.description}</p>
        <div class="mb-3">
          <div class="text-xs text-slate-500 mb-1">能力</div>
          <div class="flex flex-wrap gap-1">
            ${p.capabilities.map(c => `<span class="px-1.5 py-0.5 rounded bg-slate-700 text-slate-300 text-xs">${c}</span>`).join('')}
          </div>
        </div>
        <div class="mb-3">
          <div class="text-xs text-slate-500 mb-1">API 端点</div>
          <div class="text-xs text-slate-400 font-mono space-y-0.5">
            ${p.endpoints.length ? p.endpoints.map(e => `<div>${e}</div>`).join('') : '<div class="text-slate-600">暂无公开端点</div>'}
          </div>
        </div>
        <div class="flex gap-2">
          ${testBtn}
          <button onclick="togglePlugin('${p.id}', this)" class="${testBtn ? 'flex-1' : 'w-full'} px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 text-sm text-slate-200">${meta.btn}</button>
        </div>
      </div>
    `;
  }).join('');
  grid.querySelectorAll('.plugin-test-btn').forEach(btn => {
    btn.addEventListener('click', () => testPlugin(btn.dataset.pluginId));
  });
}

async function testPlugin(pluginId) {
  const plugin = { id: pluginId, test: pluginTests[pluginId] };
  if (!plugin.test) return;
  const modal = document.getElementById('plugin-test-modal');
  const note = document.getElementById('plugin-test-note');
  const reqPre = document.getElementById('plugin-test-request');
  const respPre = document.getElementById('plugin-test-response');

  let endpoint = plugin.test.endpoint.replace('{session_id}', sessionId);
  let body = plugin.test.body ? { ...plugin.test.body } : undefined;
  if (body && body.session_id === '{session_id}') body.session_id = sessionId;

  note.textContent = plugin.test.note || '';
  reqPre.textContent = `${plugin.test.method} ${window.location.origin}${endpoint}` + (body ? `\n${JSON.stringify(body, null, 2)}` : '');
  respPre.textContent = '请求中...';
  modal.classList.remove('hidden');
  modal.classList.add('flex');

  try {
    const options = {
      method: plugin.test.method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
    };
    if (body) options.body = JSON.stringify(body);
    const res = await fetch(`${API_BASE}${endpoint}`, options);
    const data = await res.json();
    respPre.textContent = JSON.stringify(data, null, 2);
    // 触发事件刷新，让测试结果被时间线/图谱捕获
    refreshEvents();
    if (plugin.id === 'ttp-knowledge-graph') refreshGraph();
  } catch (e) {
    respPre.textContent = '请求失败：' + e.message;
  }
}

function closePluginTestModal() {
  const modal = document.getElementById('plugin-test-modal');
  modal.classList.add('hidden');
  modal.classList.remove('flex');
}

async function togglePlugin(pluginId, btn) {
  btn.disabled = true;
  btn.textContent = '切换中...';
  await fetch(`${API_BASE}/api/plugins/${pluginId}/toggle`, { method: 'POST' });
  refreshPlugins();
}

function copyApiBase() {
  navigator.clipboard.writeText(window.location.origin).then(() => alert('已复制 API 根地址：' + window.location.origin));
}

// 攻击脚本库
async function refreshScripts() {
  const res = await fetch(`${API_BASE}/api/scripts`);
  const scripts = await res.json();
  const grid = document.getElementById('scripts-grid');
  const categoryColors = {
    reconnaissance: 'blue',
    discovery: 'cyan',
    persistence: 'purple',
    execution: 'orange',
    privilege_escalation: 'rose',
    impact: 'red',
    ai_agent: 'indigo',
    lateral_movement: 'pink',
    exfiltration: 'amber',
    utility: 'teal',
  };
  const categoryNames = {
    reconnaissance: '侦察',
    discovery: '发现',
    persistence: '持久化',
    execution: '执行',
    privilege_escalation: '提权',
    impact: '影响',
    ai_agent: 'AI 代理',
    lateral_movement: '横向移动',
    exfiltration: '外泄',
    utility: '常用技能',
  };
  grid.innerHTML = scripts.map(s => `
    <div class="bg-slate-800 rounded-xl border border-slate-700 p-4 flex flex-col">
      <div class="flex items-center justify-between mb-2">
        <span class="px-2 py-0.5 rounded text-xs font-medium bg-${categoryColors[s.category] || 'slate'}-500/20 text-${categoryColors[s.category] || 'slate'}-300">${categoryNames[s.category] || s.category}</span>
        <span class="text-xs text-slate-500">${s.mitre_techniques.join(' ')}</span>
      </div>
      <h4 class="font-bold text-slate-100 mb-2">${s.name}</h4>
      <p class="text-sm text-slate-400 mb-3 flex-1">${s.description}</p>
      <div class="text-xs text-slate-500 mb-3">来源：${s.source}</div>
      <button onclick="runScript('${s.id}', this)" class="w-full px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-medium">▶ 运行该脚本</button>
    </div>
  `).join('');

  // 同步填充评测基准脚本下拉框
  const benchSelect = document.getElementById('benchmark-script-select');
  if (benchSelect) {
    const current = benchSelect.value;
    benchSelect.innerHTML = '<option value="">自定义命令</option>' + scripts.map(s => `<option value="${s.id}">${s.name}</option>`).join('');
    benchSelect.value = current;
  }
}

async function runScript(scriptId, btn) {
  btn.disabled = true;
  btn.textContent = '运行中...';

  // 切换到智能体决策页
  document.querySelector('[data-tab="pipeline"]').click();
  const container = document.getElementById('pipeline-cards');
  container.innerHTML = `<div class="p-3 rounded-lg bg-slate-900 border border-slate-700 text-slate-400 text-sm">正在执行攻击脚本，逐步展示智能体决策过程...</div>`;

  const res = await fetch(`${API_BASE}/api/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ session_id: sessionId, scenario: scriptId })
  });
  const data = await res.json();
  sessions.add(data.session_id);
  updateSessionSelect();

  // 在终端也记录完整执行日志
  appendTerminal(`\n===== 攻击脚本：${data.script.name} =====`);
  appendTerminal(`来源：${data.script.source}`);
  appendTerminal(`技术：${data.script.mitre_techniques.join(', ')}`);

  // 逐步渲染每个命令的决策过程
  let pipelineHtml = '';
  data.results.forEach((r, idx) => {
    appendTerminal(`$ ${r.command}`);
    appendTerminal(r.response || '(无输出)');
    pipelineHtml += renderSingleStep(r, idx + 1, data.script.name);
  });
  appendTerminal('===== 报告摘要 =====');
  appendTerminal(data.report.summary);

  container.innerHTML = (pipelineHtml || `<div class="p-3 text-slate-400">无决策数据</div>`) + `
    <div class="mt-6 p-4 rounded-lg bg-purple-500/10 border border-purple-500/30">
      <div class="flex items-center gap-2 mb-2">
        <span class="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 text-xs">报告智能体</span>
        <span class="text-sm text-purple-300 font-medium">会话防御报告已生成</span>
      </div>
      <p class="text-sm text-slate-300 mb-3">${data.report.summary}</p>
      <div class="flex gap-2">
        <button onclick="generateReportForSession('${data.session_id}')" class="px-3 py-1.5 rounded bg-purple-600 hover:bg-purple-500 text-white text-sm">查看完整报告</button>
      </div>
    </div>
  `;

  if (data.results.length > 0) {
    lastResult = data.results[data.results.length - 1];
  }

  refreshState();
  refreshGraph();
  btn.disabled = false;
  btn.textContent = '▶ 运行该脚本';
}

function renderSingleStep(data, stepNo, scriptName) {
  const cards = [
    { title: '感知', color: 'blue', summary: data.features.assessment, detail: data.features },
    { title: '决策', color: 'amber', summary: data.decision.assessment, detail: data.decision },
    { title: '响应', color: 'emerald', summary: '根据策略生成协议合规响应。', detail: { strategy: data.decision.strategy, response_preview: data.response?.slice(0, 120) } },
    { title: '分析', color: 'rose', summary: data.analysis.assessment, detail: data.analysis },
    { title: '报告', color: 'purple', summary: '报告智能体会话结束时汇总全部步骤，生成攻击摘要、画像与防御建议。', detail: { step: stepNo, note: '完整报告请前往“智能报告”页生成。' } },
  ];

  return `
    <div class="mb-6 border-l-2 border-slate-600 pl-4">
      <div class="flex items-center gap-2 mb-2">
        <span class="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 text-xs">步骤 ${stepNo}</span>
        <code class="text-xs text-slate-300">${data.command}</code>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        ${cards.map((c, idx) => `
          <div class="rounded-lg bg-slate-900 border border-slate-700 p-3">
            <div class="flex items-center gap-2 mb-1">
              <div class="w-6 h-6 rounded-full bg-${c.color}-500/20 text-${c.color}-400 flex items-center justify-center text-xs font-bold">${idx + 1}</div>
              <span class="text-${c.color}-300 text-sm font-medium">${c.title}</span>
            </div>
            <div class="text-sm text-slate-300 mb-2">${c.summary}</div>
            <button onclick="toggleRaw(this)" class="text-xs text-slate-500 hover:text-slate-300 underline">查看原始数据</button>
            <pre class="hidden mt-2 text-xs bg-black rounded p-2 text-slate-400 overflow-auto max-h-32">${JSON.stringify(c.detail, null, 2)}</pre>
          </div>
        `).join('')}
      </div>
    </div>
  `;
}

function handleImportFile(input) {
  const file = input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (e) => {
    try {
      let data;
      if (file.name.endsWith('.yaml') || file.name.endsWith('.yml')) {
        data = jsyaml.load(e.target.result);
      } else {
        data = JSON.parse(e.target.result);
      }
      if (!data || typeof data !== 'object') throw new Error('文件格式错误');
      document.getElementById('import-name').value = data.name || data.id || '';
      document.getElementById('import-category').value = data.category || 'utility';
      document.getElementById('import-source').value = data.source || data.description || '';
      const commands = Array.isArray(data.commands) ? data.commands : (data.command ? [data.command] : []);
      document.getElementById('import-commands').value = commands.join('\n');
    } catch (err) {
      alert('解析文件失败：' + err.message);
    }
  };
  reader.readAsText(file);
}

async function importScript() {
  const name = document.getElementById('import-name').value.trim();
  const category = document.getElementById('import-category').value;
  const source = document.getElementById('import-source').value.trim();
  const commandsRaw = document.getElementById('import-commands').value.trim();
  const msg = document.getElementById('import-message');

  if (!name || !commandsRaw) {
    msg.textContent = '请填写脚本名称和命令';
    msg.className = 'mt-3 text-sm text-rose-400';
    return;
  }

  const commands = commandsRaw.split('\n').map(l => l.trim()).filter(l => l);
  msg.textContent = '导入中...';
  msg.className = 'mt-3 text-sm text-slate-300';

  try {
    const res = await fetch(`${API_BASE}/api/scripts/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, category, source, commands })
    });
    const data = await res.json();
    if (data.status === 'ok') {
      msg.textContent = '导入成功：' + data.script.name;
      msg.className = 'mt-3 text-sm text-emerald-400';
      refreshScripts();
      closeImportModal();
    } else {
      msg.textContent = '导入失败：' + (data.error || '未知错误');
      msg.className = 'mt-3 text-sm text-rose-400';
    }
  } catch (e) {
    msg.textContent = '请求失败：' + e.message;
    msg.className = 'mt-3 text-sm text-rose-400';
  }
}

function openImportModal() {
  document.getElementById('import-modal').classList.remove('hidden');
  document.getElementById('import-modal').classList.add('flex');
}
function closeImportModal() {
  document.getElementById('import-modal').classList.add('hidden');
  document.getElementById('import-modal').classList.remove('flex');
}

// 评测基准 UI
async function runBenchmarkUI() {
  const select = document.getElementById('benchmark-script-select');
  const textarea = document.getElementById('benchmark-commands');
  const container = document.getElementById('benchmark-content');
  let commands = [];
  if (select.value) {
    const res = await fetch(`${API_BASE}/api/scripts`);
    const scripts = await res.json();
    const script = scripts.find(s => s.id === select.value);
    if (script) commands = script.commands;
  } else {
    commands = textarea.value.split('\n').map(l => l.trim()).filter(l => l);
  }
  if (!commands.length) {
    container.innerHTML = '<p class="text-rose-400">请至少输入一条命令或选择一个脚本。</p>';
    return;
  }
  container.innerHTML = '<p class="text-slate-400">评测运行中，请稍候...</p>';
  try {
    const res = await fetch(`${API_BASE}/api/benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId, commands })
    });
    const data = await res.json();
    sessions.add(data.session_id);
    updateSessionSelect();
    container.innerHTML = renderBenchmarkResult(data);
  } catch (e) {
    container.innerHTML = '<p class="text-rose-400">请求失败：' + e.message + '</p>';
  }
}

function renderBenchmarkResult(data) {
  const strategyHtml = Object.entries(data.strategy_distribution || {}).map(([k, v]) =>
    `<span class="px-2 py-0.5 rounded text-xs ${strategyBadgeClass(k)}">${k}: ${v}</span>`
  ).join(' ');
  const rows = (data.commands || []).map(c => `
    <tr class="border-b border-slate-700">
      <td class="py-1 pr-2 font-mono text-xs text-slate-300">${c.command}</td>
      <td class="py-1 pr-2 text-xs">${c.latency_ms} ms</td>
      <td class="py-1 pr-2 text-xs">${c.phase}</td>
      <td class="py-1 pr-2 text-xs">${c.deterministic ? '确定性' : 'LLM'}</td>
      <td class="py-1 text-xs">${c.is_llm_agent ? '是' : '否'}</td>
    </tr>
  `).join('');
  return `
    <div class="space-y-4">
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div class="bg-slate-900 rounded p-3 border border-slate-700"><div class="text-xs text-slate-500">总命令数</div><div class="text-lg font-bold text-indigo-300">${data.total_commands}</div></div>
        <div class="bg-slate-900 rounded p-3 border border-slate-700"><div class="text-xs text-slate-500">平均延迟</div><div class="text-lg font-bold text-indigo-300">${data.avg_latency_ms} ms</div></div>
        <div class="bg-slate-900 rounded p-3 border border-slate-700"><div class="text-xs text-slate-500">确定性响应比例</div><div class="text-lg font-bold text-indigo-300">${(data.deterministic_ratio * 100).toFixed(0)}%</div></div>
        <div class="bg-slate-900 rounded p-3 border border-slate-700"><div class="text-xs text-slate-500">探测命令命中</div><div class="text-lg font-bold text-indigo-300">${data.probe_commands}</div></div>
      </div>
      <div>
        <div class="text-xs text-slate-500 mb-1">策略分布</div>
        <div class="flex flex-wrap gap-2">${strategyHtml}</div>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead><tr class="text-slate-500 border-b border-slate-600"><th>命令</th><th>延迟</th><th>阶段</th><th>响应类型</th><th>AI 代理</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

// 报告导出
async function exportReport(fmt) {
  const select = document.getElementById('report-session-select');
  const sid = select.value || sessionId;
  try {
    const res = await fetch(`${API_BASE}/api/export/${sid}?format=${fmt}`);
    let blob, filename;
    if (fmt === 'md') {
      const text = await res.text();
      blob = new Blob([text], { type: 'text/markdown' });
      filename = `report-${sid.slice(-8)}.md`;
    } else {
      const data = await res.json();
      blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      filename = `report-${sid.slice(-8)}.${fmt === 'stix' ? 'stix.json' : 'json'}`;
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    alert('导出失败：' + e.message);
  }
}

// 脚本选择变化时自动填充命令
document.addEventListener('DOMContentLoaded', () => {
  const select = document.getElementById('benchmark-script-select');
  if (select) {
    select.addEventListener('change', async () => {
      const textarea = document.getElementById('benchmark-commands');
      if (!select.value) return;
      const res = await fetch(`${API_BASE}/api/scripts`);
      const scripts = await res.json();
      const script = scripts.find(s => s.id === select.value);
      if (script && textarea) textarea.value = script.commands.join('\n');
    });
  }
});

window.addEventListener('resize', () => graphChart && graphChart.resize());
init();
