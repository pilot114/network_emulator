'use strict';

// Цвета протоколов совпадают по оттенкам с консольным выводом bin/netemu run
const COLORS = {
  ARP: '#f0b83c', ICMP: '#62d2f0', DNS: '#e07ad6', UDP: '#7d93ff', RTP: '#ff9f43',
  TCP: '#5fcb82', HTTP: '#c4f36e', BT: '#b48cff', WLAN: '#a8b5c8',
  RIP: '#d4b483', OSPF: '#f2876b', BGP: '#f3a6c8', NDP: '#f6d27a', ICMPv6: '#8fe3f5', DHCP: '#a6d98c', IGMP: '#e3d58e', PIM: '#e2a08a', GRE: '#8fb8b0', ESP: '#9b97c9', STP: '#c7c08f', TLS: '#7fd8a0', QUIC: '#5ed6c4', SIP: '#f0a3c4', DHT: '#cdb4ff', '?': '#9aa7b8',
};
const PROTOCOL_ORDER = ['WLAN', 'STP', 'ARP', 'NDP', 'DHCP', 'IGMP', 'RIP', 'OSPF', 'BGP', 'PIM', 'GRE', 'ESP', 'ICMP', 'ICMPv6', 'DNS', 'SIP', 'UDP', 'RTP', 'TCP', 'HTTP', 'TLS', 'QUIC', 'BT', 'DHT', '?'];
/** Сколько кадров в пути рисовать с хвостом и ореолом; при большем числе — упрощённо. */
const DETAILED_PACKETS = 150;
const PROTOCOL_NAMES = { BT: 'BitTorrent', WLAN: '802.11 ACK', '?': 'прочие' };
/** Сколько кадров выбранного разговора подписывать одновременно. */
const MAX_LABELS = 4;
/** Вспышка получения на узле — не чаще, чем раз в столько миллисекунд. */
const PULSE_GAP_MS = 120;
const MEDIA = {
  fiber: { color: '#3fa7b3', name: 'оптоволокно' },
  copper: { color: '#b87333', name: 'медь' },
  wireless: { color: '#b9c6d6', name: 'радио 802.11' },
  gre: { color: '#8fb8b0', name: 'туннель GRE' },
  ipsec: { color: '#9b97c9', name: 'туннель IPsec' },
};
const LOST = '#ff5a52';
const INK = '#dce4ee';
const MUTED = '#8e9db2';
const GROUND = '#16202d';
const PANEL = '#1c2736';
const TYPE_NAMES = { host: 'хост', router: 'маршрутизатор', switch: 'коммутатор' };
const ROUTE_SOURCES = { connected: 'подключена', static: 'статический', rip: 'RIP', ospf: 'OSPF', ebgp: 'eBGP', ibgp: 'iBGP' };

const ROW_HEIGHT = 22;
/** Начальная скорость: долгий перелёт (90-й перцентиль, обычно магистраль) длится столько реальных секунд. */
const LONG_HOP_SECONDS = 1.2;
/** Паузу без кадров в пути длиннее этого (в реальных секундах) можно пропустить... */
const IDLE_SECONDS = 0.6;
/** ...остановившись за столько реальных секунд до следующей отправки. */
const LEAD_SECONDS = 0.25;
const GLOW_SECONDS = 0.45;
const PULSE_SECONDS = 0.55;
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;

const $ = (id) => document.getElementById(id);
const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

const state = {
  /** Открытый сценарий каталога scenarios; null — файлы из командной строки. */
  scenario: null,
  /** Объяснение сценария: title, text (абзацы), watch (подсказки с моментом at и фильтром Wireshark); null — его нет. */
  about: null,
  nodes: [],
  nodeByName: new Map(),
  links: [],
  frames: [],
  /** Номера кадров в порядке времени отправки — для поиска следующей отправки. */
  byDeparture: [],
  /** Номера кадров, прошедших фильтры, в порядке доставки. */
  visible: [],
  maxHop: 0,
  duration: 0,
  time: 0,
  speed: 1e-3,
  playing: false,
  hidden: new Set(),
  query: '',
  focus: null,
  selected: null,
  selectedNode: null,
  hoverNode: null,
  currentPos: -1,
  view: { scale: 1, x: 0, y: 0 },
  effects: [],
  hits: [],
  unfold: null,
  lastNow: performance.now(),
  version: '',
  ready: false,
  unfoldDone: false,
  lastUserScroll: -Infinity,
  media: {},
  events: [],
  until: null,
  /** Кадры каждого канала по времени доставки — строится при первом выборе кадра. */
  byLink: null,
  /** Узел по адресу; null — адрес не уникален (одинаковые частные сети за NAT, anycast). */
  addressOwners: null,
};

const map = { canvas: $('map'), ctx: $('map').getContext('2d'), width: 0, height: 0 };
const timeline = { canvas: $('timeline'), ctx: $('timeline').getContext('2d'), width: 0, height: 0, histogram: null };

// --- загрузка ----------------------------------------------------------------

async function load() {
  try {
    const ready = await chooseSource();
    if (!ready) showMessage(`Моделирование сценария ${state.scenario}: обычно это несколько секунд…`);
    const response = await fetch(apiUrl('/api/replay'), { cache: 'no-store' });
    if (!response.ok) {
      const body = await response.text();
      let message = body.trim() || `сервер ответил кодом ${response.status}`;
      try {
        message = JSON.parse(body).error ?? message;
      } catch {
        // ответ не JSON — показываем как есть
      }
      throw new Error(message);
    }
    // NDJSON: заголовок с сетью, затем по строке на кадр, в конце {"end": N} или {"error": ...}
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    const frames = [];
    let header = null;
    let pending = '';
    let finished = false;
    for (;;) {
      const { value, done } = await reader.read();
      pending += decoder.decode(value ?? new Uint8Array(), { stream: !done });
      const lines = pending.split('\n');
      pending = lines.pop();
      for (const line of lines) {
        if (line === '') continue;
        const record = JSON.parse(line);
        if (header === null) {
          header = record;
          initNetwork(record);
        } else if ('error' in record) {
          throw new Error(record.error);
        } else if ('end' in record) {
          finished = true;
        } else {
          frames.push(record);
        }
      }
      if (header !== null) showMessage(`Загрузка кадров: ${frames.length.toLocaleString('ru-RU')}…`);
      if (done) break;
    }
    if (!finished) throw new Error('поток данных оборвался');
    hideMessage();
    initFrames(frames);
  } catch (error) {
    showMessage(`Не удалось загрузить данные: ${error.message.replace(/\.$/, '')}. Выберите другой сценарий или обновите страницу после исправления.`);
  }
}

/**
 * Источник данных: файлы из командной строки или сценарий из адреса страницы (?scenario=имя).
 * Список заполняется с сервера; выбор другого источника перезагружает страницу.
 * @returns {Promise<boolean>} дамп готов; false — сервер сначала прогонит сценарий
 */
async function chooseSource() {
  const select = $('source');
  let sources;
  try {
    const response = await fetch('/api/sources', { cache: 'no-store' });
    if (!response.ok) throw new Error(`сервер ответил кодом ${response.status}`);
    sources = await response.json();
  } catch (error) {
    select.options[0].textContent = 'Данные не загружены';
    throw error;
  }
  const { own, scenarios } = sources;
  if (!own && !scenarios.length) {
    select.options[0].textContent = 'Нет данных';
    throw new Error('сервер запущен без файлов, а каталог scenarios пуст. Запустите bin/netemu web network.json dump.pcapng');
  }
  const requested = new URLSearchParams(location.search).get('scenario');
  state.scenario = requested ?? (own ? null : scenarios[0].name);

  select.replaceChildren();
  if (own) select.append(new Option(`${own.network} и ${own.dump}`, ''));
  const group = document.createElement('optgroup');
  group.label = 'Сценарии — от простых к сложным';
  group.append(...scenarios.map(({ name, title }, index) => {
    const option = new Option(`${index + 1}. ${title ?? name}`, name);
    option.title = `${name}.json`;
    return option;
  }));
  select.append(group);
  select.value = state.scenario ?? '';
  select.disabled = false;

  // стрелки в закрытом списке только выбирают, а открывает Enter — иначе каждое нажатие перезагружало бы страницу
  let keyed = false;
  const open = () => {
    if (select.value === (state.scenario ?? '')) return;
    location.assign(select.value === '' ? location.pathname : `?scenario=${encodeURIComponent(select.value)}`);
  };
  select.addEventListener('keydown', (event) => {
    keyed = event.key !== 'Enter';
    if (!keyed) open();
  });
  select.addEventListener('keyup', () => { keyed = false; });
  select.addEventListener('change', () => { if (!keyed) open(); });

  return state.scenario === null || (scenarios.find(({ name }) => name === state.scenario)?.ready ?? true);
}

/** Адрес запроса к серверу с выбранным сценарием. */
function apiUrl(path, params = {}) {
  const query = new URLSearchParams(params);
  if (state.scenario !== null) query.set('scenario', state.scenario);
  return query.size ? `${path}?${query}` : path;
}

/** Схема появляется сразу по заголовку, пока кадры ещё загружаются. */
function initNetwork(header) {
  document.title = header.about ? `${header.about.title} — трафик сети` : `Трафик: ${header.files.network}`;
  state.about = header.about ?? null;
  $('about-show').hidden = state.about === null;
  if (state.selected === null && state.selectedNode === null) renderIntro();
  state.media = header.media;
  state.version = header.version;
  state.nodes = header.nodes.map((node) => ({ ...node, x: 0, y: 0, hx: 0, hy: 0, sx: 0, sy: 0, depth: 0 }));
  state.nodeByName = new Map(state.nodes.map((node) => [node.name, node]));
  state.links = header.links.map((link, index) => ({
    ...link,
    index,
    na: state.nodeByName.get(link.a),
    nb: state.nodeByName.get(link.b),
    activity: 0,
    color: INK,
    down: [],
  }));
  initEvents(header.events ?? [], header.until ?? null);
  buildLegend();
  layoutNetwork();
  resize();
  fitView();
  startUnfold();
  requestAnimationFrame(tick);
}

/** Интервалы отключения каналов и узлов из событий сценария: [начало, конец), конец Infinity — до конца. */
function initEvents(events, until) {
  state.events = events;
  state.until = until;
  const open = new Map();
  const close = (key, target, at) => {
    if (open.has(key)) target.down.push([open.get(key), at]);
    open.delete(key);
  };
  for (const node of state.nodes) node.down = [];
  for (const event of events) {
    const target = event.link !== null ? state.links[event.link] : state.nodeByName.get(event.node);
    const key = event.link !== null ? `link ${event.link}` : `node ${event.node}`;
    if (event.type === 'link_down' || event.type === 'node_down') {
      if (!open.has(key)) open.set(key, event.at);
    } else if (event.type === 'link_up' || event.type === 'node_up') {
      close(key, target, event.at);
    }
  }
  for (const [key, at] of open) {
    const [kind, id] = key.split(' ');
    (kind === 'link' ? state.links[Number(id)] : state.nodeByName.get(id)).down.push([at, Infinity]);
  }
}

const isDown = (item, time) => item.down.some(([start, end]) => time >= start && time < end);
const linkDown = (link, time) => isDown(link, time) || isDown(link.na, time) || isDown(link.nb, time);

function initFrames(records) {
  // повторяющиеся строки храним в одном экземпляре: кадров бывают сотни тысяч
  const strings = new Map();
  const intern = (value) => {
    if (value === null) return null;
    const known = strings.get(value);
    if (known !== undefined) return known;
    strings.set(value, value);
    return value;
  };
  records.forEach((frame, index) => {
    frame.index = index;
    frame.from = intern(frame.from);
    frame.to = intern(frame.to);
    frame.protocol = intern(frame.protocol);
    frame.flow = intern(frame.flow);
    frame.color = COLORS[frame.protocol] ?? COLORS['?'];
    frame.lost = frame.corruptedBit !== null || frame.dropped !== null || frame.collision;
    frame.pass = true;
  });
  state.frames = records.sort((a, b) => a.arrival - b.arrival || a.index - b.index);
  state.byLink = null;
  state.frames.forEach((frame, position) => { frame.position = position; });
  state.byDeparture = state.frames.map((frame) => frame.position).sort((a, b) => state.frames[a].departure - state.frames[b].departure);
  state.duration = Math.max(
    state.frames.length ? state.frames[state.frames.length - 1].arrival : 0,
    state.until ?? 0,
    ...state.events.map((event) => event.at),
  );

  const hops = state.frames.map((frame) => frame.arrival - frame.departure).sort((a, b) => a - b);
  state.maxHop = hops.length ? hops[hops.length - 1] : 0;
  if (hops.length) {
    setSpeed(hops[Math.floor((hops.length - 1) * 0.9)] / LONG_HOP_SECONDS);
    state.time = Math.max(0, state.frames[state.byDeparture[0]].departure - LEAD_SECONDS * state.speed);
  } else {
    setSpeed(1e-3);
    showMessage('В дампе нет кадров. Добавьте действия в раздел traffic описания сети и запустите bin/netemu run.');
  }
  buildProtocolChips();
  buildLegend();
  applyFilters();
  state.ready = true;
  autoplay();
}

/** Воспроизведение стартует само, когда и схема развернулась, и кадры загружены. */
function autoplay() {
  if (state.ready && state.unfold === null && state.unfoldDone && !state.playing && state.frames.length) {
    state.unfoldDone = false;
    setPlaying(true);
  }
}

// --- раскладка схемы -----------------------------------------------------------

function layoutNetwork() {
  const nodes = state.nodes;
  const random = seededRandom(hashString(nodes.map((node) => node.name).join(',')));
  const neighbors = new Map(nodes.map((node) => [node, []]));
  for (const link of state.links) {
    neighbors.get(link.na).push(link.nb);
    neighbors.get(link.nb).push(link.na);
  }

  // Глубина от магистрали: маршрутизаторы — 0, дальше по числу хопов; от родителя узел «вырастает» при загрузке
  const parent = new Map();
  const queue = nodes.filter((node) => node.type === 'router');
  const seen = new Set(queue);
  const visit = () => {
    while (queue.length) {
      const node = queue.shift();
      for (const next of neighbors.get(node)) {
        if (!seen.has(next)) {
          seen.add(next);
          next.depth = node.depth + 1;
          parent.set(next, node);
          queue.push(next);
        }
      }
    }
  };
  visit();
  for (const node of nodes) {
    if (!seen.has(node)) { // компонента без маршрутизаторов
      seen.add(node);
      queue.push(node);
      visit();
    }
  }

  const order = [...nodes].sort((a, b) => a.depth - b.depth);
  const roots = order.filter((node) => !parent.has(node));
  roots.forEach((node, i) => {
    const angle = (i / roots.length) * Math.PI * 2;
    const radius = roots.length > 1 ? 60 * Math.sqrt(roots.length) : 0;
    node.x = Math.cos(angle) * radius;
    node.y = Math.sin(angle) * radius;
  });
  for (const node of order) {
    const up = parent.get(node);
    if (up) {
      const angle = random() * Math.PI * 2;
      node.x = up.x + Math.cos(angle) * 40;
      node.y = up.y + Math.sin(angle) * 40;
    }
    node.vx = 0;
    node.vy = 0;
  }

  const rest = (a, b) => {
    if (a.type === 'router' && b.type === 'router') return 170;
    if (a.type === 'host' || b.type === 'host') return 48;
    return 82;
  };
  const steps = 500;
  for (let step = 0; step < steps; step++) {
    const alpha = 1 - step / steps;
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i];
        const b = nodes[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const d2 = dx * dx + dy * dy + 0.01;
        if (d2 > 360000) continue;
        const d = Math.sqrt(d2);
        const force = (2600 / d2) * alpha;
        a.vx -= (dx / d) * force;
        a.vy -= (dy / d) * force;
        b.vx += (dx / d) * force;
        b.vy += (dy / d) * force;
      }
    }
    for (const link of state.links) {
      const a = link.na;
      const b = link.nb;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const force = (d - rest(a, b)) * 0.08 * alpha;
      a.vx += (dx / d) * force;
      a.vy += (dy / d) * force;
      b.vx -= (dx / d) * force;
      b.vy -= (dy / d) * force;
    }
    for (const node of nodes) {
      node.vx -= node.x * 0.003 * alpha;
      node.vy -= node.y * 0.003 * alpha;
      node.x += clamp(node.vx, -30, 30);
      node.y += clamp(node.vy, -30, 30);
      node.vx *= 0.6;
      node.vy *= 0.6;
    }
  }

  for (const node of nodes) {
    node.hx = node.x;
    node.hy = node.y;
  }
  for (const node of nodes) {
    const up = parent.get(node);
    node.sx = up ? up.hx : node.hx;
    node.sy = up ? up.hy : node.hy;
  }
}

/** Единственная анимация загрузки: сеть разворачивается от магистрали к хостам. */
function startUnfold() {
  if (reducedMotion) {
    return;
  }
  const maxDepth = Math.max(0, ...state.nodes.map((node) => node.depth));
  for (const node of state.nodes) {
    node.x = node.sx;
    node.y = node.sy;
  }
  state.unfold = { start: performance.now(), length: maxDepth * 0.22 + 0.8 };
}

function updateUnfold(now) {
  const elapsed = (now - state.unfold.start) / 1000;
  for (const node of state.nodes) {
    const t = clamp((elapsed - node.depth * 0.22) / 0.8, 0, 1);
    const eased = 1 - (1 - t) ** 3;
    node.x = node.sx + (node.hx - node.sx) * eased;
    node.y = node.sy + (node.hy - node.sy) * eased;
  }
  if (elapsed >= state.unfold.length) {
    finishUnfold();
    state.unfoldDone = true;
    autoplay();
  }
}

function finishUnfold() {
  state.unfold = null;
  for (const node of state.nodes) {
    node.x = node.hx;
    node.y = node.hy;
  }
}

// --- время и воспроизведение ------------------------------------------------------

function tick(now) {
  const dt = Math.min((now - state.lastNow) / 1000, 0.1);
  state.lastNow = now;
  if (state.unfold) {
    updateUnfold(now);
  }
  if (state.playing) {
    advance(dt, now);
  }
  const decay = Math.exp(-dt / GLOW_SECONDS);
  for (const link of state.links) {
    link.activity *= decay;
  }
  drawMap(now);
  drawTimeline();
  updateClock();
  updateCurrent();
  if (charts.list.length && charts.drawnTime !== state.time) drawCharts();
  requestAnimationFrame(tick);
}

function advance(dt, now) {
  const before = state.time;
  let after = before + dt * state.speed;
  if (!hasFrameInFlight(before)) {
    const next = nextDeparture(before);
    if (next === null) {
      after = state.duration;
    } else if (next - before > IDLE_SECONDS * state.speed) {
      after = Math.max(after, next - LEAD_SECONDS * state.speed);
    }
  }
  if (after >= state.duration) {
    after = state.duration;
    setPlaying(false);
  }
  spawnArrivals(before, after, now);
  state.time = after;
}

function setPlaying(playing) {
  if (playing && state.time >= state.duration) {
    state.time = 0;
  }
  state.playing = playing && state.frames.length > 0;
  const button = $('play');
  button.classList.toggle('playing', state.playing);
  button.setAttribute('aria-label', state.playing ? 'Пауза' : 'Воспроизвести');
  button.title = state.playing ? 'Пауза (пробел)' : 'Воспроизвести (пробел)';
}

/** Ступени замедления: модельное время идёт в столько раз медленнее реального. */
const SLOWDOWNS = [1, 10, 100, 1000, 10000];

/** Выбирает ступень замедления по номеру (0 — без замедления, 4 — ×10000). */
function setSlowdown(step) {
  const index = clamp(Math.round(step), 0, SLOWDOWNS.length - 1);
  const slowdown = SLOWDOWNS[index];
  state.speed = 1 / slowdown;
  $('speed').value = String(index);
  const text = slowdown === 1 ? 'нет' : `×${slowdown}`;
  $('speed-value').textContent = text;
  $('speed').setAttribute('aria-valuetext', slowdown === 1 ? 'без замедления' : `замедление ${text}`);
}

/** Ближайшая к желаемой скорости ступень (по порядку величины). */
function setSpeed(speed) {
  setSlowdown(Math.log10(1 / clamp(speed, 1e-9, 1)));
}

const slowdownStep = () => SLOWDOWNS.indexOf(Math.round(1 / state.speed));

function seek(time) {
  state.time = clamp(time, 0, state.duration);
}

/** Первый кадр с доставкой не раньше time (кадры упорядочены по доставке). */
function lowerBoundArrival(time) {
  let lo = 0;
  let hi = state.frames.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (state.frames[mid].arrival < time) lo = mid + 1; else hi = mid;
  }
  return lo;
}

function framesInFlight(time) {
  const result = [];
  for (let i = lowerBoundArrival(time); i < state.frames.length && state.frames[i].arrival <= time + state.maxHop; i++) {
    const frame = state.frames[i];
    if (frame.pass && frame.departure <= time) {
      result.push(frame);
    }
  }
  return result;
}

function hasFrameInFlight(time) {
  for (let i = lowerBoundArrival(time); i < state.frames.length && state.frames[i].arrival <= time + state.maxHop; i++) {
    if (state.frames[i].pass && state.frames[i].departure <= time) {
      return true;
    }
  }
  return false;
}

function nextDeparture(time) {
  const order = state.byDeparture;
  let lo = 0;
  let hi = order.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (state.frames[order[mid]].departure <= time) lo = mid + 1; else hi = mid;
  }
  for (let i = lo; i < order.length; i++) {
    if (state.frames[order[i]].pass) {
      return state.frames[order[i]].departure;
    }
  }
  return null;
}

function spawnArrivals(from, to, now) {
  if (reducedMotion) {
    return;
  }
  for (let i = lowerBoundArrival(from); i < state.frames.length && state.frames[i].arrival <= to; i++) {
    const frame = state.frames[i];
    if (!frame.pass || frame.arrival <= from) continue;
    const node = state.nodeByName.get(frame.to);
    if (!frame.lost && now - (node.lastPulse ?? -Infinity) < PULSE_GAP_MS) continue;
    node.lastPulse = now;
    state.effects.push({ frame, born: now });
  }
  if (state.effects.length > 300) {
    state.effects.splice(0, state.effects.length - 300);
  }
}

function step(direction) {
  const visible = state.visible;
  if (!visible.length) {
    return;
  }
  const selectedPos = state.selected === null ? -1 : visible.indexOf(state.selected.position);
  let pos;
  if (selectedPos >= 0) {
    pos = selectedPos + direction;
  } else {
    pos = direction > 0 ? state.currentPos + 1 : Math.max(0, state.currentPos);
  }
  pos = clamp(pos, 0, visible.length - 1);
  selectFrame(state.frames[visible[pos]], { seek: true });
}

// --- фильтры -------------------------------------------------------------------

function applyFilters() {
  const query = state.query.trim().toLowerCase();
  state.visible = [];
  for (const frame of state.frames) {
    frame.pass = !state.hidden.has(frame.protocol) && matchesFocus(frame) && (query === '' || matchesQuery(frame, query));
    if (frame.pass) {
      state.visible.push(frame.position);
    }
  }
  const total = state.frames.length;
  $('shown').textContent = state.visible.length === total
    ? `Кадров: ${total.toLocaleString('ru-RU')}`
    : `Показано ${state.visible.length.toLocaleString('ru-RU')} из ${total.toLocaleString('ru-RU')}`;
  const focus = $('focus');
  focus.hidden = state.focus === null;
  $('focus-label').textContent = state.focus?.label ?? '';
  state.currentPos = -2; // пересчитать при следующем кадре
  buildHistogram();
  renderList();
}

function matchesQuery(frame, query) {
  return frame.from.includes(query) || frame.to.includes(query) || state.links[frame.link].name.includes(query)
    || frame.text.toLowerCase().includes(query);
}

function matchesFocus(frame) {
  if (state.focus === null) return true;
  if (state.focus.kind === 'flow') return frame.flow === state.focus.value;
  const link = state.links[frame.link];
  return link.a === state.focus.value || link.b === state.focus.value;
}

function setFocus(focus) {
  state.focus = focus;
  applyFilters();
}

function buildProtocolChips() {
  const counts = new Map();
  for (const frame of state.frames) {
    counts.set(frame.protocol, (counts.get(frame.protocol) ?? 0) + 1);
  }
  const container = $('protocols');
  container.replaceChildren();
  for (const protocol of PROTOCOL_ORDER) {
    if (!counts.has(protocol)) continue;
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'chip';
    chip.style.setProperty('--c', COLORS[protocol]);
    chip.setAttribute('aria-pressed', 'true');
    chip.title = 'Скрыть или показать кадры протокола';
    chip.innerHTML = `<span class="name">${PROTOCOL_NAMES[protocol] ?? protocol}</span> <span class="count">${counts.get(protocol).toLocaleString('ru-RU')}</span>`;
    chip.addEventListener('click', () => {
      const shown = state.hidden.has(protocol);
      shown ? state.hidden.delete(protocol) : state.hidden.add(protocol);
      chip.setAttribute('aria-pressed', String(shown));
      applyFilters();
    });
    container.append(chip);
  }
}

function buildLegend() {
  const present = new Set(state.links.map((link) => link.medium));
  const items = Object.entries(MEDIA)
    .filter(([medium]) => present.has(medium))
    .map(([medium, { color, name }]) => {
      // скорость по умолчанию для среды указываем, только если её не переопределил ни один канал
      const uniform = state.links.every((link) => link.medium !== medium || link.bandwidth.every((bps) => bps === state.media[medium]));
      return `<li><i class="line ${medium}" style="--c:${color}"></i>${name}${uniform ? `, ${formatBandwidth(state.media[medium])}` : ''}</li>`;
    });
  if (state.frames.some((frame) => frame.corruptedBit !== null || frame.collision)) {
    items.push('<li><i class="ring"></i>кадр искажён помехами</li>');
  }
  if (state.frames.some((frame) => frame.dropped !== null)) {
    items.push('<li><i class="cross"></i>кадр отброшен очередью</li>');
  }
  if (state.links.some((link) => link.down.length) || state.nodes.some((node) => node.down.length)) {
    items.push('<li><i class="line down"></i>канал или узел отключён</li>');
  }
  $('legend').innerHTML = items.join('');
}

// --- схема ---------------------------------------------------------------------

function resize() {
  const dpr = window.devicePixelRatio || 1;
  for (const target of [map, timeline]) {
    const rect = target.canvas.getBoundingClientRect();
    target.width = rect.width;
    target.height = rect.height;
    target.canvas.width = Math.round(rect.width * dpr);
    target.canvas.height = Math.round(rect.height * dpr);
    target.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  buildHistogram();
  if (charts.list.length) layoutCharts();
}

function fitView() {
  if (!state.nodes.length || !map.width) return;
  const xs = state.nodes.map((node) => node.hx);
  const ys = state.nodes.map((node) => node.hy);
  const [minX, maxX, minY, maxY] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
  // снизу оставляем место под легенду, чтобы она не закрывала узлы
  const side = 60;
  const top = 40;
  const bottom = $('legend').offsetHeight + 60; // легенда плюс подпись под нижним узлом
  const scale = Math.min((map.width - side * 2) / Math.max(maxX - minX, 1), (map.height - top - bottom) / Math.max(maxY - minY, 1), 2.2);
  state.view.scale = Math.max(scale, 0.15);
  state.view.x = map.width / 2 - ((minX + maxX) / 2) * state.view.scale;
  state.view.y = top + (map.height - top - bottom) / 2 - ((minY + maxY) / 2) * state.view.scale;
}

function zoomAt(sx, sy, factor) {
  const view = state.view;
  const scale = clamp(view.scale * factor, 0.1, 8);
  view.x = sx - ((sx - view.x) * scale) / view.scale;
  view.y = sy - ((sy - view.y) * scale) / view.scale;
  view.scale = scale;
}

const toScreen = (node) => ({ x: node.x * state.view.scale + state.view.x, y: node.y * state.view.scale + state.view.y });

function drawMap(now) {
  const ctx = map.ctx;
  const k = clamp(Math.sqrt(state.view.scale), 0.65, 1.5);
  ctx.fillStyle = GROUND;
  ctx.fillRect(0, 0, map.width, map.height);

  const inFlight = framesInFlight(state.time);
  for (const frame of inFlight) {
    const link = state.links[frame.link];
    link.activity = 1;
    link.color = frame.color;
  }
  for (const link of state.links) {
    drawLink(ctx, link, k);
  }

  state.hits = [];
  const flow = state.selected?.flow ?? null;
  ctx.globalCompositeOperation = 'lighter';
  const detailed = inFlight.length <= DETAILED_PACKETS;
  const glow = clamp(40 / Math.max(inFlight.length, 1), 0.35, 1); // при плотном трафике ореолы не сливаются в белое
  for (const frame of inFlight) {
    drawPacket(ctx, frame, k, flow !== null && frame.flow === flow, detailed, glow);
  }
  ctx.globalCompositeOperation = 'source-over';

  drawEffects(ctx, now, k);
  for (const node of state.nodes) {
    drawNode(ctx, node, k);
  }
  const placed = [];
  const labelled = inFlight.filter((frame) => frame === state.selected || (flow !== null && frame.flow === flow));
  labelled.sort((a, b) => (b === state.selected) - (a === state.selected));
  for (const frame of labelled.slice(0, MAX_LABELS)) {
    drawPacketLabel(ctx, frame, k, placed);
  }
}

function drawLink(ctx, link, k) {
  const a = toScreen(link.na);
  const b = toScreen(link.nb);
  if (linkDown(link, state.time)) {
    // канал отключён: пунктир цветом потерь
    ctx.lineCap = 'butt';
    ctx.setLineDash([5 * k, 5 * k]);
    ctx.strokeStyle = rgba(LOST, 0.6);
    ctx.lineWidth = 1.6 * k;
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
    ctx.setLineDash([]);
    return;
  }
  const highlighted = (state.selectedNode && (link.na === state.selectedNode || link.nb === state.selectedNode))
    || (state.selected && state.selected.link === link.index);
  const medium = MEDIA[link.medium] ?? MEDIA.copper;
  ctx.lineCap = 'round';
  ctx.beginPath();
  ctx.moveTo(a.x, a.y);
  ctx.lineTo(b.x, b.y);
  if (link.medium === 'fiber') {
    ctx.strokeStyle = rgba(medium.color, highlighted ? 0.28 : 0.12);
    ctx.lineWidth = 5 * k;
    ctx.stroke();
    ctx.strokeStyle = rgba(medium.color, highlighted ? 1 : 0.7);
    ctx.lineWidth = 1.3 * k;
  } else if (link.medium === 'wireless') {
    // радио: точечный пунктир — общий эфир, а не провод
    ctx.setLineDash([0.1, 5 * k]);
    ctx.strokeStyle = rgba(medium.color, highlighted ? 1 : 0.75);
    ctx.lineWidth = 2.6 * k;
  } else {
    ctx.strokeStyle = rgba(medium.color, highlighted ? 1 : 0.62);
    ctx.lineWidth = 2.8 * k;
  }
  ctx.stroke();
  ctx.setLineDash([]);
  if (link.activity > 0.02) {
    ctx.globalCompositeOperation = 'lighter';
    ctx.strokeStyle = rgba(link.color, 0.28 * link.activity);
    ctx.lineWidth = 8 * k;
    ctx.stroke();
    ctx.strokeStyle = rgba(link.color, 0.75 * link.activity);
    ctx.lineWidth = 1.4 * k;
    ctx.stroke();
    ctx.globalCompositeOperation = 'source-over';
  }
}

function packetPosition(frame) {
  const from = toScreen(state.nodeByName.get(frame.from));
  const to = toScreen(state.nodeByName.get(frame.to));
  const span = frame.arrival - frame.departure;
  const p = span > 0 ? clamp((state.time - frame.departure) / span, 0, 1) : 1;
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const length = Math.hypot(dx, dy) || 1;
  return { x: from.x + dx * p, y: from.y + dy * p, ux: dx / length, uy: dy / length, travelled: length * p };
}

function drawPacket(ctx, frame, k, inFlow, detailed, glow) {
  const { x, y, ux, uy, travelled } = packetPosition(frame);
  const radius = (2.1 + Math.log2(frame.length / 60 + 1) * 1.25) * k * (inFlow ? 1.25 : 1);
  state.hits.push({ x, y, radius: radius + 5, frame });
  if (!detailed && !inFlow && frame !== state.selected && !frame.lost) {
    ctx.fillStyle = rgba(frame.color, 0.85);
    ctx.beginPath();
    ctx.arc(x, y, radius, 0, Math.PI * 2);
    ctx.fill();
    return;
  }
  const tail = Math.min(30 * k, travelled);
  if (tail > 1) {
    const gradient = ctx.createLinearGradient(x - ux * tail, y - uy * tail, x, y);
    gradient.addColorStop(0, rgba(frame.color, 0));
    gradient.addColorStop(1, rgba(frame.color, 0.7));
    ctx.strokeStyle = gradient;
    ctx.lineWidth = radius * 1.2;
    ctx.beginPath();
    ctx.moveTo(x - ux * tail, y - uy * tail);
    ctx.lineTo(x, y);
    ctx.stroke();
  }
  const halo = ctx.createRadialGradient(x, y, 0, x, y, radius * 3.4);
  halo.addColorStop(0, rgba(frame.color, 0.55 * glow));
  halo.addColorStop(1, rgba(frame.color, 0));
  ctx.fillStyle = halo;
  ctx.beginPath();
  ctx.arc(x, y, radius * 3.4, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = frame.color;
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = 'rgba(255,255,255,0.75)';
  ctx.beginPath();
  ctx.arc(x, y, radius * 0.45, 0, Math.PI * 2);
  ctx.fill();

  ctx.globalCompositeOperation = 'source-over';
  if (frame.lost) {
    ctx.strokeStyle = LOST;
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    ctx.arc(x, y, radius + 3, 0, Math.PI * 2);
    ctx.stroke();
  }
  if (frame === state.selected) {
    ctx.strokeStyle = INK;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.arc(x, y, radius + 6, 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.globalCompositeOperation = 'lighter';
}

/** Подпись кадра выбранного разговора; подписи не перекрывают друг друга и не выходят за схему. */
function drawPacketLabel(ctx, frame, k, placed) {
  const { x, y } = packetPosition(frame);
  const text = shortText(frame);
  ctx.font = `${Math.round(10.5 * k + 1)}px Hack, "Noto Sans Mono", monospace`;
  const width = ctx.measureText(text).width + 8;
  const height = 16 * k;
  const right = x + 10 * k;
  const left = right + width > map.width - 4 ? x - 10 * k - width : right; // у правого края — слева от кадра
  const box = { x: Math.max(4, left), y: y - 12 * k - 11 * k, width, height };
  const overlaps = (other) => box.x < other.x + other.width && other.x < box.x + box.width
    && box.y < other.y + other.height && other.y < box.y + box.height;
  for (let tries = 0; tries < 8 && placed.some(overlaps); tries++) {
    box.y += height + 2;
  }
  placed.push(box);
  const lx = box.x + 4;
  const ly = box.y + 11 * k;
  ctx.fillStyle = 'rgba(22, 32, 45, 0.88)';
  ctx.fillRect(box.x, box.y, width, height);
  ctx.fillStyle = frame.lost ? LOST : frame.color;
  ctx.textAlign = 'left';
  ctx.textBaseline = 'alphabetic';
  ctx.fillText(text, lx, ly);
}

function drawEffects(ctx, now, k) {
  state.effects = state.effects.filter((effect) => now - effect.born < PULSE_SECONDS * 1000);
  for (const effect of state.effects) {
    const age = (now - effect.born) / 1000 / PULSE_SECONDS;
    const frame = effect.frame;
    const node = toScreen(state.nodeByName.get(frame.to));
    if (frame.lost) {
      // искажённый кадр отброшен у входа получателя, отброшенный очередью — у выхода отправителя:
      // красная вспышка и осколки
      const from = toScreen(state.nodeByName.get(frame.from));
      const [near, far] = frame.dropped !== null ? [from, node] : [node, from];
      const length = Math.hypot(near.x - far.x, near.y - far.y) || 1;
      const back = Math.min(18 * k, length / 2);
      const x = near.x - ((near.x - far.x) / length) * back;
      const y = near.y - ((near.y - far.y) / length) * back;
      ctx.strokeStyle = rgba(LOST, 1 - age);
      ctx.lineWidth = 1.8;
      for (let i = 0; i < 6; i++) {
        const angle = (i / 6) * Math.PI * 2 + 0.4;
        const inner = (3 + age * 6) * k;
        const outer = (6 + age * 14) * k;
        ctx.beginPath();
        ctx.moveTo(x + Math.cos(angle) * inner, y + Math.sin(angle) * inner);
        ctx.lineTo(x + Math.cos(angle) * outer, y + Math.sin(angle) * outer);
        ctx.stroke();
      }
    } else {
      ctx.strokeStyle = rgba(frame.color, 0.7 * (1 - age));
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(node.x, node.y, (10 + 14 * age) * k, 0, Math.PI * 2);
      ctx.stroke();
    }
  }
}

function drawNode(ctx, node, k) {
  const down = isDown(node, state.time);
  ctx.globalAlpha = down ? 0.35 : 1; // выключенный узел — бледный
  drawNodeShape(ctx, node, k);
  ctx.globalAlpha = 1;
}

function drawNodeShape(ctx, node, k) {
  const { x, y } = toScreen(node);
  const active = node === state.selectedNode || node === state.hoverNode;
  ctx.fillStyle = PANEL;
  ctx.strokeStyle = active ? '#ffffff' : INK;
  ctx.lineWidth = active ? 2 : 1.3;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  if (node.type === 'router') {
    // маршрутизатор: круг со стрелками в четыре стороны
    const r = 12 * k;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    ctx.lineWidth = 1.2;
    arrow(ctx, x - 6 * k, y, x - 1.5 * k, y, 2.4 * k);
    arrow(ctx, x + 6 * k, y, x + 1.5 * k, y, 2.4 * k);
    arrow(ctx, x, y - 1.5 * k, x, y - 7 * k, 2.4 * k);
    arrow(ctx, x, y + 1.5 * k, x, y + 7 * k, 2.4 * k);
  } else if (node.type === 'switch') {
    // коммутатор: прямоугольник со встречными стрелками
    const w = 30 * k;
    const h = 16 * k;
    roundRect(ctx, x - w / 2, y - h / 2, w, h, 3 * k);
    ctx.fill();
    ctx.stroke();
    ctx.lineWidth = 1.2;
    arrow(ctx, x - 9 * k, y - 3 * k, x + 9 * k, y - 3 * k, 2.4 * k);
    arrow(ctx, x + 9 * k, y + 3 * k, x - 9 * k, y + 3 * k, 2.4 * k);
  } else if (node.services.length) {
    // сервер: стойка из юнитов
    const w = 15 * k;
    const h = 21 * k;
    roundRect(ctx, x - w / 2, y - h / 2, w, h, 2 * k);
    ctx.fill();
    ctx.stroke();
    ctx.lineWidth = 1;
    for (const offset of [-3.5, 3.5]) {
      ctx.beginPath();
      ctx.moveTo(x - w / 2 + 3 * k, y + offset * k);
      ctx.lineTo(x + w / 2 - 3 * k, y + offset * k);
      ctx.stroke();
    }
  } else {
    // рабочая станция: монитор на подставке
    const w = 19 * k;
    const h = 13 * k;
    roundRect(ctx, x - w / 2, y - h / 2 - 2 * k, w, h, 2 * k);
    ctx.fill();
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(x - 5 * k, y + h / 2 + 2.5 * k);
    ctx.lineTo(x + 5 * k, y + h / 2 + 2.5 * k);
    ctx.stroke();
  }
  if (node.type === 'host' && state.view.scale < 0.55 && !active) {
    return; // при сильном отдалении подписи хостов только мешают
  }
  ctx.font = `${active ? 700 : 400} ${Math.round(11 * k + 1)}px "DejaVu Sans Condensed", "Roboto Condensed", sans-serif`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  ctx.lineWidth = 4;
  ctx.strokeStyle = GROUND; // обводка цветом фона: подпись читается поверх каналов
  ctx.strokeText(node.name, x, y + 14 * k);
  ctx.fillStyle = active ? INK : MUTED;
  ctx.fillText(node.name, x, y + 14 * k);
}

function arrow(ctx, x1, y1, x2, y2, head) {
  const angle = Math.atan2(y2 - y1, x2 - x1);
  ctx.beginPath();
  ctx.moveTo(x1, y1);
  ctx.lineTo(x2, y2);
  ctx.moveTo(x2 - head * Math.cos(angle - 0.6), y2 - head * Math.sin(angle - 0.6));
  ctx.lineTo(x2, y2);
  ctx.lineTo(x2 - head * Math.cos(angle + 0.6), y2 - head * Math.sin(angle + 0.6));
  ctx.stroke();
}

function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
}

function nodeAt(x, y) {
  const k = clamp(Math.sqrt(state.view.scale), 0.65, 1.5);
  let best = null;
  let bestDistance = 17 * k;
  for (const node of state.nodes) {
    const p = toScreen(node);
    const distance = Math.hypot(p.x - x, p.y - y);
    if (distance < bestDistance) {
      best = node;
      bestDistance = distance;
    }
  }
  return best;
}

function packetAt(x, y) {
  let best = null;
  let bestDistance = Infinity;
  for (const hit of state.hits) {
    const distance = Math.hypot(hit.x - x, hit.y - y);
    if (distance < hit.radius && distance < bestDistance) {
      best = hit.frame;
      bestDistance = distance;
    }
  }
  return best;
}

function linkAt(x, y) {
  for (const link of state.links) {
    const a = toScreen(link.na);
    const b = toScreen(link.nb);
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const t = clamp(((x - a.x) * dx + (y - a.y) * dy) / (dx * dx + dy * dy || 1), 0, 1);
    if (Math.hypot(a.x + dx * t - x, a.y + dy * t - y) < 5) {
      return link;
    }
  }
  return null;
}

// --- шкала времени ----------------------------------------------------------------

const TIMELINE_PAD = 8;
const AXIS_HEIGHT = 14;
const timeToX = (time) => TIMELINE_PAD + (state.duration ? time / state.duration : 0) * (timeline.width - TIMELINE_PAD * 2);
const xToTime = (x) => clamp((x - TIMELINE_PAD) / Math.max(timeline.width - TIMELINE_PAD * 2, 1), 0, 1) * state.duration;

function buildHistogram() {
  if (!timeline.width) return;
  const dpr = window.devicePixelRatio || 1;
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(timeline.width * dpr);
  canvas.height = Math.round(timeline.height * dpr);
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  const plotWidth = timeline.width - TIMELINE_PAD * 2;
  const plotHeight = timeline.height - AXIS_HEIGHT - 6;
  const bins = Math.max(1, Math.floor(plotWidth / 3));
  const counts = Array.from({ length: bins }, () => new Map());
  const lost = new Uint8Array(bins);
  let max = 1;
  for (const position of state.visible) {
    const frame = state.frames[position];
    const bin = Math.min(bins - 1, Math.floor((frame.arrival / (state.duration || 1)) * bins));
    counts[bin].set(frame.protocol, (counts[bin].get(frame.protocol) ?? 0) + 1);
    if (frame.lost) lost[bin] = 1;
  }
  for (const bin of counts) {
    let total = 0;
    for (const value of bin.values()) total += value;
    max = Math.max(max, total);
  }
  const binWidth = plotWidth / bins;
  counts.forEach((bin, i) => {
    let total = 0;
    for (const value of bin.values()) total += value;
    if (!total) return;
    const height = Math.max(2, (Math.log1p(total) / Math.log1p(max)) * (plotHeight - 4));
    let y = plotHeight + 2;
    for (const protocol of PROTOCOL_ORDER) {
      const count = bin.get(protocol);
      if (!count) continue;
      const part = (height * count) / total;
      ctx.fillStyle = rgba(COLORS[protocol], 0.85);
      ctx.fillRect(TIMELINE_PAD + i * binWidth, y - part, Math.max(1, binWidth - 1), part);
      y -= part;
    }
    if (lost[i]) {
      ctx.fillStyle = LOST;
      ctx.fillRect(TIMELINE_PAD + i * binWidth, 0, Math.max(1.5, binWidth - 1), 3);
    }
  });
  // события сценария: отказы, включения и изменения каналов
  ctx.strokeStyle = rgba(COLORS.ARP, 0.9);
  ctx.lineWidth = 1;
  ctx.setLineDash([2, 2]);
  for (const event of state.events) {
    const x = Math.round(timeToX(event.at)) + 0.5;
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, plotHeight + 2);
    ctx.stroke();
  }
  ctx.setLineDash([]);

  ctx.fillStyle = MUTED;
  ctx.strokeStyle = 'rgba(142, 157, 178, 0.4)';
  ctx.font = '10px "DejaVu Sans Condensed", sans-serif';
  ctx.textBaseline = 'bottom';
  ctx.textAlign = 'center';
  const stepSize = niceStep(state.duration / Math.max(1, plotWidth / 80));
  for (let t = 0; t <= state.duration + 1e-9 && stepSize > 0; t += stepSize) {
    const x = timeToX(t);
    ctx.beginPath();
    ctx.moveTo(x, plotHeight + 3);
    ctx.lineTo(x, plotHeight + 6);
    ctx.stroke();
    ctx.fillText(`${formatAxis(t, stepSize)} с`, x, timeline.height);
  }
  timeline.histogram = canvas;
}

function drawTimeline() {
  const ctx = timeline.ctx;
  ctx.clearRect(0, 0, timeline.width, timeline.height);
  if (timeline.histogram) {
    ctx.drawImage(timeline.histogram, 0, 0, timeline.width, timeline.height);
  }
  if (state.selected) {
    const x = timeToX(state.selected.arrival);
    ctx.strokeStyle = rgba(INK, 0.5);
    ctx.setLineDash([2, 3]);
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, timeline.height - AXIS_HEIGHT);
    ctx.stroke();
    ctx.setLineDash([]);
  }
  const x = timeToX(state.time);
  ctx.strokeStyle = INK;
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(x, 4);
  ctx.lineTo(x, timeline.height - AXIS_HEIGHT);
  ctx.stroke();
  ctx.fillStyle = INK;
  ctx.beginPath();
  ctx.moveTo(x - 4, 0);
  ctx.lineTo(x + 4, 0);
  ctx.lineTo(x, 5);
  ctx.fill();
  timeline.canvas.setAttribute('aria-valuemax', state.duration.toFixed(3));
  timeline.canvas.setAttribute('aria-valuenow', state.time.toFixed(3));
  timeline.canvas.setAttribute('aria-valuetext', `${state.time.toFixed(3)} с из ${state.duration.toFixed(3)} с`);
}

function updateClock() {
  $('clock').textContent = `${state.time.toFixed(3)} с`;
}

// --- список кадров ----------------------------------------------------------------

const list = $('list');
const listRows = $('list-rows');
let programmaticScroll = false;

/** Позиция в списке последнего доставленного к текущему моменту кадра. */
function updateCurrent() {
  const visible = state.visible;
  let lo = 0;
  let hi = visible.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (state.frames[visible[mid]].arrival <= state.time) lo = mid + 1; else hi = mid;
  }
  const pos = lo - 1;
  if (pos === state.currentPos) return;
  state.currentPos = pos;
  if (state.playing && performance.now() - state.lastUserScroll > 1500) {
    scrollListTo(pos);
  }
  renderList();
}

function scrollListTo(pos) {
  const top = pos * ROW_HEIGHT;
  if (top < list.scrollTop || top > list.scrollTop + list.clientHeight - ROW_HEIGHT * 2) {
    programmaticScroll = true;
    list.scrollTop = Math.max(0, top - list.clientHeight / 2);
  }
}

function renderList() {
  const visible = state.visible;
  $('list-spacer').style.height = `${visible.length * ROW_HEIGHT}px`;
  const first = Math.max(0, Math.floor(list.scrollTop / ROW_HEIGHT) - 6);
  const last = Math.min(visible.length, Math.ceil((list.scrollTop + list.clientHeight) / ROW_HEIGHT) + 6);
  let html = '';
  for (let pos = first; pos < last; pos++) {
    const frame = state.frames[visible[pos]];
    const classes = ['row'];
    if (pos < state.currentPos) classes.push('past');
    if (pos === state.currentPos) classes.push('current');
    if (frame === state.selected) classes.push('selected');
    if (frame.lost) classes.push('lost');
    html += `<div class="${classes.join(' ')}" role="option" aria-selected="${frame === state.selected}" data-pos="${pos}"`
      + ` style="top:${pos * ROW_HEIGHT}px;--c:${frame.color}">`
      + `<span class="time">${frame.arrival.toFixed(6)}</span>`
      + `<span class="dir">${escapeHtml(`${frame.from} → ${frame.to}`)}</span>`
      + `<span class="proto">${frame.protocol}</span>`
      + `<span class="text">${escapeHtml(frame.text)}</span></div>`;
  }
  listRows.innerHTML = html;
}

// --- подробности -----------------------------------------------------------------

function selectFrame(frame, { seek: seekTo = false } = {}) {
  state.selected = frame;
  state.selectedNode = null;
  if (seekTo) {
    setPlaying(false);
    seek((frame.departure + frame.arrival) / 2);
  }
  const pos = state.visible.indexOf(frame.position);
  if (pos >= 0) scrollListTo(pos);
  renderList();
  renderFrameDetails(frame);
}

function clearSelection() {
  state.selected = null;
  state.selectedNode = null;
  charts.list = [];
  renderList();
  renderIntro();
}

/** Панель подробностей без выбора: объяснение сценария и подсказка, как выбрать кадр или узел. */
function renderIntro() {
  $('details').innerHTML = `${state.about ? aboutHtml(state.about) : ''}<p class="hint">Выберите кадр в списке или на схеме. Щелчок по узлу покажет его адреса и маршруты.</p>`;
  $('details').scrollTop = 0;
}

/** Объяснение сценария: что происходит и на что смотреть; время подсказки — кнопка перехода к этому моменту. */
function aboutHtml(about) {
  const watch = about.watch.map(({ at, text, filter }) => `<li>${at === null
    ? '<span class="at">•</span>'
    : `<button class="at" type="button" data-at="${at}" title="Перейти к этому моменту">${Number(at.toFixed(3))} с</button>`
  }<span>${escapeHtml(text)}${filter
    ? `<br><span class="muted">Wireshark:</span> <code class="filter" title="Фильтр отображения Wireshark">${escapeHtml(filter)}</code>`
    : ''}</span></li>`).join('');
  return `<article class="about">
    <h2>${escapeHtml(about.title)}</h2>
    ${about.text.map((paragraph) => `<p>${escapeHtml(paragraph)}</p>`).join('')}
    ${watch ? `<h3>На что смотреть</h3><ul class="watch">${watch}</ul>` : ''}
  </article>`;
}

function selectNode(node) {
  state.selectedNode = node;
  state.selected = null;
  charts.list = [];
  renderList();
  renderNodeDetails(node);
}

function renderFrameDetails(frame) {
  const link = state.links[frame.link];
  const flippedByte = frame.corruptedBit === null ? -1 : frame.corruptedBit >> 3;
  let lostNote = '';
  if (frame.dropped !== null) {
    lostNote = `<p class="lost-note">Кадр отброшен очередью передатчика ${escapeHtml(frame.from)} (${escapeHtml(frame.dropped)}) и в линию не ушёл.</p>`;
  } else if (frame.collision) {
    lostNote = `<p class="lost-note">Кадр разрушен столкновением в общей среде: передачи нескольких станций наложились.</p>`;
  } else if (frame.corruptedBit !== null) {
    lostNote = `<p class="lost-note">Кадр искажён помехами: инвертирован бит ${frame.corruptedBit} `
      + `(байт ${flippedByte}, выделен ниже). Получатель ${escapeHtml(frame.to)} отбросил его: не сошлась контрольная сумма FCS.</p>`;
  }
  const queued = frame.queued > 0
    ? `<dt>Очередь</dt><dd>ожидание ${formatMs(frame.queued)}, впереди кадров: ${frame.ahead.toLocaleString('ru-RU')}</dd>` : '';
  const transfer = frame.dropped !== null
    ? `<dt>Отброшен</dt><dd>${frame.arrival.toFixed(6)} с</dd>`
    : `<dt>Передача</dt><dd>${frame.departure.toFixed(6)} – ${frame.arrival.toFixed(6)} с, в пути ${formatMs(frame.arrival - frame.departure)}</dd>`;
  const flow = frame.flow === null ? '' : `<dt>Разговор</dt><dd class="data">${escapeHtml(frame.flow)}`
    + `<button type="button" data-action="focus-flow">Только этот разговор</button></dd>`;

  $('details').innerHTML = `
    <h2 style="--c:${frame.color}"><span class="swatch"></span>${frame.protocol} <span class="muted">${escapeHtml(`${frame.from} → ${frame.to}`)}</span></h2>
    <p class="summary">${escapeHtml(frame.text)}</p>
    ${lostNote}
    <dl>
      <dt>Кадр в дампе</dt><dd>№${(frame.index + 1).toLocaleString('ru-RU')}</dd>
      <dt>Канал</dt><dd>${escapeHtml(link.description)}</dd>
      ${transfer}
      ${queued}
      <dt>Размер</dt><dd>${frame.length} байт</dd>
      <dt>MAC</dt><dd class="data" id="frame-mac">…</dd>
      ${flow}
    </dl>
    <div class="charts" id="charts"></div>
    <pre class="hex" id="frame-hex" aria-label="Байты кадра">Загрузка байтов…</pre>`;
  $('details').querySelector('[data-action="focus-flow"]')?.addEventListener('click', () => {
    setFocus({ kind: 'flow', value: frame.flow, label: `Разговор ${frame.flow}` });
  });
  renderCharts(frame);
  loadFrameBytes(frame, flippedByte);
}

/** Байты кадра запрашиваются по смещению в дампе только для выбранного кадра. */
async function loadFrameBytes(frame, flippedByte) {
  let bytes;
  try {
    const response = await fetch(apiUrl('/api/frame', { offset: frame.offset, length: frame.length, version: state.version }), { cache: 'no-store' });
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.error ?? `сервер ответил кодом ${response.status}`);
    }
    bytes = new Uint8Array(await response.arrayBuffer());
  } catch (error) {
    if (state.selected === frame) $('frame-hex').textContent = `Байты недоступны: ${error.message}`;
    return;
  }
  if (state.selected !== frame) return; // пока шёл запрос, выбрали другой кадр
  const original = Uint8Array.from(bytes);
  if (flippedByte >= 0) original[flippedByte] ^= 1 << (frame.corruptedBit & 7);
  const mac = (offset) => [...original.subarray(offset, offset + 6)].map((b) => b.toString(16).padStart(2, '0')).join(':');
  const link = state.links[frame.link];
  if (link.medium === 'gre' || link.medium === 'ipsec') {
    // в туннеле — голый пакет IP (linktype 101), канального заголовка нет
    $('frame-mac').textContent = 'нет: в туннеле пакет IP без канального заголовка';
  } else if (link.medium !== 'wireless') {
    $('frame-mac').textContent = `${mac(6)} → ${mac(0)}`;
  } else {
    // 802.11: адрес передатчика (у ACK его нет) и адрес получателя
    $('frame-mac').textContent = original.length >= 16 ? `${mac(10)} → ${mac(4)}` : `→ ${mac(4)}`;
  }
  $('frame-hex').innerHTML = hexDump(bytes, flippedByte);
}

// --- графики разговора ---------------------------------------------------------------

// Цвета направлений проверены валидатором палитры на фоне панели: контраст и различимость при дальтонизме
const DIRECTION_COLORS = ['#2b9bbd', '#c87428'];
const CHART_HEIGHT = 96;
const CHART_PAD = { left: 46, right: 10, top: 8, bottom: 18 };
/** Меньше кадров — графики разговора не строятся (DNS-запрос, одиночный пинг). */
const MIN_FLOW_FRAMES = 6;
/** Очередь короче — график не строится: такая очередь на задержку почти не влияет. */
const QUEUE_MIN_PEAK = 5;
/** Подсказка показывает точку ряда, если она не дальше стольких пикселей от указателя. */
const CHART_SNAP_PX = 10;
const charts = { list: [], hover: null, drawnTime: null, width: 0 };

function framesOfLink(index) {
  if (!state.byLink) {
    state.byLink = state.links.map(() => []);
    for (const frame of state.frames) state.byLink[frame.link].push(frame);
  }
  return state.byLink[index];
}

/** «узел:порт» вместо «адрес:порт», если адрес принадлежит одному узлу. */
function endpointName(endpoint) {
  if (!state.addressOwners) {
    state.addressOwners = new Map();
    const own = (key, name) => {
      const owner = state.addressOwners.get(key);
      state.addressOwners.set(key, owner === undefined || owner === name ? name : null);
    };
    for (const node of state.nodes) {
      for (const port of node.ports) {
        for (const cidr of [port.address, ...port.address6]) {
          if (cidr) own(cidr.split('/')[0], node.name);
        }
        if (port.linkLocal) own(interfaceId(port.linkLocal), node.name);
      }
    }
  }
  const match = endpoint.match(/^\[?(.+?)\]?:(\d+)$/);
  if (!match) return endpoint;
  const address = match[1];
  const owner = state.addressOwners.get(address) ?? (address.includes(':') ? state.addressOwners.get(interfaceId(address)) : null);
  return owner ? `${owner}:${match[2]}` : endpoint;
}

/** Младшие 64 бита адреса IPv6 (идентификатор интерфейса, у SLAAC — из MAC) в полной записи. */
function interfaceId(address) {
  const [head, tail] = address.includes('::') ? address.split('::') : [address, null];
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return 'iid ' + groups.slice(4).map((group) => group.padStart(4, '0')).join(':');
}

/**
 * Ряды графиков для выбранного кадра. Разговор (TCP/UDP) смотрится на канале выбранного кадра:
 * скорость по направлениям, для TCP — RTT и данные в пути у отправляющей стороны канала;
 * очередь — всего канала за то же время.
 */
function chartSpecs(frame) {
  const link = state.links[frame.link];
  const linkFrames = framesOfLink(frame.link);
  const flowFrames = frame.direction === null ? [] : linkFrames.filter((f) => f.flow === frame.flow);
  const withFlow = flowFrames.length >= MIN_FLOW_FRAMES;
  const scope = withFlow ? flowFrames : linkFrames;
  let start = Infinity;
  let end = -Infinity;
  for (const f of scope) {
    start = Math.min(start, f.departure - f.queued);
    end = Math.max(end, f.arrival);
  }
  if (!(end > start)) {
    start -= 1e-3;
    end += 1e-3;
  }
  const specs = [];
  const notes = [];
  // цвет направления канала совпадает с цветом направления разговора, идущего по нему
  const sideColor = [DIRECTION_COLORS[0], DIRECTION_COLORS[1]];

  if (withFlow) {
    const [, a, b] = frame.flow.match(/^\S+ (.+) ⇄ (.+)$/) ?? [null, '?', '?'];
    const labels = [`${endpointName(a)} → ${endpointName(b)}`, `${endpointName(b)} → ${endpointName(a)}`];
    const sender = [null, null];
    for (const f of flowFrames) sender[f.direction] ??= f.from;
    sender.forEach((from, direction) => {
      if (from !== null) sideColor[from === link.a ? 0 : 1] = DIRECTION_COLORS[direction];
    });

    specs.push(throughputSpec(flowFrames, start, end, labels));
    if (flowFrames.some((f) => f.tcp)) {
      // направление без потока данных (только запрос или подтверждения) графиков RTT и данных в пути не даёт
      const sides = tcpAnalysis(flowFrames).map((side, d) => ({ ...side, d })).filter((side) => side.segments >= MIN_FLOW_FRAMES);
      const rtt = sides.map((side) => ({ label: labels[side.d], color: DIRECTION_COLORS[side.d], points: side.rtt })).filter((series) => series.points.length >= 2);
      const flight = sides.map((side) => ({ label: labels[side.d], color: DIRECTION_COLORS[side.d], points: side.flight.map(([t, v]) => [t, v / 1024]) }));
      if (rtt.length) {
        specs.push({ title: 'RTT, мс (каждая точка — замер по подтверждению)', series: rtt, dots: true, format: (v) => `${v.toFixed(3)} мс` });
      }
      if (flight.length) {
        specs.push({ title: 'Данные в пути (без подтверждения), КБ', series: flight, step: true, format: (v) => `${v.toFixed(1)} КБ` });
      }
      if (flight.length) {
        const from = sides.map((side) => sender[side.d]).join(' и ');
        notes.push(`RTT и данные в пути — глазами ${from}: от постановки сегмента в очередь канала до прихода подтверждения обратно.`);
      }
    }
  }

  const queue = queueSpec(link, linkFrames, start, end, sideColor);
  if (queue.peak >= QUEUE_MIN_PEAK || queue.markers) {
    specs.push(queue);
  } else {
    notes.push(queue.peak === 0 ? `Очередь канала ${link.name} за это время не копилась.`
      : `Очередь канала ${link.name} почти не копилась: не больше ${queue.peak} ${queue.peak === 1 ? 'кадра' : 'кадров'} одновременно.`);
  }
  return { title: withFlow ? `Разговор на канале ${link.name}` : `Канал ${link.name}`, specs, notes, start, end };
}

function throughputSpec(flowFrames, start, end, labels) {
  const bin = niceStep((end - start) / 60);
  const first = Math.floor(start / bin) * bin;
  const count = Math.max(1, Math.ceil((end - first) / bin));
  const bytes = [new Float64Array(count), new Float64Array(count)];
  const losses = [];
  for (const f of flowFrames) {
    if (f.lost) {
      losses.push(f.arrival);
    } else {
      bytes[f.direction][Math.min(count - 1, Math.floor((f.arrival - first) / bin))] += f.length;
    }
  }
  const peak = Math.max(...bytes.map((values) => Math.max(...values))) * 8 / bin;
  const [unit, scale] = peak >= 1e6 ? ['Мбит/с', 1e-6] : ['кбит/с', 1e-3];
  const series = bytes.map((values, d) => ({
    label: labels[d],
    color: DIRECTION_COLORS[d],
    points: Array.from(values, (v, i) => [first + (i + 0.5) * bin, v * 8 / bin * scale]),
  })).filter((s, d) => bytes[d].some((v) => v > 0));
  return {
    title: `Скорость, ${unit} (за ${formatInterval(bin)})`,
    series,
    format: (v) => `${v.toFixed(v >= 100 ? 0 : 2)} ${unit}`,
    markers: losses.length ? { label: 'кадр потерян', times: losses, at: 'bottom' } : null,
  };
}

/**
 * RTT по Карну (повторно отправленные сегменты не измеряются) и данные в пути по направлениям — так,
 * как их видит узел на передающей стороне канала: сегмент отправлен, когда узел поставил его
 * в очередь канала (ожидание в очереди входит в RTT), подтверждение — когда оно пришло к узлу.
 */
function tcpAnalysis(flowFrames) {
  const events = [];
  for (const f of flowFrames) {
    if (!f.tcp) continue;
    if (f.tcp.len > 0) events.push([f.departure - f.queued, f, true]);
    if (f.tcp.ack !== null && !f.lost) events.push([f.arrival, f, false]);
  }
  events.sort((x, y) => x[0] - y[0]);
  const sides = [0, 1].map(() => ({ highest: -Infinity, acked: null, outstanding: [], head: 0, segments: 0, rtt: [], flight: [] }));
  for (const [t, f, data] of events) {
    if (data) {
      const side = sides[f.direction];
      const segmentEnd = f.tcp.seq + f.tcp.len;
      side.segments++;
      if (segmentEnd <= side.highest) {
        for (let i = side.head; i < side.outstanding.length; i++) {
          const segment = side.outstanding[i];
          if (segment.start < segmentEnd && segment.end > f.tcp.seq) segment.ambiguous = true;
        }
      } else if (!f.lost) {
        side.outstanding.push({ start: f.tcp.seq, end: segmentEnd, sent: t, ambiguous: false });
      }
      side.highest = Math.max(side.highest, segmentEnd);
      if (side.acked !== null) side.flight.push([t, Math.max(0, side.highest - side.acked)]);
    } else {
      const side = sides[1 - f.direction];
      const ack = f.tcp.ack;
      side.acked = Math.max(side.acked ?? ack, ack);
      let sample = null;
      while (side.head < side.outstanding.length && side.outstanding[side.head].end <= ack) {
        const segment = side.outstanding[side.head++];
        sample = segment.ambiguous ? null : segment;
      }
      if (sample) side.rtt.push([t, (t - sample.sent) * 1000]);
      if (side.highest > -Infinity) side.flight.push([t, Math.max(0, side.highest - side.acked)]);
    }
  }
  return sides;
}

/**
 * Число кадров, ждущих передачи, по направлениям канала: +1 при постановке в очередь, −1 при начале передачи.
 * peak — наибольшая длина очереди за время графика.
 */
function queueSpec(link, linkFrames, start, end, sideColor) {
  const changes = [[], []];
  const drops = [];
  for (const f of linkFrames) {
    const enqueued = f.departure - f.queued;
    if (f.departure < start || enqueued > end) continue;
    if (f.dropped !== null) drops.push(f.arrival);
    if (f.dropped === null || f.queued > 0) {
      const side = f.from === link.a ? 0 : 1;
      changes[side].push([enqueued, 1], [f.departure, -1]);
    }
  }
  let peak = 0;
  const series = changes.map((list, side) => {
    list.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
    let length = 0;
    const points = [[Math.min(start, list[0]?.[0] ?? start), 0]];
    for (const [t, delta] of list) {
      length += delta;
      points.push([t, length]);
      peak = Math.max(peak, length);
    }
    points.push([end, length]);
    const [from, to] = side === 0 ? [link.a, link.b] : [link.b, link.a];
    return { label: `${from} → ${to}`, color: sideColor[side], points, used: list.length > 0 };
  }).filter((s) => s.used);
  return {
    peak,
    title: `Очередь передатчика, кадров`,
    series,
    step: true,
    format: (v) => `${v} кадр.`,
    markers: drops.length ? { label: 'отброшен очередью', times: drops, at: 'top' } : null,
  };
}

function renderCharts(frame) {
  const container = $('charts');
  const { title, specs, notes, start, end } = chartSpecs(frame);
  charts.hover = null;
  charts.list = [];
  if (!specs.length) {
    container.innerHTML = notes.map((note) => `<p class="chart-note">${escapeHtml(note)}</p>`).join('');
    return;
  }
  container.innerHTML = `<h3>${escapeHtml(title)}</h3>` + specs.map((spec, i) => {
    const keys = spec.series.map((s) => `<span class="key"><i style="--c:${s.color}"></i>${escapeHtml(s.label)}</span>`);
    if (spec.markers) keys.push(`<span class="key"><i class="cross"></i>${spec.markers.label}</span>`);
    return `<figure class="chart">
      <figcaption>${escapeHtml(spec.title)}</figcaption>
      <canvas data-chart="${i}" role="img" aria-label="${escapeHtml(chartSummary(spec))}"></canvas>
      <div class="chart-keys">${keys.join('')}</div>
    </figure>`;
  }).join('') + notes.map((note) => `<p class="chart-note">${escapeHtml(note)}</p>`).join('');
  charts.list = specs.map((spec, i) => {
    const canvas = container.querySelector(`[data-chart="${i}"]`);
    const chart = { ...spec, canvas, ctx: canvas.getContext('2d'), base: document.createElement('canvas'), start, end, top: 1 };
    canvas.addEventListener('pointermove', (event) => hoverChart(chart, event));
    canvas.addEventListener('pointerleave', () => {
      charts.hover = null;
      $('chart-tip').hidden = true;
      drawCharts();
    });
    canvas.addEventListener('click', (event) => {
      setPlaying(false);
      seek(chartTime(chart, event.offsetX));
    });
    return chart;
  });
  layoutCharts();
}

function chartSummary(spec) {
  return `${spec.title}: ` + spec.series.map((s) => {
    const peak = s.points.reduce((max, [, v]) => Math.max(max, v), 0);
    return `${s.label} — наибольшее ${spec.format(peak)}`;
  }).join('; ');
}

/** Неподвижная часть графиков (сетка, оси, ряды) рисуется заново только при смене ширины. */
function layoutCharts() {
  const dpr = window.devicePixelRatio || 1;
  for (const chart of charts.list) {
    const width = chart.canvas.clientWidth;
    charts.width = width;
    for (const canvas of [chart.canvas, chart.base]) {
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(CHART_HEIGHT * dpr);
    }
    chart.canvas.style.height = `${CHART_HEIGHT}px`;
    chart.width = width;
    drawChartBase(chart, dpr);
  }
  drawCharts();
}

const chartX = (chart, t) => CHART_PAD.left + (t - chart.start) / (chart.end - chart.start) * (chart.width - CHART_PAD.left - CHART_PAD.right);
const chartY = (chart, v) => CHART_HEIGHT - CHART_PAD.bottom - v / chart.top * (CHART_HEIGHT - CHART_PAD.top - CHART_PAD.bottom);
const chartTime = (chart, x) => chart.start + clamp((x - CHART_PAD.left) / Math.max(1, chart.width - CHART_PAD.left - CHART_PAD.right), 0, 1) * (chart.end - chart.start);

function drawChartBase(chart, dpr) {
  const ctx = chart.base.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, chart.width, CHART_HEIGHT);
  const left = CHART_PAD.left;
  const right = chart.width - CHART_PAD.right;
  const bottom = CHART_HEIGHT - CHART_PAD.bottom;
  const font = getComputedStyle(document.body).getPropertyValue('--ui');

  // ось значений: 0 и 2–3 «круглых» деления
  let peak = 0;
  for (const series of chart.series) {
    for (const [t, v] of series.points) if (t >= chart.start && t <= chart.end) peak = Math.max(peak, v);
  }
  const step = niceStep(peak / 3) || 1;
  chart.top = Math.max(step, Math.ceil(peak / step) * step);
  ctx.font = `10.5px ${font}`;
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'right';
  for (let v = 0; v <= chart.top + step / 2; v += step) {
    const y = Math.round(chartY(chart, v)) + 0.5;
    ctx.strokeStyle = v === 0 ? '#3a4b62' : '#2b3a4e';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(right, y);
    ctx.stroke();
    ctx.fillStyle = MUTED;
    ctx.fillText(formatAxis(v, step), left - 6, y);
  }
  // ось времени
  const span = chart.end - chart.start;
  const tStep = niceStep(span / Math.max(1, (right - left) / 90));
  ctx.textAlign = 'center';
  ctx.textBaseline = 'bottom';
  for (let t = Math.ceil(chart.start / tStep) * tStep; t <= chart.end; t += tStep) {
    const x = chartX(chart, t);
    if (x < left + 14 || x > right - 14) continue;
    ctx.fillText(`${formatAxis(t, tStep)} с`, x, CHART_HEIGHT);
  }

  ctx.save();
  ctx.beginPath();
  ctx.rect(left, CHART_PAD.top - 2, right - left, bottom - CHART_PAD.top + 3);
  ctx.clip();
  ctx.lineWidth = 2;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  for (const series of chart.series) {
    if (chart.dots) {
      // замеры — точками; совпадающие на экране рисуются один раз
      ctx.fillStyle = series.color;
      const drawn = new Set();
      for (const [t, v] of series.points) {
        const x = Math.round(chartX(chart, t));
        const y = Math.round(chartY(chart, v));
        const key = x * 4096 + y;
        if (drawn.has(key)) continue;
        drawn.add(key);
        ctx.beginPath();
        ctx.arc(x, y, 2, 0, Math.PI * 2);
        ctx.fill();
      }
      continue;
    }
    ctx.strokeStyle = series.color;
    ctx.beginPath();
    let previousY = null;
    for (const [x, y] of decimate(chart, series.points)) {
      if (previousY === null) ctx.moveTo(x, y);
      else if (chart.step) ctx.lineTo(x, previousY);
      ctx.lineTo(x, y);
      previousY = y;
    }
    ctx.stroke();
  }
  ctx.restore();

  if (chart.markers) {
    const y = chart.markers.at === 'top' ? CHART_PAD.top + 1 : bottom - 4;
    let lastX = -Infinity;
    for (const t of chart.markers.times) {
      const x = chartX(chart, t);
      if (x < left || x > right || x - lastX < 3) continue;
      lastX = x;
      cross(ctx, x, y, 3.5, PANEL, 4);
      cross(ctx, x, y, 3.5, LOST, 1.75);
    }
  }
}

function cross(ctx, x, y, r, color, width) {
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.lineCap = 'round';
  ctx.beginPath();
  ctx.moveTo(x - r, y - r);
  ctx.lineTo(x + r, y + r);
  ctx.moveTo(x + r, y - r);
  ctx.lineTo(x - r, y + r);
  ctx.stroke();
}

/**
 * Прореживание по пикселям (M4): из точек, попавших в один столбец, остаются первая, наименьшая,
 * наибольшая и последняя — форма линии не меняется, а точек не больше четырёх на столбец.
 */
function decimate(chart, points) {
  const result = [];
  let column = null;
  let group = [];
  const flush = () => {
    if (!group.length) return;
    let min = group[0];
    let max = group[0];
    for (const point of group) {
      if (point[1] < min[1]) min = point;
      if (point[1] > max[1]) max = point;
    }
    const kept = [...new Set([group[0], min, max, group[group.length - 1]])].sort((p, q) => p[0] - q[0]);
    for (const [t, v] of kept) result.push([chartX(chart, t), chartY(chart, v)]);
    group = [];
  };
  for (const point of points) {
    const x = Math.round(chartX(chart, point[0]));
    if (x !== column) {
      flush();
      column = x;
    }
    group.push(point);
  }
  flush();
  return result;
}

/** Подвижная часть: текущее время воспроизведения и перекрестие под указателем — общее для всех графиков. */
function drawCharts() {
  charts.drawnTime = state.time;
  if (!charts.list.length) return;
  if (charts.list[0].canvas.clientWidth !== charts.width) {
    layoutCharts();
    return;
  }
  const dpr = window.devicePixelRatio || 1;
  for (const chart of charts.list) {
    const ctx = chart.ctx;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, chart.canvas.width, chart.canvas.height);
    ctx.drawImage(chart.base, 0, 0);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const bottom = CHART_HEIGHT - CHART_PAD.bottom;
    if (state.time >= chart.start && state.time <= chart.end) {
      const x = Math.round(chartX(chart, state.time)) + 0.5;
      ctx.strokeStyle = rgba(INK, 0.55);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x, CHART_PAD.top - 2);
      ctx.lineTo(x, bottom);
      ctx.stroke();
    }
    if (charts.hover !== null) {
      const x = Math.round(chartX(chart, charts.hover)) + 0.5;
      ctx.strokeStyle = MUTED;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(x, CHART_PAD.top - 2);
      ctx.lineTo(x, bottom);
      ctx.stroke();
      ctx.setLineDash([]);
      for (const { series, point } of chartValues(chart, charts.hover)) {
        ctx.fillStyle = series.color;
        ctx.strokeStyle = PANEL;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(chartX(chart, point[0]), chartY(chart, point[1]), 4, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
    }
  }
}

/** Значения рядов в момент t: для ступенчатых — последнее изменение до t, для остальных — ближайшая точка рядом. */
function chartValues(chart, t) {
  const values = [];
  for (const series of chart.series) {
    const points = series.points;
    let lo = 0;
    let hi = points.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (points[mid][0] <= t) lo = mid + 1;
      else hi = mid;
    }
    if (chart.step) {
      if (lo > 0) values.push({ series, point: [t, points[lo - 1][1]] });
      continue;
    }
    const candidates = [points[lo - 1], points[lo]].filter(Boolean);
    const nearest = candidates.sort((p, q) => Math.abs(p[0] - t) - Math.abs(q[0] - t))[0];
    if (nearest && Math.abs(chartX(chart, nearest[0]) - chartX(chart, t)) <= CHART_SNAP_PX) {
      values.push({ series, point: nearest });
    }
  }
  return values;
}

function hoverChart(chart, event) {
  charts.hover = chartTime(chart, event.offsetX);
  drawCharts();
  const values = chartValues(chart, charts.hover);
  const tip = $('chart-tip');
  tip.innerHTML = `<div class="muted">${charts.hover.toFixed(6)} с</div>`
    + values.map(({ series, point }) => `<div><i class="key-dot" style="--c:${series.color}"></i>${escapeHtml(series.label)}: `
      + `<strong>${chart.format(point[1])}</strong></div>`).join('')
    + (values.length ? '' : '<div class="muted">нет данных рядом</div>');
  tip.hidden = false;
  // подсказка — слева от панели, над схемой: так она не закрывает соседние графики
  const box = tip.getBoundingClientRect();
  const panel = $('details').getBoundingClientRect();
  tip.style.left = `${Math.max(4, panel.left - box.width - 10)}px`;
  tip.style.top = `${clamp(event.clientY - box.height / 2, 4, window.innerHeight - box.height - 4)}px`;
}

function formatInterval(seconds) {
  if (seconds >= 1) return `${+seconds.toFixed(3)} с`;
  if (seconds >= 1e-3) return `${+(seconds * 1e3).toFixed(3)} мс`;
  return `${+(seconds * 1e6).toFixed(3)} мкс`;
}

function renderNodeDetails(node) {
  const role = node.services.length ? `${TYPE_NAMES[node.type]}, сервисы: ${node.services.join(', ')}` : TYPE_NAMES[node.type];
  const ports = node.ports.map((port) => `<tr><td>${port.name}</td>`
    + `<td>${[port.address ?? '—', ...port.address6].join('<br>')}</td><td>${escapeHtml(port.peer)}</td></tr>`).join('');
  const routes = node.routes.map((route) => `<tr><td>${route.destination}</td>`
    + `<td>${route.gateway ?? (route.port === null ? 'в никуда (Null0)' : 'напрямую')}</td><td>${route.port ?? '—'}</td>`
    + `<td>${ROUTE_SOURCES[route.source] ?? route.source}</td></tr>`).join('');
  const protocols = node.protocols.length
    ? `<p class="hint">${node.protocols.map(escapeHtml).join('<br>')}.${node.protocols.some((p) => /^(RIP|OSPF|BGP)/.test(p))
      ? ' Здесь маршруты на момент загрузки, остальные протоколы строят во время моделирования — изменения видны в журнале bin/netemu run.' : ''}</p>`
    : '';
  $('details').innerHTML = `
    <h2>${escapeHtml(node.name)} <span class="muted">${escapeHtml(role)}</span></h2>
    ${node.dns ? `<dl><dt>DNS-сервер</dt><dd class="data">${node.dns}</dd></dl>` : ''}
    <table><thead><tr><th>Порт</th><th>Адрес</th><th>Соединён с</th></tr></thead><tbody>${ports}</tbody></table>
    ${routes ? `<h3>Маршруты</h3><table><thead><tr><th>Сеть</th><th>Через</th><th>Порт</th><th>Источник</th></tr></thead><tbody>${routes}</tbody></table>` : ''}
    ${protocols}
    <button type="button" data-action="focus-node">Только кадры через ${escapeHtml(node.name)}</button>`;
  $('details').querySelector('[data-action="focus-node"]').addEventListener('click', () => {
    setFocus({ kind: 'node', value: node.name, label: `Узел ${node.name}` });
  });
}

function hexDump(bytes, highlight) {
  const lines = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const hex = [];
    let ascii = '';
    for (let i = offset; i < offset + 16; i++) {
      if (i >= bytes.length) {
        hex.push('  ');
        continue;
      }
      const value = bytes[i];
      const h = value.toString(16).padStart(2, '0');
      const c = value >= 32 && value < 127 ? escapeHtml(String.fromCharCode(value)) : '.';
      hex.push(i === highlight ? `<mark>${h}</mark>` : h);
      ascii += i === highlight ? `<mark>${c}</mark>` : c;
    }
    lines.push(`${offset.toString(16).padStart(4, '0')}  <span class="bytes">${hex.slice(0, 8).join(' ')}  ${hex.slice(8).join(' ')}</span>  ${ascii}`);
  }
  return lines.join('\n');
}

// --- подсказки -----------------------------------------------------------------

function showTooltip(x, y, html, color) {
  const tooltip = $('tooltip');
  tooltip.innerHTML = html;
  tooltip.style.setProperty('--c', color ?? MUTED);
  tooltip.hidden = false;
  const area = $('map-area').getBoundingClientRect();
  const box = tooltip.getBoundingClientRect();
  tooltip.style.left = `${Math.min(x + 14, area.width - box.width - 8)}px`;
  tooltip.style.top = `${y + 18 + box.height > area.height ? y - box.height - 12 : y + 18}px`;
}

function hideTooltip() {
  $('tooltip').hidden = true;
}

function updateHover(x, y) {
  const frame = packetAt(x, y);
  const node = frame ? null : nodeAt(x, y);
  state.hoverNode = node;
  if (frame) {
    showTooltip(x, y, `<div class="muted">${escapeHtml(`${frame.from} → ${frame.to}`)}</div><div class="data">${escapeHtml(frame.text)}</div>`, frame.color);
  } else if (node) {
    const addresses = node.ports.flatMap((port) => [port.address, ...port.address6]).filter(Boolean).join(', ');
    const events = state.events.filter((event) => event.node === node.name)
      .map((event) => `<div class="data">${event.at.toFixed(3)} с: ${escapeHtml(event.text)}</div>`).join('');
    showTooltip(x, y, `<div><strong>${escapeHtml(node.name)}</strong> <span class="muted">${TYPE_NAMES[node.type]}</span></div>`
      + (addresses ? `<div class="data">${addresses}</div>` : '') + events, INK);
  } else {
    const link = linkAt(x, y);
    if (link) {
      const events = state.events.filter((event) => event.link === link.index)
        .map((event) => `<div class="data">${event.at.toFixed(3)} с: ${escapeHtml(event.text)}</div>`).join('');
      showTooltip(x, y, `<div><strong>${escapeHtml(link.name)}</strong></div><div class="muted">${escapeHtml(link.description)}</div>${events}`, MEDIA[link.medium]?.color);
    } else {
      hideTooltip();
    }
  }
  map.canvas.style.cursor = frame || node ? 'pointer' : '';
}

// --- события -------------------------------------------------------------------

let drag = null;

map.canvas.addEventListener('pointerdown', (event) => {
  if (state.unfold) finishUnfold();
  const node = nodeAt(event.offsetX, event.offsetY);
  map.canvas.setPointerCapture(event.pointerId);
  drag = { node, x: event.offsetX, y: event.offsetY, viewX: state.view.x, viewY: state.view.y, moved: false };
});

map.canvas.addEventListener('pointermove', (event) => {
  if (!drag) {
    updateHover(event.offsetX, event.offsetY);
    return;
  }
  const dx = event.offsetX - drag.x;
  const dy = event.offsetY - drag.y;
  if (Math.hypot(dx, dy) > 3) drag.moved = true;
  if (!drag.moved) return;
  hideTooltip();
  map.canvas.style.cursor = '';
  map.canvas.classList.add('dragging');
  if (drag.node) {
    drag.node.x = drag.node.hx = (event.offsetX - state.view.x) / state.view.scale;
    drag.node.y = drag.node.hy = (event.offsetY - state.view.y) / state.view.scale;
  } else {
    state.view.x = drag.viewX + dx;
    state.view.y = drag.viewY + dy;
  }
});

map.canvas.addEventListener('pointerup', (event) => {
  if (drag && !drag.moved) {
    const frame = packetAt(event.offsetX, event.offsetY);
    if (frame) {
      setPlaying(false);
      selectFrame(frame);
    } else if (drag.node) {
      selectNode(drag.node);
    }
  }
  drag = null;
  map.canvas.classList.remove('dragging');
});

map.canvas.addEventListener('pointerleave', () => {
  state.hoverNode = null;
  hideTooltip();
});

map.canvas.addEventListener('wheel', (event) => {
  event.preventDefault();
  zoomAt(event.offsetX, event.offsetY, Math.exp(-event.deltaY * 0.0015));
}, { passive: false });

$('zoom-in').addEventListener('click', () => zoomAt(map.width / 2, map.height / 2, 1.3));
$('zoom-out').addEventListener('click', () => zoomAt(map.width / 2, map.height / 2, 1 / 1.3));
$('fit').addEventListener('click', fitView);

let scrubbing = false;
timeline.canvas.addEventListener('pointerdown', (event) => {
  scrubbing = true;
  timeline.canvas.setPointerCapture(event.pointerId);
  seek(xToTime(event.offsetX));
});
timeline.canvas.addEventListener('pointermove', (event) => {
  if (scrubbing) seek(xToTime(event.offsetX));
});
timeline.canvas.addEventListener('pointerup', () => { scrubbing = false; });

$('play').addEventListener('click', () => setPlaying(!state.playing));
$('about-show').addEventListener('click', clearSelection);
$('details').addEventListener('click', (event) => {
  const at = event.target.closest('button[data-at]')?.dataset.at;
  if (at !== undefined) seek(Number(at));
});
$('prev').addEventListener('click', () => step(-1));
$('next').addEventListener('click', () => step(1));
$('speed').addEventListener('input', (event) => setSlowdown(Number(event.target.value)));
$('focus-clear').addEventListener('click', () => setFocus(null));
$('search').addEventListener('input', (event) => {
  state.query = event.target.value;
  applyFilters();
});

list.addEventListener('scroll', () => {
  if (!programmaticScroll) state.lastUserScroll = performance.now();
  programmaticScroll = false;
  renderList();
});

listRows.addEventListener('click', (event) => {
  const row = event.target.closest('.row');
  if (row) selectFrame(state.frames[state.visible[Number(row.dataset.pos)]], { seek: true });
});

list.addEventListener('keydown', (event) => {
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    step(event.key === 'ArrowDown' ? 1 : -1);
  }
});

document.addEventListener('keydown', (event) => {
  if (event.target.closest('input, select')) {
    if (event.key === 'Escape') event.target.blur();
    return;
  }
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  switch (event.key) {
    case ' ':
      if (event.target.closest('button')) return; // пробел на кнопке нажимает её саму
      event.preventDefault();
      setPlaying(!state.playing);
      break;
    case 'ArrowRight':
      event.preventDefault();
      step(1);
      break;
    case 'ArrowLeft':
      event.preventDefault();
      step(-1);
      break;
    case '+':
    case '=':
      setSlowdown(slowdownStep() - 1); // быстрее — меньше замедление
      break;
    case '-':
      setSlowdown(slowdownStep() + 1);
      break;
    case 'f':
    case 'а': // та же клавиша в русской раскладке
      fitView();
      break;
    case 'Escape':
      clearSelection();
      break;
    default:
  }
});

new ResizeObserver(() => {
  const first = map.width === 0;
  resize();
  if (first) fitView();
  renderList();
}).observe($('map-area'));

// --- вспомогательные --------------------------------------------------------------

function showMessage(text) {
  const message = $('message');
  message.textContent = text;
  message.hidden = false;
}

function hideMessage() {
  $('message').hidden = true;
}

function shortText(frame) {
  const parts = frame.text.split('  ');
  return parts.length > 1 ? parts.slice(1).join('  ') : frame.text;
}

const rgbCache = new Map();
function rgba(hex, alpha) {
  let rgb = rgbCache.get(hex);
  if (!rgb) {
    const n = parseInt(hex.slice(1), 16);
    rgb = `${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`;
    rgbCache.set(hex, rgb);
  }
  return `rgba(${rgb},${alpha})`;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function formatMs(seconds) {
  return `${(seconds * 1000).toFixed(3)} мс`;
}

function formatBandwidth(bps) {
  return bps >= 1e9 ? `${bps / 1e9} Гбит/с` : `${bps / 1e6} Мбит/с`;
}

function niceStep(raw) {
  if (!(raw > 0)) return 0;
  const power = 10 ** Math.floor(Math.log10(raw));
  const unit = raw / power;
  return (unit <= 1 ? 1 : unit <= 2 ? 2 : unit <= 5 ? 5 : 10) * power;
}

function formatAxis(t, stepSize) {
  const decimals = Math.max(0, -Math.floor(Math.log10(stepSize)));
  return t.toFixed(decimals);
}

function hashString(text) {
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function seededRandom(seed) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

load();
