// 个人用 VLESS over WebSocket 代理，纯 Node 实现，不下载任何外部程序。
// 环境变量：
//   u        必填，你的 UUID，也可以写成 UUID
//   WS_PATH  默认 /
//   SUB_HOST 订阅里用的域名，默认取请求的 Host
//   优选相关沿用 CFnew 的变量名：yx、yxURL、epd、epi、egi、ipv4、ipv6、
//   ispMobile、ispUnicom、ispTelecom、dkby、yxby，说明见 preferred.js 和 README
// 订阅：https://<域名>/<UUID>/sub ，加 ?target=clash 或 ?target=singbox 换格式，默认 base64。
const http = require('http');
const net = require('net');
const dgram = require('dgram');

// console.log("server starting")

const { WebSocketServer, createWebSocketStream } = require('ws');

// 详细分步骤日志；不打印 UUID 和载荷内容，避免泄露凭据/流量。
const LOG = (step, ...args) => {
  console.log(`[${new Date().toISOString()}] [${step}]`, ...args);
}

const ERR = (step, ...args) => console.error(`[${new Date().toISOString()}] [${step}]`, ...args);
process.on('uncaughtException', (e) => {
  ERR('uncaughtException', e && (e.stack || e.message) || e);
  process.exit(1);
});
process.on('unhandledRejection', (e) => ERR('unhandledRejection', e && (e.stack || e.message) || e));
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    LOG('signal', sig);
    process.exit(0);
  });
}

// 和 CFnew 一样认 u，也认 UUID
const UUID = (process.env.u || process.env.U || process.env.UUID || '').trim().toLowerCase();
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(UUID)) {
  console.error('环境变量 u（或 UUID）缺失或格式不对');
  process.exit(1);
}
const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');
const PORT = Number(process.env.PORT || 3000);
const WS_PATH = process.env.WS_PATH || '/';
const EARLY_DATA = 2048;
LOG('startup:config', { port: PORT, wsPath: WS_PATH, earlyData: EARLY_DATA, uuidConfigured: true });


const { buildNodes } = require('./preferred');
LOG('startup:preferred-loaded');


// ---------- 订阅格式 ----------

function vlessLink(n, host) {
  const q = n.tls
    ? { encryption: 'none', security: 'tls', sni: host, fp: 'chrome', type: 'ws', host, path: `${WS_PATH}?ed=${EARLY_DATA}` }
    : { encryption: 'none', security: 'none', type: 'ws', host, path: `${WS_PATH}?ed=${EARLY_DATA}` };
  const server = net.isIPv6(n.server) ? `[${n.server}]` : n.server;
  return `vless://${UUID}@${server}:${n.port}?${new URLSearchParams(q)}#${encodeURIComponent(n.name)}`;
}

function clashConfig(nodes, host) {
  const j = JSON.stringify;
  const proxies = nodes.map((n) => `  - ${j({
    name: n.name, type: 'vless', server: n.server, port: n.port, uuid: UUID, udp: true,
    ...(n.tls ? { tls: true, servername: host, 'client-fingerprint': 'chrome' } : { tls: false }), network: 'ws',
    'ws-opts': { path: WS_PATH, headers: { Host: host }, 'max-early-data': EARLY_DATA, 'early-data-header-name': 'Sec-WebSocket-Protocol' },
  })}`).join('\n');
  const names = nodes.map((n) => j(n.name)).join(', ');
  return `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: ['https://223.5.5.5/dns-query', 'https://doh.pub/dns-query']
proxies:
${proxies}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [自动选择, ${names}]}
  - {name: 自动选择, type: url-test, url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50, proxies: [${names}]}
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
`;
}

function singboxConfig(nodes, host) {
  const outbounds = nodes.map((n) => ({
    type: 'vless', tag: n.name, server: n.server, server_port: n.port, uuid: UUID,
    ...(n.tls ? { tls: { enabled: true, server_name: host, utls: { enabled: true, fingerprint: 'chrome' } } } : {}),
    transport: { type: 'ws', path: WS_PATH, headers: { Host: host }, max_early_data: EARLY_DATA, early_data_header_name: 'Sec-WebSocket-Protocol' },
  }));
  const tags = nodes.map((n) => n.name);
  const rs = (tag, repo) => ({ tag, type: 'remote', format: 'binary', url: `https://raw.githubusercontent.com/SagerNet/${repo}/rule-set/${tag}.srs`, download_detour: '节点选择' });
  return JSON.stringify({
    log: { level: 'warn' },
    dns: {
      servers: [
        { type: 'https', tag: 'remote', server: '1.1.1.1', detour: '节点选择' },
        { type: 'https', tag: 'local', server: '223.5.5.5' },
      ],
      rules: [{ rule_set: 'geosite-cn', server: 'local' }],
      final: 'remote',
      strategy: 'ipv4_only',
    },
    inbounds: [
      { type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'], auto_route: true, strict_route: true },
      { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 },
    ],
    outbounds: [
      { type: 'selector', tag: '节点选择', outbounds: ['自动选择', ...tags] },
      { type: 'urltest', tag: '自动选择', outbounds: tags, url: 'https://www.gstatic.com/generate_204', interval: '5m', tolerance: 50 },
      ...outbounds,
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      rule_set: [rs('geosite-cn', 'sing-geosite'), rs('geoip-cn', 'sing-geoip')],
      rules: [
        { action: 'sniff' },
        { protocol: 'dns', action: 'hijack-dns' },
        { ip_is_private: true, outbound: 'direct' },
        { rule_set: ['geosite-cn', 'geoip-cn'], outbound: 'direct' },
      ],
      final: '节点选择',
      auto_detect_interface: true,
      default_domain_resolver: 'local',
    },
  }, null, 2);
}

function pickFormat(url) {
  const t = (url.searchParams.get('target') || 'base64').toLowerCase();
  if (['clash', 'clashr', 'stash', 'meta', 'clashmeta', 'mihomo'].includes(t)) return 'clash';
  if (['singbox', 'sing-box'].includes(t)) return 'singbox';
  if (t === 'raw') return 'raw';
  return 'base64';
}

// ---------- HTTP ----------

// 订阅里写的域名：SUB_HOST 优先，否则从请求头里找第一个像域名的值。
// 不读 HOST，Enzonic 这类平台会把 HOST 设成监听地址 0.0.0.0。
function requestHost(req) {
  if (process.env.SUB_HOST) {
    const host = process.env.SUB_HOST.trim();
    LOG('http:host', { source: 'SUB_HOST', host });

    return host;
  }
  const fwd = (req.headers.forwarded || '').match(/host="?([^;,"]+)/i);
  const candidates = [req.headers['x-forwarded-host'], req.headers['x-original-host'], fwd && fwd[1], req.headers[':authority'], req.headers.host];
  for (const c of candidates) {
    const h = String(c || '').split(',')[0].trim().replace(/:\d+$/, '');
    if (h && !net.isIP(h) && h !== 'localhost') {
      LOG('http:host', { source: 'header', host: h });

      return h;
    }
  }
  const host = String(req.headers.host || '').replace(/:\d+$/, '');
  LOG('http:host', { source: 'fallback', host });

  return host;
}
// console.log("create http Server")

const server = http.createServer(async (req, res) => {
  const started = Date.now();
  const url = new URL(req.url, 'http://x');
  LOG('http:request', { method: req.method, path: url.pathname, query: url.search, remote: req.socket.remoteAddress });

  try {
    const host = requestHost(req);
    if (url.pathname === `/${UUID}`) {
      const base = `https://${host}/${UUID}/sub`;
      LOG('http:sub-index', { host, uuidPath: true });

      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end(`通用订阅（v2rayN、Shadowrocket 等）\n${base}\n\nClash / mihomo\n${base}?target=clash\n\nsing-box\n${base}?target=singbox\n`);
      LOG('http:done', { step: 'sub-index', ms: Date.now() - started });

      return;
    }
    if (url.pathname === `/${UUID}/sub`) {
      const fmt = pickFormat(url);
      LOG('http:sub-start', { host, fmt, target: url.searchParams.get('target') || 'base64' });

      let nodes;
      try {
        nodes = await buildNodes(host);
      } catch (e) {
        ERR('http:buildNodes-failed', e && (e.stack || e.message) || e);
        nodes = [];
      }
      LOG('http:sub-nodes', { count: nodes.length });

      if (!nodes.length) nodes.push({ name: '所有节点获取失败', server: '127.0.0.1', port: 80, tls: false });
      const headers = { 'cache-control': 'no-store, no-cache, must-revalidate, max-age=0', 'profile-update-interval': '6' };
      let body;
      if (fmt === 'clash') { headers['content-type'] = 'text/yaml; charset=utf-8'; body = clashConfig(nodes, host); }
      else if (fmt === 'singbox') { headers['content-type'] = 'application/json; charset=utf-8'; body = singboxConfig(nodes, host); }
      else {
        const links = nodes.map((n) => vlessLink(n, host)).join('\n');
        headers['content-type'] = 'text/plain; charset=utf-8';
        body = fmt === 'raw' ? links + '\n' : Buffer.from(links).toString('base64');
      }
      LOG('http:sub-render', { fmt, bytes: Buffer.byteLength(body) });

      res.writeHead(200, headers);
      res.end(body);
      LOG('http:done', { step: 'sub', ms: Date.now() - started });

      return;
    }
    if (url.pathname === '/healthz') {
      LOG('http:healthz', { ms: Date.now() - started });

      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
      return;
    }
    LOG('http:fallback', { ms: Date.now() - started });

    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('running\n');
  } catch (e) {
    ERR('http:request-failed', e && (e.stack || e.message) || e);
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('internal error\n');
    } else {
      res.destroy();
    }
  }
});

// ---------- VLESS ----------
// console.log("create vl Server")
const wss = new WebSocketServer({
  noServer: true,
  perMessageDeflate: false,
  // 早期数据放在 Sec-WebSocket-Protocol 里，握手时原样回给客户端
  handleProtocols: (protocols) => protocols.values().next().value || false,
});
wss.on('error', (e) => ERR('ws:server-error', e && (e.stack || e.message) || e));
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://x');
  // LOG('ws:upgrade', { path: url.pathname, expected: WS_PATH, headBytes: head.length, remote: socket.remoteAddress });

  if (url.pathname !== WS_PATH) {
    // LOG('ws:upgrade-reject-path', { path: url.pathname });

    socket.destroy();
    return;
  }
  let early = null;
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) {
    try {
      const first = proto.split(',')[0].trim();
      const b = Buffer.from(first, 'base64url');
      // LOG('ws:early-data', { protocolBytes: first.length, decodedBytes: b.length });

      if (b.length >= 24 && b.subarray(1, 17).equals(UUID_BYTES)) {
        early = b;
        // LOG('ws:early-data-accepted', { bytes: b.length });

      } else {
        // LOG('ws:early-data-rejected', { reason: 'uuid-or-length' });

      }
    } catch (e) {
      ERR('ws:early-data-decode-failed', e && (e.stack || e.message) || e);
    }
  } else {
    // LOG('ws:no-early-data');

  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    // LOG('ws:handshake-done', { hasEarly: !!early });

    handleVless(ws, early);
  });
});

function parseHeader(buf) {
  // 版本 1 | UUID 16 | 附加信息长度 1 | 附加信息 | 命令 1 | 端口 2 | 地址类型 1 | 地址

  //LOG('vless:header-start', { bytes: buf.length });

  if (buf.length < 24) {
    //LOG('vless:header-reject', { reason: 'short' });
    return null;
  }
  if (!buf.subarray(1, 17).equals(UUID_BYTES)) {
    //LOG('vless:header-reject', { reason: 'uuid' });
    return { error: 'uuid' };
  }
  let i = 17;
  const addLen = buf[i];
  i += 1 + addLen;

  //LOG('vless:header-additional', { bytes: addLen });

  if (i + 3 > buf.length) {
    //LOG('vless:header-reject', { reason: 'truncated-before-command' });
    return null;
  }
  const cmd = buf[i++];
  const port = buf.readUInt16BE(i); i += 2;
  const atyp = buf[i++];

  //LOG('vless:header-fields', { cmd, port, atyp, offset: i });

  let host;
  if (atyp === 1) { host = Array.from(buf.subarray(i, i + 4)).join('.'); i += 4; }
  else if (atyp === 2) { const len = buf[i++]; host = buf.subarray(i, i + len).toString(); i += len; }
  else if (atyp === 3) {
    const parts = [];
    for (let k = 0; k < 8; k++) parts.push(buf.readUInt16BE(i + k * 2).toString(16));
    host = parts.join(':'); i += 16;
  } else {
    //LOG('vless:header-reject', { reason: 'atyp', atyp });
    return { error: 'atyp' };
  }
  if (i > buf.length) {
    //LOG('vless:header-reject', { reason: 'truncated-address' });
    return null;
  }

  //LOG('vless:header-ok', { cmd, port, host, restBytes: buf.length - i });

  return { version: buf[0], cmd, port, host, rest: buf.subarray(i) };
}

function handleVless(ws, early) {

  //LOG('vless:session-start', { hasEarly: !!early });

  ws.on('error', (e) => ERR('vless:ws-error', e && (e.stack || e.message) || e));
  const start = (buf) => {

    //LOG('vless:header-received', { bytes: buf.length, source: early ? 'early' : 'first-message' });

    const h = parseHeader(buf);
    if (!h || h.error) {

      //LOG('vless:session-reject', { reason: h && h.error || 'invalid-header' });

      ws.close();
      return;
    }
    const resp = Buffer.from([h.version, 0]);

    if (h.cmd === 1) {

      //      LOG('vless:tcp-start', { host: h.host, port: h.port, restBytes: h.rest.length });

      // 先暂停 ws，连上目标前收到的数据留在缓冲里
      const duplex = createWebSocketStream(ws);
      duplex.pause();
      duplex.on('error', (e) => { ERR('vless:tcp-duplex-error', e && (e.stack || e.message) || e); remote.destroy(); });
      const remote = net.connect({ host: h.host, port: h.port }, () => {

        //LOG('vless:tcp-connected', { host: h.host, port: h.port });

        if (h.rest.length) {
          remote.write(h.rest);
          //LOG('vless:tcp-early-write', { bytes: h.rest.length });

        }
        let first = true;
        remote.on('data', (d) => {

          //LOG('vless:tcp-downstream', { bytes: d.length, first });

          if (first) { first = false; duplex.write(Buffer.concat([resp, d])); }
          else duplex.write(d);
        });
        remote.on('end', () => {
          //LOG('vless:tcp-remote-end');
          duplex.end();
        });
        duplex.pipe(remote);
        duplex.resume();

        //LOG('vless:tcp-piping');

      });
      remote.setNoDelay(true);
      remote.on('error', (e) => { ERR('vless:tcp-remote-error', e && (e.stack || e.message) || e); duplex.destroy(); });
      ws.on('close', () => {
        //LOG('vless:tcp-ws-close');
        remote.destroy();
      });
      return;
    }

    if (h.cmd === 2) {

      //LOG('vless:udp-start', { host: h.host, port: h.port, restBytes: h.rest.length });

      // UDP：VLESS 里每个包前面带 2 字节长度，这里只放行 53 端口的 DNS
      if (h.port !== 53) {
        //LOG('vless:udp-reject-port', { port: h.port });
        ws.close(); return;
      }
      const sock = dgram.createSocket(net.isIPv6(h.host) ? 'udp6' : 'udp4');
      let sentResp = false;
      let pending = Buffer.alloc(0);
      const sendPackets = (data) => {
        pending = Buffer.concat([pending, data]);
        while (pending.length >= 2) {
          const len = pending.readUInt16BE(0);
          if (pending.length < 2 + len) break;

          //LOG('vless:udp-send', { bytes: len, host: h.host, port: h.port });

          sock.send(pending.subarray(2, 2 + len), h.port, h.host);
          pending = pending.subarray(2 + len);
        }
      };
      sock.on('message', (d) => {

        //LOG('vless:udp-response', { bytes: d.length, first: !sentResp });

        const lenBuf = Buffer.alloc(2); lenBuf.writeUInt16BE(d.length);
        const out = sentResp ? Buffer.concat([lenBuf, d]) : Buffer.concat([resp, lenBuf, d]);
        sentResp = true;
        if (ws.readyState === 1) ws.send(out);
      });
      sock.on('error', (e) => { ERR('vless:udp-error', e && (e.stack || e.message) || e); ws.close(); });
      ws.on('message', (m) => {
        //LOG('vless:udp-inbound', { bytes: m.length });
        sendPackets(Buffer.from(m));
      });
      ws.on('close', () => {
        //LOG('vless:udp-ws-close');
        sock.close();
      });
      if (h.rest.length) {
        //LOG('vless:udp-early-inbound', { bytes: h.rest.length });
        sendPackets(h.rest);
      }
      return;
    }


    //LOG('vless:unsupported-cmd', { cmd: h.cmd });

    ws.close();
  };
  if (early) start(early);
  else ws.once('message', (m) => start(Buffer.from(m)));
}

server.on('error', (e) => ERR('server:listen-error', e && (e.stack || e.message) || e));
server.listen(PORT, '0.0.0.0', () => {
  LOG('server:listening', { port: PORT, wsPath: WS_PATH });

});
