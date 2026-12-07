var dgram = require('dgram');
var net = require('net');
var fs = require('fs');

var DIR = process.env.YTAD_DIR || '/opt/usr/home/owner/ytad';
var BF = process.env.YTAD_HOSTS || DIR + '/hosts';
var HF = process.env.YTAD_HIJACK || DIR + '/hijack';
var LOG = '/tmp/dnsd.log';
// Upstream goes over TCP on purpose: the redirect below DNATs every outgoing
// packet with --dport 53 to 127.0.0.1:53, and this box has no xt_owner match,
// so a UDP upstream would be redirected back into this process and loop.
var UP = (process.env.YTAD_DNS_UP || '8.8.8.8').split(',');
var UPPORT = 53;
var UPTO = 1500;
var LPORT = Number(process.env.DNS_PORT || 53);

var blk = [];
var bmtime = -1;
var hij = [];
var hmtime = -1;

function load() {
  var st, t;
  try { st = fs.statSync(BF); } catch (e) { st = null; }
  if (st) {
    var m = +st.mtime;
    if (m !== bmtime) {
      try { t = fs.readFileSync(BF, 'utf8').split('\n'); } catch (e) { t = null; }
      if (t) {
        var out = [];
        for (var i = 0; i < t.length; i++) {
          var l = t[i].trim();
          if (!l || l.charAt(0) === '#') continue;
          var p = l.split(/\s+/);
          var d = p.length > 1 ? p[1] : p[0];
          if (d && d !== 'localhost' && d.indexOf('.') > 0) out.push(d.toLowerCase());
        }
        blk = out;
        bmtime = m;
      }
    }
  }
  var hs;
  try { hs = fs.statSync(HF); } catch (e) { hs = null; }
  if (!hs) { hij = []; hmtime = -1; return; }
  var hm = +hs.mtime;
  if (hm === hmtime) return;
  try { t = fs.readFileSync(HF, 'utf8').split('\n'); } catch (e) { return; }
  var ho = [];
  for (var j = 0; j < t.length; j++) {
    var hl = t[j].trim();
    if (!hl || hl.charAt(0) === '#') continue;
    var hp = hl.split(/\s+/);
    var hd = hp[0].toLowerCase();
    if (hd.indexOf('.') > 0) ho.push({ d: hd, ip: hp[1] || '127.0.0.1' });
  }
  hij = ho;
  hmtime = hm;
}

function blocked(n) {
  for (var i = 0; i < blk.length; i++) {
    var b = blk[i];
    if (n === b) return true;
    if (n.length > b.length + 1 && n.slice(-(b.length + 1)) === '.' + b) return true;
  }
  return false;
}

function hijacked(n) {
  for (var i = 0; i < hij.length; i++) {
    var b = hij[i].d;
    if (n === b) return hij[i];
    if (n.length > b.length + 1 && n.slice(-(b.length + 1)) === '.' + b) return hij[i];
  }
  return null;
}

function qname(m) {
  var i = 12, o = [];
  while (i < m.length && m[i]) {
    var l = m[i];
    if (i + 1 + l > m.length) return null;
    o.push(m.slice(i + 1, i + 1 + l).toString('ascii'));
    i += 1 + l;
  }
  if (i + 5 > m.length) return null;
  return { name: o.join('.'), end: i + 5, type: (m[i + 1] << 8) | m[i + 2] };
}

function answer(p, q, ip) {
  var n = q.end;
  var r = new Buffer(n + 28);
  r.fill(0);
  p.copy(r, 0, 0, n);
  r[2] = p[2] | 0x80;
  r[3] = (p[3] & 0x01) | 0x80;
  var an = 0;
  if (q.type === 1) an = 1;
  else if (q.type === 28 && !ip) an = 1;
  r[6] = 0; r[7] = an;
  r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0;
  if (an) {
    r[n++] = 0xC0; r[n++] = 0x0C;
    r[n++] = 0; r[n++] = q.type === 1 ? 1 : 28;
    r[n++] = 0; r[n++] = 1;
    r[n++] = 0; r[n++] = 0; r[n++] = 0; r[n++] = 60;
    if (q.type === 1) {
      var o = ip ? ip.split('.') : [0, 0, 0, 0];
      r[n++] = 0; r[n++] = 4;
      for (var k = 0; k < 4; k++) r[n++] = Number(o[k]) || 0;
    } else {
      r[n++] = 0; r[n++] = 16;
      for (var i = 0; i < 16; i++) r[n++] = 0;
    }
  }
  return r.slice(0, n);
}

// /tmp is tmpfs, so an unbounded log eats RAM and drags sdbd down. Keep it
// capped, and collapse identical lines that repeat in a burst.
var LOGMAX = Number(process.env.YTAD_LOG_MAX || 262144);
var lsize = 0;
try { lsize = fs.statSync(LOG).size; } catch (e) { lsize = 0; }
var llast = '', lrep = 0;

function logline(s) {
  var now = Math.floor(Date.now() / 1000);
  if (s === llast) {
    lrep++;
    if (lrep % 100 !== 0) return;
  } else {
    llast = s;
    lrep = 0;
  }
  var line = now + ' ' + s + (lrep ? ' x' + (lrep + 1) : '') + '\n';
  if (lsize + line.length > LOGMAX) {
    try { fs.writeFileSync(LOG, ''); lsize = 0; } catch (e) {}
  }
  try { fs.appendFileSync(LOG, line); lsize += line.length; } catch (e) {}
}

var srv = dgram.createSocket('udp4');

function forward(m, addr, port, idx) {
  if (idx >= UP.length) { logline('UPFAIL ' + m.length); return; }
  var host = UP[idx].replace(/^\s+|\s+$/g, '');
  if (!host) return forward(m, addr, port, idx + 1);
  var frame = new Buffer(m.length + 2);
  frame[0] = (m.length >> 8) & 0xff;
  frame[1] = m.length & 0xff;
  m.copy(frame, 2);
  var done = false;
  var acc = new Buffer(0);
  var sock = net.connect({ host: host, port: UPPORT });
  var finish = function (ok) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    try { sock.destroy(); } catch (e) {}
    if (!ok) forward(m, addr, port, idx + 1);
  };
  var timer = setTimeout(function () { finish(false); }, UPTO);
  sock.on('connect', function () { try { sock.write(frame); } catch (e) { finish(false); } });
  sock.on('data', function (d) {
    if (done) return;
    acc = Buffer.concat([acc, d]);
    if (acc.length < 2) return;
    var len = (acc[0] << 8) | acc[1];
    if (acc.length < len + 2) return;
    done = true;
    clearTimeout(timer);
    try { srv.send(acc, 2, len, port, addr); } catch (e) {}
    try { sock.destroy(); } catch (e) {}
  });
  sock.on('error', function () { finish(false); });
  sock.on('close', function () { finish(false); });
}

srv.on('message', function (m, r) {
  var q = null;
  try { q = qname(m); } catch (e) {}
  logline('Q ' + (q ? q.name + ' t=' + q.type : 'len=' + m.length + ' h=' + m.slice(0, 4).toString('hex')));
  if (q && blocked(q.name.toLowerCase())) {
    logline('BLOCK ' + q.name);
    var rb = answer(m, q);
    try { srv.send(rb, 0, rb.length, r.port, r.address); } catch (e) {}
    return;
  }
  var h = q ? hijacked(q.name.toLowerCase()) : null;
  if (h) {
    logline('HIJACK ' + q.name + ' -> ' + h.ip + ' t=' + q.type);
    var rh = answer(m, q, h.ip);
    try { srv.send(rh, 0, rh.length, r.port, r.address); } catch (e) {}
    return;
  }
  forward(m, r.address, r.port, 0);
});

srv.on('error', function (e) { logline('ERR ' + e.message); process.exit(1); });
load();
setInterval(load, 30000);
srv.bind(LPORT, '127.0.0.1');
logline('up port=' + LPORT + ' blk=' + blk.length + ' hij=' + hij.length);
