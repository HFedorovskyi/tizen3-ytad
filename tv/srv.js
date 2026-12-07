// YouTube TLS MITM for Tizen: terminates TLS for the pinned YouTube API/page
// hosts, forwards to the real backend over DoH, strips ad JSON, and rewrites the
// /youtubei/v1/player request to an MWEB client so the response carries normal
// client-side ad fields (which are then stripped) instead of SSDAI-stitched
// streams. The onesie initplayback redirect path is refused on redirector.
//googlevideo.com so the player falls back to /youtubei/v1/player.
//
// Media hosts (*.googlevideo.com) are deliberately NOT proxied: the whole video
// stream used to be TLS-terminated and re-encrypted here, which made playback
// start and every seek stall on this CPU. The player gets its stream straight
// from the CDN; ad protection comes from the player response itself (MWEB
// rewrite + stripped ad keys + no SSDAI) and from the onesie config scrub.
var https = require('https');
var tls = require('tls');
var fs = require('fs');
var zlib = require('zlib');

var DIR = process.env.YTAD_DIR || '/opt/usr/home/owner/ytad';
var KEY = process.env.YTAD_KEY || DIR + '/tls/leaf.key';
var CRT = process.env.YTAD_CRT || DIR + '/tls/leaf.pem';
var LOG = '/tmp/tlssrv.log';
var REAL = 'www.youtube.com';
var MAXBODY = 16 * 1024 * 1024;
var PORT = Number(process.env.YTAD_PORT || 443);

var ALLOWED = { 'www.youtube.com': 1, 'youtubei.googleapis.com': 1 };

var MWEB_UA = 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';

var ONESIE_FLAG = process.env.YTAD_ONESIE_FLAG || DIR + '/block_onesie';
// Diagnostic dumps of player/browse/next/tv payloads are ~0.5 MB of tmpfs writes
// per response; keep them off unless someone is debugging a new ad vector.
var DUMP = process.env.YTAD_DUMP === '1';

function blockOnesie() {
  try { return fs.existsSync(ONESIE_FLAG); } catch (e) { return false; }
}

function allowed(host) {
  if (ALLOWED[host] === 1) return true;
  if (host === 'c.youtube.com') return true;
  if (host.length > 14 && host.slice(-14) === '.c.youtube.com') return true;
  // Only the onesie entry point stays pinned here: its /initplayback is refused
  // below. Every other googlevideo host carries the media stream and must reach
  // the CDN directly.
  if (host === 'redirector.googlevideo.com') return true;
  return false;
}

function shortUrl(u) {
  return u.length > 64 ? u.slice(0, 64) + '..' : u;
}

var ADKEYS = {
  adplacements: 1, playerads: 1, adslots: 1, adbreakparams: 1, adbreaks: 1,
  adbreakheartbeatparams: 1, adparams: 1, playeradparams: 1, adcuepoints: 1,
  adsponsorships: 1, adsignalsinfo: 1, adloggingdata: 1
};

var ADRENDERERS = {
  adslotrenderer: 1, displayadrenderer: 1, advertisementslotrenderer: 1,
  infeedadlayoutrenderer: 1, promotedshelfrenderer: 1, statementbannerrenderer: 1,
  mastheadadv3renderer: 1, videomastheadadv3renderer: 1,
  promotedsparklestextrenderer: 1, promotedsparkleswebrenderer: 1,
  promotedvideorenderer: 1, compactpromotedvideorenderer: 1,
  brandvideoshelfrenderer: 1, brandvideosingletonrenderer: 1,
  adsengagementpanelrenderer: 1
};

// /tmp is tmpfs; a runaway log starves the box, so cap and rotate in place.
var LOGMAX = Number(process.env.YTAD_LOG_MAX || 1048576);
var lsize = 0;
try { lsize = fs.statSync(LOG).size; } catch (e) { lsize = 0; }

function log(s) {
  var line = Math.floor(Date.now() / 1000) + ' ' + s + '\n';
  if (lsize + line.length > LOGMAX) {
    try { fs.writeFileSync(LOG, ''); lsize = 0; } catch (e) {}
  }
  try { fs.appendFileSync(LOG, line); lsize += line.length; } catch (e) {}
}

var ipCache = {};
var ipExp = {};

function resolveReal(host, cb) {
  if (ipCache[host] && Date.now() < ipExp[host]) return cb(null, ipCache[host]);
  var req = https.request({
    host: '8.8.8.8', port: 443, method: 'GET',
    path: '/resolve?name=' + host + '&type=A',
    servername: 'dns.google',
    headers: { Host: 'dns.google' }
  }, function (res) {
    var b = '';
    res.setEncoding('utf8');
    res.on('data', function (c) { b += c; });
    res.on('end', function () {
      var ips = [];
      try {
        var j = JSON.parse(b);
        if (j.Answer) for (var i = 0; i < j.Answer.length; i++) {
          if (j.Answer[i].type === 1) ips.push(j.Answer[i].data);
        }
      } catch (e) {}
      if (!ips.length) { log('DOH_ERR no answer ' + host); return cb(new Error('no answer')); }
      ipCache[host] = ips[Math.floor(Math.random() * ips.length)];
      ipExp[host] = Date.now() + 120000;
      log('DOH ' + host + ' -> ' + ipCache[host]);
      cb(null, ipCache[host]);
    });
  });
  req.on('error', function (e) { log('DOH_ERR ' + host + ' ' + e.message); cb(e); });
  req.setTimeout(5000, function () { req.abort(); });
  req.end();
}

function adNodeName(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
  var ks = Object.keys(o);
  if (ks.length !== 1) return null;
  var kl = ks[0].toLowerCase();
  if (ADRENDERERS[kl] === 1) return ks[0];
  // будущие рекламные/промо-рендереры ловим по имени: ad*/promo*/sponsor* + Renderer
  if (/^(ad|promo|sponsor)/.test(kl) && /renderer$/.test(kl)) return ks[0];
  return null;
}

// The TV watch page ships its player response as a serialized JSON string
// (e.g. next.playerResponse = "{...adPlacements...}"), so a plain object walk
// never sees the ad keys. Parse such strings, strip inside, re-serialize.
var EMB_HINT = /"adPlacements"|"playerAds"|"adSlots"|"adBreakHeartbeatParams"|"adBreaks"/;

function stripEmbedded(s, hits) {
  if (typeof s !== 'string' || s.length < 16 || s.length > 8 * 1024 * 1024) return s;
  var c = s.charAt(0);
  if (c !== '{' && c !== '[') return s;
  if (!EMB_HINT.test(s) && s.indexOf('OnesieConfig') < 0) return s;
  var p;
  try { p = JSON.parse(s); } catch (e) { return s; }
  if (!p || typeof p !== 'object') return s;
  var n = stripAd(p, hits);
  n += stripOnesie(p, hits);
  n += stripSabr(p, hits);
  if (!n) return s;
  if (hits) hits.push('emb:' + n);
  return JSON.stringify(p);
}

// The TV client often skips /youtubei/v1/player and plays the watch page from
// the onesie URL baked into /next (watchEndpointSupportedOnesieConfig ->
// <cdn>.googlevideo.com/initplayback). That stream is SABR, and SABR lets
// YouTube splice ads server side. Drop the configs so the player falls back to
// /player, which we rewrite to DASH with the ad fields stripped.
function stripOnesie(o, hits) {
  var n = 0;
  if (!o || typeof o !== 'object') return 0;
  if (Array.isArray(o)) {
    for (var i = 0; i < o.length; i++) n += stripOnesie(o[i], hits);
    return n;
  }
  for (var k in o) {
    if (!o.hasOwnProperty(k)) continue;
    if (/onesie/i.test(k)) {
      delete o[k];
      n++;
      continue;
    }
    n += stripOnesie(o[k], hits);
  }
  return n;
}

function stripAd(o, hits) {
  var n = 0;
  if (!o || typeof o !== 'object') return 0;
  if (Array.isArray(o)) {
    for (var i = 0; i < o.length; i++) {
      var v = o[i];
      if (typeof v === 'string') {
        var ev = stripEmbedded(v, hits);
        if (ev !== v) { o[i] = ev; n++; }
        continue;
      }
      var name = adNodeName(v);
      if (name) {
        if (hits) hits.push('node:' + name);
        o.splice(i, 1); i--; n++; continue;
      }
      n += stripAd(v, hits);
    }
    return n;
  }
  for (var k in o) {
    if (!o.hasOwnProperty(k)) continue;
    if (ADKEYS[k.toLowerCase()] === 1) {
      if (hits) hits.push(k + ':' + (JSON.stringify(o[k]) || '').length);
      delete o[k]; n++; continue;
    }
    var val = o[k];
    if (typeof val === 'string') {
      var ev2 = stripEmbedded(val, hits);
      if (ev2 !== val) { o[k] = ev2; n++; }
      continue;
    }
    n += stripAd(val, hits);
  }
  return n;
}

// serverAbrStreamingUrl is a UMP endpoint (POST /videoplayback?...&sabr=1): the
// server multiplexes ads into that stream, so nothing client-side can remove
// them. Any streamingData that also has plain DASH urls is switched to those by
// dropping the SABR endpoint. This runs on every JSON body and inside embedded
// playerResponse strings, because the TV player also picks up preloads from
// /next and /browse, not only from /youtubei/v1/player.
function stripSabr(o, hits) {
  var n = 0;
  if (!o || typeof o !== 'object') return 0;
  if (Array.isArray(o)) {
    for (var i = 0; i < o.length; i++) n += stripSabr(o[i], hits);
    return n;
  }
  if (o.serverAbrStreamingUrl && o.adaptiveFormats && o.adaptiveFormats.length) {
    var haveUrl = false;
    for (var fi = 0; fi < o.adaptiveFormats.length; fi++) {
      if (o.adaptiveFormats[fi] && o.adaptiveFormats[fi].url) { haveUrl = true; break; }
    }
    if (haveUrl) {
      delete o.serverAbrStreamingUrl;
      if (hits) hits.push('sabr:drop');
      n++;
    }
  }
  for (var k in o) {
    if (o.hasOwnProperty(k) && o[k] && typeof o[k] === 'object') n += stripSabr(o[k], hits);
  }
  return n;
}

// The /tv page ships onesieHotConfig with clientKey/encryptedClientKey plus a
// relative /initplayback baseUrl, and the player persists a "bandaid" CDN host
// in localStorage. With redirector blocked the player rebuilds the URL itself
// and calls /initplayback straight on that CDN host; the SABR stream it gets
// back carries server-stitched ads. Emptying baseUrl alone was not enough, so
// the credentials are blanked and the key lifetime zeroed: the CDN cannot
// authenticate the hot start and the player falls back to /youtubei/v1/player,
// which gets rewritten to MWEB and stripped. The object keeps its keys, so the
// page and player bundle stay parseable and the app still boots.
function scrubOneHot(s) {
  var i = s.indexOf('"onesieHotConfig":{');
  if (i < 0) return s;
  var start = i + '"onesieHotConfig":'.length;
  var depth = 0, inStr = false, esc = false, end = -1;
  for (var p = start; p < s.length; p++) {
    var ch = s.charAt(p);
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
    } else {
      if (ch === '"') inStr = true;
      else if (ch === '{') depth++;
      else if (ch === '}') { depth--; if (depth === 0) { end = p + 1; break; } }
    }
  }
  if (end < 0) return s;
  var obj = s.slice(start, end);
  var nobj = obj
    .replace(/("clientKey":")[^"]*"/g, '$1"')
    .replace(/("encryptedClientKey":")[^"]*"/g, '$1"')
    .replace(/("onesieUstreamerConfig":")[^"]*"/g, '$1"')
    .replace(/("baseUrl":")[^"]*"/g, '$1"')
    .replace(/("keyExpiresInSeconds":)\d+/g, function (m0, g1) { return g1 + '0'; });
  if (nobj === obj) return s;
  return s.slice(0, start) + nobj + s.slice(end);
}

function scrubOnesie(s) {
  var t = s;
  // The TV app turns on SABR "onesie" streaming from experiment flags shipped
  // in the page (ytcfg EXPERIMENT_FLAGS, window.environment.flags and the
  // player's serializedExperimentFlags). Onesie playback bypasses
  // /youtubei/v1/player, so it never sees the cleaned response and keeps the
  // server-stitched ads. Set the master flag off and add the player's own kill
  // switch everywhere those flags are defined; playback then falls back to
  // /player, which is rewritten to MWEB and stripped.
  t = t.replace(/html5_onesie\\u003dtrue/g, 'html5_onesie\\u003dfalse');
  if (t.indexOf('"html5_onesie":false') < 0) {
    t = t.replace(/"EXPERIMENT_FLAGS":\{/,
      '"EXPERIMENT_FLAGS":{"html5_onesie":false,"html5_disable_onesie":true,');
    t = t.replace(/"flags":\{/,
      '"flags":{"html5_onesie":false,"html5_disable_onesie":true,');
  }
  if (t.indexOf('html5_disable_onesie\\u003dtrue') < 0) {
    t = t.replace(/("serializedExperimentFlags":")/,
      '$1html5_disable_onesie\\u003dtrue\\u0026');
  }
  var out = scrubOneHot(t);
  if (out !== s) log('SCRUB_ONESIE ' + s.length + '->' + out.length);
  return out;
}

function decode(raw, enc, cb) {
  enc = (enc || '').toLowerCase();
  if (enc.indexOf('gzip') >= 0) return zlib.gunzip(raw, cb);
  if (enc.indexOf('deflate') >= 0) return zlib.inflate(raw, cb);
  cb(null, raw);
}

var agent = new https.Agent({ keepAlive: true, maxSockets: 8 });

var KEYDATA = fs.readFileSync(KEY), CRTDATA = fs.readFileSync(CRT);
var defctx = tls.createSecureContext({ key: KEYDATA, cert: CRTDATA });
var srv = https.createServer({
  key: KEYDATA, cert: CRTDATA,
  // Sinkholed telemetry hosts resolve to 0.0.0.0 and land on this listener.
  // Refusing them at SNI costs one alert instead of a full RSA handshake.
  SNICallback: function (name, cb) {
    if (!allowed(name)) { log('SNI_REJECT ' + (name || '-')); return cb(new Error('blocked')); }
    cb(null, defctx);
  }
}, function (req, res) {
  var sni = (req.socket && req.socket.servername) || '';
  var host = sni || REAL;
  if (!allowed(host)) {
    log('DROP sni=' + sni + ' ' + req.url);
    try { req.socket.destroy(); } catch (e) {}
    return;
  }
  if (req.url.indexOf('/initplayback') === 0 && blockOnesie()) {
    log('BLOCK_ONESIE ' + req.method + ' ' + host + ' ' + req.url.slice(0, 400));
    log('BLOCK_ONESIE_HDR cl=' + (req.headers['content-length'] || 0) +
        ' cname=' + (req.headers['x-youtube-client-name'] || '-') +
        ' cver=' + (req.headers['x-youtube-client-version'] || '-') +
        ' ua=' + (req.headers['user-agent'] || '-'));
    try { res.writeHead(503); res.end(); } catch (e) {}
    return;
  }
  // Ad serving/tracking endpoints: an empty 204 makes the ad layer fall through
  // to the next break instead of handing the player a playable ad.
  if (/^\/(pagead\/|api\/stats\/ads(\?|$))/.test(req.url)) {
    log('BLOCK_AD ' + req.url.slice(0, 90));
    try { res.writeHead(204); res.end(); } catch (e) {}
    return;
  }
  resolveReal(host, function (err, ip) {
    if (err) { try { res.writeHead(502); res.end(); } catch (e) {} return; }
    var hdrs = {};
    for (var k in req.headers) {
      var lk = k.toLowerCase();
      if (lk === 'host' || lk === 'connection' || lk === 'accept-encoding' ||
          lk === 'proxy-connection' || lk === 'upgrade') continue;
      hdrs[k] = req.headers[k];
    }
    hdrs.host = host;
    hdrs['accept-encoding'] = 'identity';

    var pre = null;
    if (req.method === 'POST' || req.method === 'PUT') {
      pre = [];
      req.on('data', function (c) { pre.push(c); });
      req.on('end', function () {
        var b = Buffer.concat(pre);
        if (req.url.indexOf('/youtubei/v1/player') >= 0) {
          try {
            var rj = JSON.parse(b.toString('utf8'));
            if (rj && rj.context && rj.context.client) {
              var oc = rj.context.client.clientName + '/' + rj.context.client.clientVersion;
              log('REQCTX ' + req.url + ' client=' + oc + ' vid=' + (rj.videoId || '-') +
                  ' params=' + String(rj.params || '-').slice(0, 48) + ' body=' + b.length);
              if (DUMP) {
                try {
                  fs.writeFileSync('/tmp/yt_req_' + (req.url.indexOf('ad_break') >= 0 ? 'break' : 'player') + '.json',
                    b.toString('utf8'));
                } catch (e) {}
              }
              rj.context.client.clientName = 'MWEB';
              rj.context.client.clientVersion = '2.20241126.01.00';
              b = new Buffer(JSON.stringify(rj), 'utf8');
              hdrs['x-youtube-client-name'] = '2';
              hdrs['x-youtube-client-version'] = '2.20241126.01.00';
              // WEB now answers with a SABR-only stream (no format URLs), and the
              // TV player then takes ads stitched server-side. MWEB still returns
              // direct URLs, so keep the client identity consistent with the UA.
              hdrs['user-agent'] = MWEB_UA;
              delete hdrs['authorization'];
              delete hdrs['Authorization'];
            }
          } catch (e) { log('REQ_RW_ERR ' + e.message); }
        }
        send(b);
      });
    } else {
      send(null);
    }

    function send(body) {
      if (body) hdrs['content-length'] = body.length;
      var upDone = false;
      var up = https.request({
        host: ip, port: 443, method: req.method, path: req.url, headers: hdrs,
        servername: host, agent: agent,
        checkServerIdentity: function (h, cert) { return tls.checkServerIdentity(host, cert); }
      }, function (ur) {
        var ct = (ur.headers['content-type'] || '').toLowerCase();
        var ce = (ur.headers['content-encoding'] || '').toLowerCase();
        var isJson = ct.indexOf('json') >= 0;
        log('UP ' + host + ' ' + req.method + ' ' + shortUrl(req.url) + ' -> ' + ur.statusCode + ' ' + ct);
        ur.on('end', function () { upDone = true; });
        if (!isJson) {
          // Only HTML is buffered and rewritten. JS/CSS/other text is piped
          // through untouched: rewriting the player bundle broke the app.
          if (ct.indexOf('html') < 0) {
            var oh0 = {};
            for (var h0 in ur.headers) {
              if (h0.toLowerCase() === 'alt-svc') continue;
              oh0[h0] = ur.headers[h0];
            }
            res.writeHead(ur.statusCode, oh0);
            ur.pipe(res);
            return;
          }
          var tc = [], ts = 0;
          ur.on('data', function (c) { if (ts < MAXBODY) { tc.push(c); ts += c.length; } });
          ur.on('end', function () {
            var rawb = Buffer.concat(tc);
            decode(rawb, ce, function (de, plain) {
              if (de) plain = rawb;
              var src = plain.toString('utf8');
              var scrubbed = scrubOnesie(src);
              if (req.url.indexOf('/tv?') === 0) {
                if (DUMP) {
                  try { fs.writeFileSync('/tmp/yt_tv.html', src); } catch (e) {}
                  try { fs.writeFileSync('/tmp/yt_tv_scrub.html', scrubbed); } catch (e) {}
                }
                log('TVPAGE ' + ur.statusCode + ' len=' + ts);
              }
              var tout = new Buffer(scrubbed, 'utf8');
              var toh = {};
              for (var h1 in ur.headers) {
                var l1 = h1.toLowerCase();
                if (l1 === 'alt-svc' || l1 === 'content-length' || l1 === 'transfer-encoding' ||
                    l1 === 'content-encoding' || l1 === 'connection') continue;
                toh[h1] = ur.headers[h1];
              }
              toh['content-length'] = tout.length;
              res.writeHead(ur.statusCode, toh);
              res.end(tout);
            });
          });
          return;
        }
        var chunks = [], size = 0, dead = false;
        ur.on('data', function (c) {
          if (dead) return;
          chunks.push(c); size += c.length;
          if (size > MAXBODY) { dead = true; try { res.writeHead(502); res.end(); } catch (e) {} ur.destroy(); }
        });
        ur.on('end', function () {
          if (dead) return;
          var raw = Buffer.concat(chunks);
          decode(raw, ce, function (de, plain) {
            if (de) {
              log('DEC_ERR ' + de.message);
              try { res.writeHead(502); res.end(); } catch (e) {}
              return;
            }
            if (DUMP && req.url.indexOf('/youtubei/v1/mdx/handoff') >= 0) {
              var hp = plain.toString('utf8');
              try { fs.writeFileSync('/tmp/yt_handoff.json', hp); } catch (e) {}
              log('HANDOFF ' + ur.statusCode + ' len=' + plain.length + ' ' +
                  hp.replace(/\s+/g, ' ').slice(0, 200));
            }
            var obj = null, txt = plain.toString('utf8');
            try { obj = JSON.parse(txt); } catch (e) {}
            var n = 0, hits = [];
            if (obj) {
              n = stripAd(obj, hits);
              var on = stripOnesie(obj, hits);
              if (on) { hits.push('onesie:' + on); n += on; }
              var sb = stripSabr(obj, hits);
              n += sb;
              txt = JSON.stringify(obj);
            }
            if (hits.length) log('ADK ' + req.url + ' ' + hits.join(', '));
            if (txt.indexOf('serverAbrStreamingUrl') >= 0 || txt.indexOf('playerResponse') >= 0) {
              log('META ' + req.url.slice(0, 48) + ' sabr=' + (txt.indexOf('serverAbrStreamingUrl') >= 0 ? 1 : 0) +
                  ' pr=' + (txt.indexOf('playerResponse') >= 0 ? 1 : 0) +
                  ' adpl=' + (txt.indexOf('adPlacements') >= 0 ? 1 : 0) +
                  ' pad=' + (txt.indexOf('playerAds') >= 0 ? 1 : 0) +
                  ' ssdai=' + (txt.indexOf('ssdai') >= 0 ? 1 : 0));
            }
            if (DUMP && obj && plain.length < 4 * 1024 * 1024) {
              if (req.url.indexOf('/youtubei/v1/player') >= 0) {
                var isBreak = req.url.indexOf('ad_break') >= 0;
                try { fs.writeFileSync(isBreak ? '/tmp/yt_break_raw.json' : '/tmp/yt_player.json', plain); } catch (e) {}
                try { fs.writeFileSync(isBreak ? '/tmp/yt_break_clean.json' : '/tmp/yt_player_clean.json', txt); } catch (e) {}
              } else if (req.url.indexOf('/youtubei/v1/browse') >= 0) {
                try { fs.writeFileSync('/tmp/yt_browse.json', plain); } catch (e) {}
              } else if (req.url.indexOf('/youtubei/v1/next') >= 0) {
                try { fs.writeFileSync('/tmp/yt_next.json', plain); } catch (e) {}
              }
            }
            var out = new Buffer(txt, 'utf8');
            var oh = {};
            for (var h in ur.headers) {
              var lh = h.toLowerCase();
              if (lh === 'content-length' || lh === 'transfer-encoding' ||
                  lh === 'content-encoding' || lh === 'connection' || lh === 'alt-svc') continue;
              oh[h] = ur.headers[h];
            }
            oh['content-length'] = out.length;
            res.writeHead(ur.statusCode, oh);
            res.end(out);
            log('JSON ' + req.method + ' ' + req.url + ' ' + ur.statusCode + ' ce=' + ce +
                ' ' + raw.length + '/' + plain.length + '->' + out.length + ' adrm=' + n);
          });
        });
        ur.on('error', function (e) { log('UPSTREAM_RD_ERR ' + e.message); });
      });
      // A client that walks away (seek, back, app teardown) must not leave the
      // upstream socket downloading into a pool of 8 keep-alive sockets.
      res.on('close', function () {
        if (upDone) return;
        upDone = true;
        try { up.destroy(); } catch (e) {}
      });
      up.on('error', function (e) {
        upDone = true;
        log('UP_ERR ' + req.method + ' ' + req.url + ' ' + e.message);
        try { res.writeHead(502); res.end(); } catch (x) {}
      });
      up.setTimeout(60000, function () { up.abort(); });
      if (body) up.end(body); else up.end();
    }
  });
});

srv.on('secureConnection', function (s) {
  var proto = '-', cip = '-', alpn = '-';
  try { if (s.getProtocol) proto = s.getProtocol(); } catch (e) {}
  try { var c = s.getCipher(); if (c && c.name) cip = c.name; } catch (e) {}
  try { if (s.alpnProtocol) alpn = s.alpnProtocol; } catch (e) {}
  log('TLS_OK sni=' + (s.servername || '-') + ' proto=' + proto + ' cipher=' + cip + ' alpn=' + alpn);
  s.on('error', function (e) { log('SOCK_ERR ' + (e && e.message)); });
});

srv.on('clientError', function (e, sock) {
  log('CLIENT_ERR sni=' + ((sock && sock.servername) || '-') + ' ' + (e && e.message));
  try { sock.destroy(); } catch (x) {}
});

srv.on('tlsClientError', function (e, sock) {
  log('TLS_ERR sni=' + ((sock && sock.servername) || '-') + ' ' + (e && e.message));
});

srv.on('error', function (e) {
  if (e && e.message && e.message.indexOf('EADDRINUSE') >= 0) process.exit(0);
  log('ERR ' + e.message); process.exit(1);
});

srv.listen(PORT, '127.0.0.1', function () { log('listening ' + PORT + ' proxy'); });
