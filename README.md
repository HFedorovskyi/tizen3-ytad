[English](README.md) · [Русский](README.ru.md)

# tizen3-ytad

**Stock YouTube on Samsung Tizen 3.0 with ad filtering and a direct connection to the media CDN.**

The patch filters player responses on the TV while the stock YouTube app downloads video and audio directly from the CDN. This keeps the video stream off the TV's local TLS proxy and reduces the work it does when starting a video or seeking.

| | |
| --- | --- |
| Tested model | Samsung UE55MU6179 (2017), Tizen 3.0 |
| YouTube client | Stock Samsung app |
| Prerequisite | A running [tizen3-root](https://github.com/HFedorovskyi/tizen3-root) setup |

## How playback works

```mermaid
flowchart LR
    App["Stock YouTube"] -->|"API and pages"| Proxy["Local TLS proxy"]
    Proxy -->|"Filter player responses"| API["YouTube API"]
    App -->|"Video and audio"| CDN["YouTube media CDN"]
```

- **DNS.** The TV answers locally for pinned hosts. It forwards other DNS queries over TCP to the current network gateway, with `8.8.8.8` as a fallback. TCP keeps forwarded queries outside the TV's UDP DNS redirect. The `tv/hosts` list also contains Samsung telemetry and update hosts that the patch blocks.
- **Player API.** The proxy requests the MWEB player response, removes ad fields, and handles the playback redirect so the player uses the standard player API. It rejects unrelated TLS hostnames during the handshake.
- **Media.** Hosts such as `rr2---sn-….googlevideo.com` resolve upstream. The app establishes its own TLS connection to the CDN and downloads audio and video from it.

## Install or update

Requirements on the computer are Node.js, SDB access to the TV, and OpenSSL for initial certificate generation. Put the patch beside your existing `tizen3-root` checkout. If it lives elsewhere, set `TIZENROOT` to the path to `tizenroot.js`.

```sh
git clone https://github.com/HFedorovskyi/tizen3-ytad.git
cd tizen3-ytad
node ytadpatch.js --serial 192.168.1.50:26101 install
```

Replace the example address with your TV's address. For an existing installation, run `git pull --ff-only` and repeat the same `install` command. The installer copies changed files, prepares the TV's certificate bundles, and restarts the local services. Reopen YouTube when it finishes.

The installer generates a local CA on first install. If you see `alert 48 unknown_ca`, import `phantom_ca.pem` through CaBox and reopen YouTube. Keep the generated CA private key on the computer you use to install the patch.

## Verify on the TV

Open a video and seek forward and backward a few times. Then check the TV from the computer that runs SDB.

```sh
node ytadpatch.js --serial 192.168.1.50:26101 status
node ytadpatch.js --serial 192.168.1.50:26101 logs 80
```

| What to check | Expected result |
| --- | --- |
| Playback | The video starts and resumes promptly after seeking. |
| Player API | The proxy log shows a `/youtubei/v1/player` request. An `adrm` value above zero means the proxy removed ad fields from that response. |
| Media route | Recent proxy log lines contain no CDN `POST /videoplayback` entries. The player's periodic playback statistics can still appear in the proxy log. |
| Ad playback | The test session shows no `adunit` events. |

If playback hangs, check that `status` lists both `dnsd.js` and `srv.js`. If both are running, check your network's TCP DNS upstream and look for TLS errors in the log.

## Uninstall

```sh
node ytadpatch.js --serial 192.168.1.50:26101 uninstall
```

Add `--purge` to remove the patch files as well. If you want to remove the CA from the TV's trust store, delete it through CaBox.

[MIT license](LICENSE)
