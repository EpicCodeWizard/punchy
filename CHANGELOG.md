# Changelog

All notable changes to punchy are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.4.2] - 2026-12-28

### Changed

- `punchy chat` keeps the line you are typing, which starts with `> `, below the chat. Your messages print as `you> ...` and the other side's as `peer> ...`. A message that arrives while you type no longer lands in the middle of your line: your line is erased, the message is printed, and your line comes back below it. Keys are read one at a time, so a chat line has no length limit either. Ctrl-C leaves the chat. Piped input still works line by line.

## [0.4.1] - 2026-12-28

### Fixed

- `punchy chat` on macOS cut a pasted offer short. A terminal in its normal line mode keeps at most 1024 bytes of an unfinished line on macOS (4096 on Linux) and drops the rest, and offers are longer than that. The offer prompt now reads the line in non-canonical mode, with echo, backspace and Ctrl-U handled by punchy, and ignores spaces and line breaks inside the pasted offer.

## [0.4.0] - 2026-12-28

### Changed

- `punchy[acoustic]` no longer depends on the `ggwave` package, which ships only C++ source and needed a compiler on every system. punchy now carries its own pure Python and numpy port of the ggwave protocol (`punchy.extras._ggwave`), so the extra is just `numpy` and `sounddevice`. Its output is sample-for-sample identical to ggwave 0.4.3 for protocols 0 to 8, and it decodes everything ggwave decodes, including audio sent by real ggwave. The ggwave and Reed-Solomon MIT notices are in the module header.
- `receive_text` decodes off the audio callback thread, so a long decode can no longer drop microphone blocks.
- The decoder keeps partial frames between calls, so audio blocks of any size work.

### Removed

- The OpenSSF Scorecard badge from the README.

## [0.3.3] - 2026-12-28

### Fixed

- `pip install punchy` on Intel Macs no longer tries to compile `cryptography` (49 and later ship no Intel Mac wheel, so the build failed without OpenSSL and pkg-config). Intel Macs now get `cryptography` 48 and `zeroconf` 0.148, the last releases with Intel Mac wheels.
- Apple Silicon Macs on macOS 11 to 13 and Intel Macs on macOS 10.15 get the last PyAV release with a wheel for their macOS version instead of a source build that needs FFmpeg. With Python 3.14 on those older versions, where no PyAV wheel exists, aiortc is left out and the WebRTC method reports itself as unavailable.

### Added

- A CI job that installs the built wheel, with source builds forbidden, on Linux x86-64 and ARM64, Windows x64 and ARM64, and macOS Apple Silicon and Intel, plus Alpine. Tests now also run on Python 3.14.
- An install section in the README listing which systems get prebuilt wheels.

## [0.3.2] - 2026-12-28

### Added

- Release provenance. Each release is built from its tag on Github Actions with a fixed `SOURCE_DATE_EPOCH`, gets a signed SLSA build provenance attestation (Sigstore), and is uploaded to PyPI through trusted publishing with PEP 740 attestations. No long-lived PyPI token exists.
- Each Github Release carries the wheel, the sdist and the Sigstore bundle (`punchy-X.Y.Z.intoto.jsonl`). The README explains how to verify them.
- OpenSSF Scorecard analysis, Dependabot updates for Github Actions and pip, and a security policy (`SECURITY.md`).
- This changelog.

### Changed

- Every workflow pins its actions to full commit SHAs, starts with no token permissions and grants each job only what it needs.
- The release workflow fails when the tag does not match `punchy/_version.py`.
- The package description ends with a period.

## [0.3.1] - 2026-12-28

### Changed

- The PyPI "Changelog" link points at the commit list on Github.

## [0.3.0] - 2026-12-28

### Added

- Live speed test progress. `Link.test_methods()` and `Agent.speed_test_all()` take `on_progress`, called with a `SpeedProgress` for each method (start, bytes done up then down, and the result or error). `Agent.add_progress_listener()` and `remove_progress_listener()` follow a test from anywhere.
- The side that does not control a speed test can ask the controlling side to forward its progress. Older peers keep working and only send the result.
- `punchy chat` and `/top` draw a live line per method with a bar and running numbers, then print the top 5 and the pick. Without a terminal they print plain lines.

### Changed

- `rich>=13.3` is a new dependency. Only the CLI display imports it, so `import punchy` does not load it.

## [0.2.0] - 2026-12-28

### Breaking

- QUIC, WebRTC and mDNS are core. `aioquic`, `aiortc` and `zeroconf` are required dependencies, and the `quic`, `webrtc`, `mdns` and `wifidirect` extras are gone (`all` is now `qr`, `acoustic` and `uvloop`).
- `Config.quic` and `Config.webrtc` default to `True`, so `Link()` races the QUIC, WebRTC and Bonjour methods with no arguments. Pass `quic=False` or `webrtc=False` to turn them off.
- The QUIC and WebRTC modules moved from `punchy.extras` to `punchy.quic` and `punchy.webrtc`.
- The Wi-Fi Direct method and `punchy.extras.wifidirect` are removed (54 methods remain).

### Added

- `Config.debug` (`True`, a level or a `Logger`) logs candidates, NAT and router results, each method's result and time, speed tests, ranking, path switches, failover and recovery under the `punchy` logger.
- Speed tests measure both directions on each method, one after the other, and rank by the slower one. `SpeedResult` and `MethodSpeed` gain `up_mbps` and `down_mbps`.
- `punchy chat` runs the shared speed test after connecting and prints the top 5 methods and the pick before the chat starts. `/top` runs it again from either side.

### Fixed

- Only the controlling side runs a speed test, so both peers agree on the active path and on `top()`. A call on the other side, or a call made while a test runs, joins the same round. Peers that predate this fall back to the old one-way test.
- QUIC, WebRTC and the WebRTC offer load in the background and never delay the offer or the first path.
- pyOpenSSL is pinned below 26.5 on Python 3.10, where aiortc 1.15 stalls in the DTLS handshake with it.
- An intermittent test failure when pinning QUIC and WebRTC paths, and a mypy error in `UdpMux.on_packet`.

## [0.1.0] - 2026-12-28

Initial release.

- `Link` API: each side makes an offer, and `connect()` races every connection method at once (LAN, IPv6, LAN discovery, UPnP, NAT-PMP and PCP port mapping, UDP and TCP hole punching, port prediction, birthday probing, TLS, HTTP and WebSocket wrappers, TURN and an opt-in relay).
- Encrypted UDP and TCP paths (X25519, HKDF-SHA256, ChaCha20-Poly1305 or AES-256-GCM) with a selective-ack ARQ for the reliable channel and native datagrams.
- Speed tests on every working method, a move to the fastest, and failover to the next path without losing data.
- Optional PSK and Ed25519 identities, and a short authentication string to compare out of band.
- Signaling helpers (manual, callback, in-memory, LAN and rendezvous), rendezvous and relay servers, and the `punchy` command (`doctor`, `methods`, `chat`, `rendezvous`, `relay`, `bench`).
- Optional extras: QUIC, WebRTC, mDNS, Wi-Fi Direct, QR codes and acoustic signaling.
- Unit tests, a loopback end-to-end test per method, and a benchmark script.

[0.4.2]: https://pypi.org/project/punchy/0.4.2/
[0.4.1]: https://pypi.org/project/punchy/0.4.1/
[0.4.0]: https://pypi.org/project/punchy/0.4.0/
[0.3.3]: https://pypi.org/project/punchy/0.3.3/
[0.3.2]: https://pypi.org/project/punchy/0.3.2/
[0.3.1]: https://pypi.org/project/punchy/0.3.1/
[0.3.0]: https://pypi.org/project/punchy/0.3.0/
[0.2.0]: https://pypi.org/project/punchy/0.2.0/
[0.1.0]: https://pypi.org/project/punchy/0.1.0/
