"""Optional pieces, each behind its own pip extra and imported only when used.

* :mod:`punchy.extras.quic`: QUIC on the punched UDP socket (``punchy[quic]``, aioquic).
* :mod:`punchy.extras.webrtc`: WebRTC data channels (``punchy[webrtc]``, aiortc).
* :mod:`punchy.extras.qr`: offers and tokens as QR codes (``punchy[qr]``, segno).
* :mod:`punchy.extras.acoustic`: offers or short secrets over sound (``punchy[acoustic]``).
* :mod:`punchy.extras.wifidirect`: Wi-Fi Direct groups on Windows (``punchy[wifidirect]``).

Bonjour (mDNS/DNS-SD) uses ``punchy[mdns]`` (zeroconf) from the core when installed.
"""
