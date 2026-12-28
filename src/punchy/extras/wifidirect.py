"""Wi-Fi Direct groups on Windows through WinRT (``pip install punchy[wifidirect]``).

Pass ``WifiDirectTransport()`` in ``Config.transports`` on both sides. Each side advertises
itself (named after its host name, which travels in the offer) and listens for connection
requests. The controlling side finds the other in the Wi-Fi Direct device list, connects (Windows
forms the group, asking the user to confirm the first time), reads the peer's address on the
new link-local network, and dials punchy's TCP listener there. Nothing here needs admin.

Wi-Fi Direct between two Windows PCs (or Windows and Android) only; iPhones do not support it.
Linux needs ``wpa_supplicant`` P2P control with root, which this transport does not attempt.
"""

from __future__ import annotations

import asyncio
import socket
import sys
from typing import Any

from ..transport import ByteTransport, Pipe, StreamPipe


class WifiDirectTransport(ByteTransport):
    """Forms a Wi-Fi Direct group with the peer and carries the link over TCP on it."""

    method = "wifi-direct"
    kind = "tcp"

    def __init__(self, *, discover_time: float = 8.0) -> None:
        if sys.platform != "win32":
            raise RuntimeError("WifiDirectTransport needs Windows (WinRT)")
        self.discover_time = discover_time
        self._publisher: Any = None
        self._listener: Any = None
        self._token: Any = None
        self._devices: list[Any] = []
        self._name = socket.gethostname()
        self.tcp_port = 0

    async def prepare(self) -> dict[str, Any]:
        from winrt.windows.devices.wifidirect import (
            WiFiDirectAdvertisementListenStateDiscoverability,
            WiFiDirectAdvertisementPublisher,
            WiFiDirectConnectionListener,
            WiFiDirectDevice,
        )

        self._publisher = WiFiDirectAdvertisementPublisher()
        self._publisher.advertisement.listen_state_discoverability = (
            WiFiDirectAdvertisementListenStateDiscoverability.NORMAL
        )
        self._publisher.start()
        self._listener = WiFiDirectConnectionListener()
        loop = asyncio.get_running_loop()

        def on_request(_sender: Any, args: Any) -> None:
            req = args.get_connection_request()
            info = req.device_information

            async def accept() -> None:
                dev = await WiFiDirectDevice.from_id_async(info.id)
                if dev is not None:
                    self._devices.append(dev)

            asyncio.run_coroutine_threadsafe(accept(), loop)

        self._token = self._listener.add_connection_requested(on_request)
        return {"name": self._name}

    async def open(self, controlling: bool, peer_info: dict[str, Any] | None) -> Pipe | None:
        if not controlling:
            # the peer connects to us; its TCP path arrives on the listener as tcp-inbound
            await asyncio.sleep(self.discover_time)
            return None
        from winrt.windows.devices.enumeration import DeviceInformation
        from winrt.windows.devices.wifidirect import WiFiDirectDevice, WiFiDirectDeviceSelectorType

        name = (peer_info or {}).get("name")
        port = int((peer_info or {}).get("tcp_port") or 0)
        if not name:
            raise OSError("the peer sent no Wi-Fi Direct name")
        selector = WiFiDirectDevice.get_device_selector(WiFiDirectDeviceSelectorType.ASSOCIATION_ENDPOINT)
        loop = asyncio.get_running_loop()
        end = loop.time() + self.discover_time
        target = None
        while target is None and loop.time() < end:
            for d in await DeviceInformation.find_all_async(selector, None):
                if str(d.name).lower() == str(name).lower():
                    target = d
                    break
            if target is None:
                await asyncio.sleep(1.0)
        if target is None:
            raise OSError(f"Wi-Fi Direct device {name!r} not found")
        dev = await WiFiDirectDevice.from_id_async(target.id)
        if dev is None:
            raise OSError("Wi-Fi Direct connection refused")
        self._devices.append(dev)
        pairs = dev.get_connection_endpoint_pairs()
        if not pairs or not port:
            raise OSError("no address on the Wi-Fi Direct group")
        host = pairs[0].remote_host_name.display_name
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 10.0)
        return StreamPipe(reader, writer)

    async def close(self) -> None:
        try:
            if self._publisher is not None:
                self._publisher.stop()
            if self._listener is not None and self._token is not None:
                self._listener.remove_connection_requested(self._token)
            for d in self._devices:
                d.close()
        except Exception:
            pass
        self._devices.clear()
