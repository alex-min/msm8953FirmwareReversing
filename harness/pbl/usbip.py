"""USB/IP export server for the emulated dwc3 device.

The laptop is the USB/IP *client*: `vhci-hcd` + `usbip attach -r HOST -b 1-1`
makes `/dev/bus/usb/...` appear there, and ordinary USB tools (lsusb, qdl, a
sahara client) talk to it.  This module is the *server* half of
Documentation/usb/usbip_protocol.rst: it answers OP_REQ_DEVLIST and
OP_REQ_IMPORT, then exchanges the URB stream.

Wire format (drivers/usb/usbip/usbip_common.h, all fields big-endian):

    usbip_header_basic (20)  command seqnum devid direction ep
    cmd_submit (28)          flags len start_frame num_packets interval setup[8]
    ret_submit (20)          status actual_length start_frame num_packets error_count
    cmd_unlink (4 + 24 pad)  unlink_seqnum
    ret_unlink (4 + 24 pad)  status

    CMD_SUBMIT from the host -> the model; RET_SUBMIT back once the emulated
    device has finished the transfer; an IN reply carries `actual_length`
    payload bytes right after the 48-byte header.

Threading: the socket code runs in its own threads; the Unicorn emulator owns
the dwc3 model.  `HostBridge` is the lock-protected hand-off - the server
threads `submit()` URBs and the model (on the emulator thread) `take()`s and
`complete()`s them.  Nothing in the socket threads touches Unicorn memory.
"""

import socket
import struct
import threading
from collections import deque

from .output import log

USBIP_VERSION = 0x0111

OP_REQUEST = 0x80 << 8
OP_REPLY = 0x00 << 8
OP_REQ_DEVLIST = OP_REQUEST | 0x05
OP_REP_DEVLIST = OP_REPLY | 0x05
OP_REQ_IMPORT = OP_REQUEST | 0x03
OP_REP_IMPORT = OP_REPLY | 0x03

USBIP_CMD_SUBMIT = 0x0001
USBIP_CMD_UNLINK = 0x0002
USBIP_RET_SUBMIT = 0x0003
USBIP_RET_UNLINK = 0x0004

USBIP_DIR_OUT = 0
USBIP_DIR_IN = 1

# USB_SPEED_HIGH (include/uapi/linux/usb/ch9.h); the vhci tool picks the
# high-speed port class from this field in OP_REP_DEVLIST.
USBIP_SPEED_HIGH = 3

# struct usbip_usb_device / usbip_usb_interface (tools/usb/usbip/libsrc).
# SYSFS_PATH_MAX=256, SYSFS_BUS_ID_SIZE=32 -> 312 bytes per device.
DEV_FMT = "!256s32sIIIHHHBBBBBB"
IF_FMT = "!4B"
# struct usbip_header is fixed 48 bytes: 20 basic + 28 union (cmd_submit is
# the largest member at 28; ret_submit is 20 + 8 padding).
BASIC_FMT = "!5I"
CMD_SUBMIT_FMT = "!Iiiii8s"
RET_SUBMIT_FMT = "!iiiii"
RET_UNLINK_FMT = "!i"
HEADER_SIZE = 48


def _recv_exact(sock, n):
    """Read exactly n bytes, or return None if the peer closed first."""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


class Urb:
    """One USB request from the host: a USBIP_CMD_SUBMIT PDU."""

    __slots__ = ("seqnum", "direction", "ep", "length", "setup", "data", "link", "cancelled")

    def __init__(self, seqnum, direction, ep, length, setup, data, link):
        self.seqnum = seqnum
        self.direction = direction  # USBIP_DIR_IN / USBIP_DIR_OUT
        self.ep = ep  # endpoint number, 0..15
        self.length = length  # transfer_buffer_length
        self.setup = setup  # 8-byte SETUP packet (control URBs only)
        self.data = data  # OUT payload (empty for IN)
        self.link = link
        self.cancelled = False

    def __repr__(self):
        kind = "IN" if self.direction == USBIP_DIR_IN else "OUT"
        return f"URB(seq={self.seqnum} ep={self.ep} {kind} len={self.length})"


class Link:
    """One USB/IP connection once OP_REQ_IMPORT has succeeded."""

    def __init__(self, sock):
        self.sock = sock
        self._lock = threading.Lock()

    def send(self, blob):
        with self._lock:
            self.sock.sendall(blob)

    def send_ret_submit(self, urb, status, actual_length, data):
        body = struct.pack(RET_SUBMIT_FMT, status, actual_length, 0, 0, 0) + b"\0" * 8
        head = struct.pack(BASIC_FMT, USBIP_RET_SUBMIT, urb.seqnum, 0, 0, 0) + body
        self.send(head + data)

    def send_ret_unlink(self, seqnum, status):
        body = struct.pack(RET_UNLINK_FMT, status) + b"\0" * 24
        head = struct.pack(BASIC_FMT, USBIP_RET_UNLINK, seqnum, 0, 0, 0) + body
        self.send(head)


class HostBridge:
    """Thread-safe queue of host URBs shared by the server and the model."""

    def __init__(self):
        self._lock = threading.Lock()
        self._control = deque()  # ep 0 URBs, in submission order
        self._bulk = {}  # (ep, direction) -> deque[Urb]
        self._live = {}  # seqnum -> Urb (not yet answered)
        self.attached = False
        self.log = True  # set False for quiet runs

    # --- called by the USB/IP server thread -------------------------------
    def submit(self, urb):
        with self._lock:
            self._live[urb.seqnum] = urb
            if urb.ep == 0:
                self._control.append(urb)
            else:
                self._bulk.setdefault((urb.ep, urb.direction), deque()).append(urb)
        if self.log:
            setup = f" setup={urb.setup.hex()}" if urb.ep == 0 else ""
            log(f"  usbip -> {urb}{setup}")

    def unlink(self, link, seqnum):
        with self._lock:
            urb = self._live.pop(seqnum, None)
            if urb is not None:
                urb.cancelled = True
        # -ECONNRESET when the URB was still pending, 0 if it had already
        # completed (kernel conventions in vhci_rx.c).
        link.send_ret_unlink(seqnum, -104 if urb is not None else 0)

    # --- called by the dwc3 model (emulator thread) ------------------------
    def has_control(self):
        with self._lock:
            return any(not u.cancelled for u in self._control)

    def take_control(self):
        with self._lock:
            while self._control:
                urb = self._control.popleft()
                if not urb.cancelled:
                    return urb
        return None

    def take_bulk(self, ep, direction):
        with self._lock:
            queue = self._bulk.get((ep, direction))
            while queue:
                urb = queue.popleft()
                if not urb.cancelled:
                    return urb
        return None

    def complete(self, urb, status=0, actual_length=0, data=b""):
        with self._lock:
            self._live.pop(urb.seqnum, None)
            cancelled = urb.cancelled
        if cancelled:
            return
        payload = data if urb.direction == USBIP_DIR_IN else b""
        urb.link.send_ret_submit(urb, status, actual_length, payload)
        if self.log:
            log(f"  usbip <- {urb} status={status} actual={actual_length}")


class UsbipServer:
    """TCP listener on `port` exporting one device (busid `busid`)."""

    def __init__(self, bridge, port=3240, busid="1-1", vid=0x05C6, pid=0x9008):
        self.bridge = bridge
        self.port = port
        self.busid = busid
        self.vid = vid
        self.pid = pid
        self.busnum = 1
        self.devnum = 1
        self.speed = USBIP_SPEED_HIGH
        self.bcd_device = 0x0100
        self.dev_class = 0
        self.dev_subclass = 0
        self.dev_protocol = 0
        self.config_value = 1
        self.num_configs = 1
        self.num_interfaces = 1
        self.path = "/sys/devices/platform/usbip/1-1"
        self._sock = None
        self._thread = None

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", self.port))
        self._sock.listen(4)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name="usbip-accept")
        self._thread.start()
        log(f"  usbip: exporting {self.vid:04x}:{self.pid:04x} busid {self.busid} on TCP {self.port}")
        log(f"  usbip: on the host run   usbip attach -r <this-host> -b {self.busid}")

    def _accept_loop(self):
        while True:
            try:
                conn, addr = self._sock.accept()
            except OSError:
                return
            threading.Thread(
                target=self._on_conn, args=(conn, addr), daemon=True, name="usbip-conn"
            ).start()

    # --- protocol ---------------------------------------------------------
    def _device_bytes(self):
        return struct.pack(
            DEV_FMT,
            self.path.encode()[:255],
            self.busid.encode()[:31],
            self.busnum,
            self.devnum,
            self.speed,
            self.vid,
            self.pid,
            self.bcd_device,
            self.dev_class,
            self.dev_subclass,
            self.dev_protocol,
            self.config_value,
            self.num_configs,
            self.num_interfaces,
        )

    def _interface_bytes(self):
        # bInterfaceClass/SubClass/Protocol, pad -- Sahara's vendor-specific
        # interface; only used by the devlist reply.
        return struct.pack(IF_FMT, 0xFF, 0xFF, 0xFF, 0)

    def _send_devlist(self, link):
        head = struct.pack("!HHI", USBIP_VERSION, OP_REP_DEVLIST, 0)
        link.send(head + struct.pack("!I", 1))
        link.send(self._device_bytes())
        link.send(self._interface_bytes())

    def _send_import(self, link, ok):
        status = 0 if ok else 1
        head = struct.pack("!HHI", USBIP_VERSION, OP_REP_IMPORT, status)
        link.send(head + (self._device_bytes() if ok else b""))

    def _on_conn(self, conn, addr):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        link = Link(conn)
        try:
            head = _recv_exact(conn, 8)
            if head is None:
                return
            version, code, status = struct.unpack("!HHI", head)
            if code == OP_REQ_DEVLIST:
                self._send_devlist(link)
            elif code == OP_REQ_IMPORT:
                busid = _recv_exact(conn, 32)
                wanted = busid.rstrip(b"\0").decode("ascii", "replace") if busid else ""
                ok = wanted == self.busid
                self._send_import(link, ok)
                if not ok:
                    log(f"  usbip: import request for unknown busid {wanted!r}")
                    return
                self.bridge.attached = True
                log(f"  usbip: client attached from {addr[0]}:{addr[1]}")
                self._urb_loop(link)
            else:
                log(f"  usbip: unknown op code {code:#06x}")
        except OSError as exc:
            log(f"  usbip: connection error: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass
            log(f"  usbip: client {addr[0]}:{addr[1]} disconnected")

    def _urb_loop(self, link):
        conn = link.sock
        while True:
            hdr = _recv_exact(conn, HEADER_SIZE)
            if hdr is None:
                return
            command, seqnum, devid, direction, ep = struct.unpack(BASIC_FMT, hdr[:20])
            if command == USBIP_CMD_SUBMIT:
                flags, length, start_frame, num_packets, interval = struct.unpack(
                    "!Iiiii", hdr[20:40]
                )
                setup = hdr[40:48]
                data = b""
                if direction == USBIP_DIR_OUT and length > 0:
                    data = _recv_exact(conn, length)
                    if data is None:
                        return
                urb = Urb(seqnum, direction, ep, length, setup, data, link)
                self.bridge.submit(urb)
            elif command == USBIP_CMD_UNLINK:
                unlink_seqnum = struct.unpack("!I", hdr[20:24])[0]
                self.bridge.unlink(link, unlink_seqnum)
            else:
                log(f"  usbip: unknown URB command {command}")
                return
