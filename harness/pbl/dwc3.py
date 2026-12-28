"""dwc3 device controller: 0x0700c000 (core), 0x070f8000/0x070fc000 (glue).

Register offsets come from linux/drivers/usb/dwc3/core.h and the event
semantics from gadget.c/ep0.c.  The PBL's own decoder at 0x1137bc uses the
same event-word layout, which is what makes the two checkable against each
other:

    bit 0        is_devspec -- 0 = endpoint event, 1 = device event
    bits 7:1     event class; must read 0 for a plain device event
    bits 11:8    device event code (DWC3_DEVICE_EVENT_*)
    bits 5:1     endpoint number = phys * 2 + dir   (dir 1 = IN)   [ep events]
    bits 9:6     endpoint event (DWC3_DEPEVT_*)                    [ep events]
    bits 15:12   status                                            [ep events]
    bits 31:16   parameters (EPCMDCMPLT: command code at bits 27:24)

Registers are plain memory: seeded once at install(), then the guest's own
stores *are* the state, so read-modify-write sequences behave and no read
hook has to race the load that triggered it (see model.py).  The model only
layers behaviour on top of that -- DEPCMD capture, and the connect handshake
(bus reset + connect-done) once the guest sets DCTL.RUN_STOP, which is the
event pair the core posts after the pull-up.
"""

import struct

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

from .model import Model
from .output import log

# The PBL's event-buffer struct: word 0 = ring base, word 1 = the consumer's
# byte offset (lpos).  Its address is the literal at 0x113ee4, which the
# dispatcher loads with `ldr r5, [pc, #0x700]` at 0x1137dc.
EVT_STRUCT = 0x00205910

# The dedicated ep0 *setup* TRB.  mainline keeps dwc->ep0_trb apart from the
# per-endpoint transfer TRBs because SETUP bytes overwrite its first 8 bytes;
# the PBL arms this same address for every setup read (p1 of the first
# STARTTRANSFER, observed at 0x1148b4), which is what lets the model tell a
# setup arm from a data-stage arm.
SETUP_TRB = 0x002093A0

# core.h offsets relative to the register block base (dtsi: usb@7000000
# reg = <0x07000000 0xfa000>, so the driver's dwc->regs is 0x07000000 and
# DSTS lands at 0x0700c70c, GEVNTCOUNT at 0x0700c40c, ...).
DWC3_BASE = 0x07000000
REG_LO = 0xC000
REG_HI = 0xD000

# core.h offsets relative to DWC3_BASE
GCTL = 0xC110
GSNPSID = 0xC120
GUSB2PHYCFG = 0xC200
GUSB3PIPECTL = 0xC2C0
GEVNTADRLO = 0xC400
GEVNTADRHI = 0xC404
GEVNTSIZ = 0xC408
GEVNTCOUNT = 0xC40C
DCFG = 0xC700
DCTL = 0xC704
DSTS = 0xC70C
DEP_BASE = 0xC800
DEP_END = 0xCA00

DCTL_RUN_STOP = 1 << 31
DEPCMD_CMDACT = 1 << 10
DEPCMD_CMDIOC = 1 << 8
DEPCMD_SETSTALL = 4
DEPCMD_STARTTRANSFER = 6

# device event codes ("type", bits 11:8)
DEVT_DISCONNECT = 0
DEVT_RESET = 1
DEVT_CONNECT_DONE = 2
DEVT_LINK_STATUS_CHANGE = 3

# endpoint events (bits 9:6)
DEPEVT_XFERCOMPLETE = 1
DEPEVT_XFERINPROGRESS = 2
DEPEVT_XFERNOTREADY = 3
DEPEVT_EPCMDCMPLT = 7

# status nibble (bits 15:12) -- within XferComplete
DEPEVT_STATUS_SHORT = 2  # BIT(1): short packet, not TRBSTS
# status nibble -- within XferNotReady on ep0
DEPEVT_STATUS_CONTROL_DATA = 1
DEPEVT_STATUS_CONTROL_STATUS = 2

# DEPCMD command codes (bits 3:0)
DEPCMD_NAMES = {
    1: "SETEPCONFIG",
    2: "SETTRANSFRESOURCE",
    3: "GETEPSTATE",
    4: "SETSTALL",
    5: "CLEARSTALL",
    6: "STARTTRANSFER",
    7: "UPDATETRANSFER",
    8: "ENDTRANSFER",
    9: "DEPSTARTCFG",
}

# glue blocks the PBL also pokes (0x070f8808/10/30, 0x070fc000): they are
# outside the core page and the harness auto-maps them as inert scratch.

# A safety rail while the responder is still hand-written: an arm -> complete
# loop that the PBL keeps re-arming would otherwise spin forever inside one
# instruction budget, and a real host would be gated by the host's own queue.
MAX_COMPLETIONS = 64


def dev_event(code, info=0):
    """A device event word: is_devspec | class 0 | code at bits 11:8."""
    return 1 | ((code & 0xF) << 8) | ((info & 0x1FF) << 16)


def ep_event(endpoint, event, status=0, params=0):
    """An endpoint event word (is_devspec clear)."""
    return (
        ((endpoint & 0x1F) << 1)
        | ((event & 0xF) << 6)
        | ((status & 0xF) << 12)
        | ((params & 0xFFFF) << 16)
    )


class Dwc3(Model):
    """Device-mode dwc3 plus the host side of its connect handshake."""

    name = "dwc3"

    def __init__(self, base=DWC3_BASE, speed=0, auto_connect=True):
        self.base = base
        self.speed = speed  # DSTS[2:0]: 0 = HIGH, 1 = FULL
        self.auto_connect = auto_connect
        self.ep_cmds = []  # (pc, ep, cmd, param0, param1, param2)
        self.events = []  # (kind, word, ring address)
        self.setup_log = []  # (packet8, event word, trb address)
        self.completions = []  # (ep register index, trb, event word)
        self._completions = 0
        self.reads = {}  # offset -> count
        self.trbs = {}  # ep -> TRB address from the last STARTTRANSFER
        # A real host's control-transfer sequence for a Qualcomm Sahara device.
        # The PBL serves the descriptor *contents* itself (GET_DESCRIPTOR is
        # answered straight out of its own RAM, see 0x111994), so the model only
        # owes the requests -- each one is delivered when the guest re-arms the
        # setup TRB, which is how the PBL asks for the next packet.
        self.setup_queue = [
            bytes([0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x40, 0x00]),  # GET_DESCRIPTOR device, 64
            bytes([0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00]),  # GET_DESCRIPTOR device, 18
            bytes([0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0x09, 0x00]),  # GET_DESCRIPTOR config, 9
            bytes([0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0xFF, 0x00]),  # GET_DESCRIPTOR config, full
            bytes([0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),  # SET_ADDRESS 1
            bytes([0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00]),  # GET_DESCRIPTOR device, 18
            bytes([0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0xFF, 0x00]),  # GET_DESCRIPTOR config, full
            bytes([0x00, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),  # SET_CONFIGURATION 1
        ]
        self.auto_setup = True
        self._connected = False
        self._cmdact = None  # DEPCMD register whose CMDACT must clear
        self._deferred = []  # events posted before the ring was programmed
        self._pending_setup = False
        self._setup_sent = False
        self._gate = None  # ring slot setup may be delivered at (set by connect)
        # Host side of a control transfer, driven by what the PBL does.  The
        # PBL's ep0 stack (FUN_00112bc0 + FUN_001110c0 + FUN_00114568) runs the
        # full three-phase protocol only when the data-phase completion carries
        # nonzero status bits (`tst r0,#0xf000` at 0x112c9c): that arm is the
        # one that calls FUN_00113144 -- the only writer that clears an
        # endpoint object's armed state (ep_obj+4 == 2, which FUN_00112310
        # refuses to re-arm) -- and moves the state machine to 6, where the
        # status-phase XferNotReady is accepted (0x112e6c: ctx+0xa0 != dir).
        # A zero-status data completion takes the state-1 shortcut and leaves
        # the data endpoint armed, so every later data-stage request stalls;
        # the model therefore reports data phases as short transfers, like the
        # controller does whenever the host's wLength outruns the descriptor.
        # Signals are released one per GEVNTCOUNT acknowledge: the dispatcher
        # acks an event only after dispatching it, so each ack is "the PBL has
        # finished with the event the host reacted to".
        self._signals = []  # (endpoint, status) XferNotReady still owed by the host
        self._pending_signal = None  # released at the last ack, posted next boundary
        self._phase = "idle"  # which STARTTRANSFER the PBL owes next: data|status
        self._data_dir = 0  # data-stage direction of the current transfer
        # Bulk endpoints (phys >= 1) carry the Sahara protocol: the PBL
        # transmits its packets on the bulk IN and receives the host's on the
        # bulk OUT.  The model plays the host: an IN arm means "the host read
        # that buffer" (complete at once, record the bytes for the report);
        # an OUT arm means "the host is sending the next packet", so the
        # queued bytes are written into the TRB's buffer before completing.
        # The first packet the PBL waits for is the Sahara HELLO handshake
        # reply: cmd 0x02, length 0x30, status 0 (see 0x105cbc's validator).
        self.host_packets = [
            struct.pack("<III", 2, 0x30, 0) + b"\x00" * 36,  # HELLO_RESP
        ]
        self.ep_buffer = {}  # ep -> buffer address
        self.ep_length = {}  # ep -> length
        self.device_packets = []  # what the PBL has sent, in order
        self.bulk_log = []  # (ep, trb, buffer, length, direction)
        self._count = 0  # unconsumed event bytes; guest writes ack it down
        self._ack_pending = False
        self._pos = 0  # model's write cursor inside the ring
        self._ring_base = 0  # ring base the cursor belongs to
        # Optional USB/IP host (see usbip.py).  When set, the host side of
        # every transfer comes from a real USB/IP client (vhci-hcd on the
        # laptop) instead of the canned setup_queue/host_packets above.
        self.host = None
        self._armed_setup = False  # the PBL armed the setup TRB, awaits a SETUP
        self._armed_bulk = {}  # ep index -> trb; STARTTRANSFER armed awaiting a URB
        self._ctrl_urb = None  # host control URB currently being served
        self._ctrl_data = b""  # its data stage (IN response / OUT bytes written)

    # --- wiring -----------------------------------------------------------
    def install(self, uc):
        lo, hi = self.base + REG_LO, self.base + REG_HI
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write, begin=lo, end=hi - 1)
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read, begin=lo, end=hi - 1)
        # DSTS.SPEED is the one word that must not read back as an illegal
        # value: 0x1137bc rejects anything above 4 with pbl_usb.c code 0x81.
        uc.mem_write(self.base + DSTS, struct.pack("<I", self.speed & 7))

    @property
    def pending(self):
        # True whenever before_instruction has work: a host to pump every
        # boundary, or any fixup staged by a hook. Mirrors the branches below.
        return (
            self.host is not None
            or self._ack_pending
            or self._cmdact is not None
            or self._pending_signal is not None
            or bool(self._deferred)
            or (self._pending_setup and self.auto_setup and not self._setup_sent)
        )

    def before_instruction(self, uc):
        if self._ack_pending:
            # The guest's GEVNTCOUNT store has landed; put the model's count
            # back so the next read sees the post-acknowledge value.
            self._ack_pending = False
            uc.mem_write(self.base + GEVNTCOUNT, struct.pack("<I", self._count & 0xFFFC))
        # The guest's DEPCMD store lands after our hook; clear CMDACT now, the
        # way the hardware does when the command has been taken.
        if self._cmdact is not None:
            off, self._cmdact = self._cmdact, None
            addr = self.base + off
            cur = self._rd(uc, addr)
            uc.mem_write(addr, struct.pack("<I", cur & ~DEPCMD_CMDACT))
        if self._pending_setup and self.auto_setup and not self._setup_sent:
            # The guest arms ep0 before it pulls up, so the setup must wait
            # until it has actually consumed RESET + CONNECT_DONE -- otherwise
            # it reaches the ep0 state machine first and is decoded as if the
            # bus had not been reset yet.
            base, size = self._consumer(uc)
            if base and self._guest_pos(uc) % size == self._gate:
                self._pending_setup = False
                self._setup_sent = True
                self._deliver_next(uc)
        if self._pending_signal is not None:
            # The XferNotReady the host owes for the event the PBL has just
            # finished dispatching: the data-phase start (state 4 -> 5, the
            # STARTTRANSFER at 0x112de8) or the status-phase start (state 3/6
            # -> arm at 0x112f10).  Posted at the boundary so it never races
            # the GEVNTCOUNT store that triggered it.
            ep, status = self._pending_signal
            self._pending_signal = None
            self.post(uc, "not-ready", ep_event(
                endpoint=ep, event=DEPEVT_XFERNOTREADY, status=status))
        if self._deferred and self._consumer(uc)[0]:
            for kind, word in self._deferred:
                self._push(uc, kind, word)
            self._deferred.clear()
        if self.host is not None:
            self._pump_host(uc)

    # --- hooks ------------------------------------------------------------
    def _on_read(self, uc, access, address, size, value, _user):
        off = address - self.base
        if REG_LO <= off < REG_HI:
            self.reads[off] = self.reads.get(off, 0) + 1

    def _on_write(self, uc, access, address, size, value, _user):
        off = address - self.base
        if not REG_LO <= off < REG_HI:
            return
        if DEP_BASE <= off < DEP_END and (off & 0xF) == 0xC:
            self._ep_cmd(uc, off, value)
        elif off == GEVNTCOUNT:
            # A write acknowledges `value` bytes of event data: mainline
            # writes back the whole count it just cached, the PBL writes 4
            # after each 4-byte event it drains.  The guest's store lands
            # after this hook, so remember it and re-sync on the next
            # instruction boundary (see model.py on hook ordering).
            self._count = max(0, self._count - (value & 0xFFFC))
            self._ack_pending = True
            if self._signals:
                # One host reaction per acknowledged event: whatever the PBL
                # just finished dispatching decides what the host does next.
                self._pending_signal = self._signals.pop(0)
        elif off == DCTL and (value & DCTL_RUN_STOP) and not self._connected:
            self._connected = True
            if self.auto_connect:
                self.connect(uc)

    def _ep_cmd(self, uc, off, value):
        ep = (off - DEP_BASE) >> 4
        blk = self.base + DEP_BASE + ep * 0x10
        cmd = value & 0xF
        p0, p1, p2 = (self._rd(uc, blk + 8), self._rd(uc, blk + 4), self._rd(uc, blk))
        self.ep_cmds.append((uc.reg_read(UC_ARM_REG_PC), ep, cmd, p0, p1, p2))
        self._cmdact = off
        if cmd != DEPCMD_STARTTRANSFER:
            if cmd == DEPCMD_SETSTALL and ep == 0 and self.host is not None:
                # The gadget stalled ep0 (e.g. unsupported string descriptor):
                # the host's control URB ends with -EPIPE (STALL on the wire).
                if self.host.log:
                    log("  usbip: ep0 SETSTALL -> control URB -EPIPE")
                self._stall_control()
            return
        # mainline: param0 = upper_32_bits(trb), param1 = lower_32_bits(trb)
        trb = p1 | (p0 << 32)
        self.trbs[ep] = trb
        if self.host is not None and self.host.log:
            log(f"  usbip: STARTTRANSFER ep{ep} trb={trb:#x} phase={self._phase} "
                f"lr={uc.reg_read(UC_ARM_REG_LR):#x} sp={uc.reg_read(UC_ARM_REG_SP):#x}")
        if ep == 0 and trb == SETUP_TRB and not (self.host is not None and self._phase == "status"):
            # ep0 OUT armed on the dedicated setup TRB: the PBL is asking for a
            # SETUP packet.  The first ask has to wait for the connect handshake
            # to have been drained (see before_instruction); every later one is
            # the guest saying it is ready for the next control transfer.
            # mainline reuses ep0_trb for the status stage too (dwc3_ep0_
            # prepare_one_trb), so a SETUP_TRB arm made while the phase is
            # "status" is the status stage -- the phase logic below handles it.
            if self.host is not None:
                self._armed_setup = True
                if self.host.log:
                    log(f"  usbip: setup TRB armed (trb={trb:#x})")
                return
            if not self._setup_sent:
                self._pending_setup = True
            else:
                self._deliver_next(uc)
            return
        if self.host is None and not self._setup_sent:
            return
        if ep >= 2:
            if self.host is not None:
                # USB/IP host: pair this arm with a host URB if one is queued,
                # otherwise leave it armed and service it in before_instruction.
                self._armed_bulk[ep] = trb
                self._serve_bulk(uc, ep)
                return
            # A bulk arm is the Sahara transport moving a whole packet: the
            # TRB's first word is the buffer and its size word the length
            # (PBL layout: +0 buffer, +8 size, +0xc ctrl).
            buf = self._rd(uc, trb)
            length = self._rd(uc, trb + 8) & 0xFFFFFF
            if ep & 1:  # IN: the host reads what the PBL is sending
                data = bytes(uc.mem_read(buf, length)) if buf and length else b""
                self.device_packets.append(data)
                self.bulk_log.append((ep, trb, buf, "in", data))
                self._complete(uc, ep, trb)
            else:  # OUT: the host delivers the next queued packet
                data = self.host_packets.pop(0) if self.host_packets else b""
                if data and buf:
                    uc.mem_write(buf, data[:length])
                self.bulk_log.append((ep, trb, buf, "out", data[:length] if length else data))
                self._complete(uc, ep, trb)
            return
        # Any other armed transfer is the PBL starting the phase the host
        # signalled.  The buffer and length are the PBL's own (it points the
        # TRB at its descriptor in RAM), so the model owes it the completion
        # event -- plus the next host signal, because a control transfer's
        # data phase is followed by its status phase on the opposite
        # endpoint (mainline dwc3_ep0_xfernotready: DEPEVT_STATUS_CONTROL_STATUS
        # arms the status on the event's endpoint, opposite of ep0_expect_in).
        if self._phase == "data":
            if self.host is not None:
                self._capture_data_stage(uc, trb)
            ok = self._complete(uc, ep, trb, status=DEPEVT_STATUS_SHORT)
            if ok:
                self._phase = "status"
                self._signals.append((1 - self._data_dir, DEPEVT_STATUS_CONTROL_STATUS))
        elif self._phase == "status":
            self._complete(uc, ep, trb, status=0)
            self._phase = "idle"
            if self.host is not None:
                self._finish_control()

    # --- host side --------------------------------------------------------
    def connect(self, uc):
        """What the host does after the pull-up: bus reset, then connect-done."""
        self.post(uc, "reset", dev_event(DEVT_RESET))
        self.post(uc, "connect-done", dev_event(DEVT_CONNECT_DONE))
        # Next free slot: setup may only be delivered once the guest's read
        # position has reached it, i.e. after both handshake events are done.
        self._gate = self._pos
        # The PBL expects a HELLO_RESP packet (cmd 0x02, length 0x30) to proceed.
        # Add it to the host_packets so the RX path can consume it.
        self.host_packets.append(struct.pack("<III", 2, 0x30, 0) + b"\x00" * 36)

    def _complete(self, uc, ep, trb, status=0):
        """Post the XferComplete an armed transfer is waiting for.

        `ep` is the endpoint register index, which the PBL builds as
        `dir + phys * 2` at 0x114818 -- the same numbering the event word
        carries, so it drops straight into the event's endpoint field.
        `status` is the event's status nibble: data phases complete SHORT
        (see __init__), status phases complete clean.
        """
        if self._completions >= MAX_COMPLETIONS:
            return False
        self._completions += 1
        word = ep_event(endpoint=ep, event=DEPEVT_XFERCOMPLETE, status=status)
        ok = self.post(uc, "complete", word)
        if ok:
            self.completions.append((ep, trb, word))
        return ok

    # --- USB/IP host -------------------------------------------------------
    def _pump_host(self, uc):
        """Pair the host's URBs with the device transfers the PBL has armed."""
        if self._armed_setup and self.host.has_control():
            if self._setup_gate(uc):
                urb = self.host.take_control()
                if urb is not None:
                    self._armed_setup = False
                    self._setup_sent = True
                    self._ctrl_urb = urb
                    if self.host.log:
                        log(f"  usbip: delivering setup {urb.setup.hex()} (seq={urb.seqnum})")
                    self.deliver_setup(uc, urb.setup)
            elif self.host.log and not getattr(self, "_gate_warned", False):
                self._gate_warned = True
                base, size = self._consumer(uc)
                log(f"  usbip: setup armed, host URB queued, but gate closed: "
                    f"guest={self._guest_pos(uc) % size if size else -1:#x} gate={self._gate}")
        if self._armed_bulk:
            for ep in list(self._armed_bulk):
                self._serve_bulk(uc, ep)

    def _setup_gate(self, uc):
        """The first SETUP waits until the connect handshake was drained."""
        if self._setup_sent:
            return True
        base, size = self._consumer(uc)
        return bool(base) and self._gate is not None and self._guest_pos(uc) % size == self._gate

    def _serve_bulk(self, uc, ep):
        """Complete a bulk arm against a queued host URB (ep = phys*2 + dir)."""
        urb = self.host.take_bulk(ep >> 1, ep & 1)
        if urb is None:
            return
        trb = self._armed_bulk.pop(ep)
        buf = self._rd(uc, trb)
        length = self._rd(uc, trb + 8) & 0xFFFFFF
        if ep & 1:  # IN: the host reads what the PBL is sending
            n = min(length, urb.length) if urb.length else length
            data = bytes(uc.mem_read(buf, n)) if buf and n else b""
            self.device_packets.append(data)
            self.bulk_log.append((ep, trb, buf, "in", data))
            self.host.complete(urb, status=0, actual_length=len(data), data=data)
        else:  # OUT: the host is sending, write it into the PBL buffer
            data = urb.data[:length]
            if buf and data:
                uc.mem_write(buf, data)
            self.bulk_log.append((ep, trb, buf, "out", data))
            self.host.complete(urb, status=0, actual_length=len(data), data=b"")
        self._complete(uc, ep, trb)

    def _capture_data_stage(self, uc, trb):
        """Take the control data stage's payload: read (IN) or write (OUT)."""
        buf = self._rd(uc, trb)
        n = self._rd(uc, trb + 8) & 0xFFFFFF
        if self._data_dir:  # IN: the PBL's buffer is the response
            self._ctrl_data = bytes(uc.mem_read(buf, n)) if buf and n else b""
        else:  # OUT: write the host's data into the PBL buffer
            data = self._ctrl_urb.data[:n] if self._ctrl_urb is not None else b""
            if buf and data:
                uc.mem_write(buf, data)
            self._ctrl_data = data

    def _finish_control(self):
        """The status stage is done: answer the host's control URB."""
        urb, self._ctrl_urb = self._ctrl_urb, None
        data, self._ctrl_data = self._ctrl_data, b""
        if urb is not None:
            self.host.complete(urb, status=0, actual_length=len(data), data=data)

    def _stall_control(self):
        """ep0 STALL: finish the host's control URB with -EPIPE."""
        urb, self._ctrl_urb = self._ctrl_urb, None
        self._ctrl_data = b""
        self._phase = "idle"
        self._signals.clear()
        if urb is not None:
            self.host.complete(urb, status=-32, actual_length=0, data=b"")

    def _deliver_next(self, uc):
        """Hand the PBL the next SETUP from the host's queue."""
        if not self.setup_queue:
            return False
        self.deliver_setup(uc, self.setup_queue.pop(0))
        return True

    def deliver_setup(self, uc, packet):
        """A host SETUP packet: fill the armed ep0 TRB and post XferComplete.

        mainline dwc3_ep0_inspect_setup() reads the 8 bytes straight off the
        TRB (`ctrl = (void *) dwc->ep0_trb`), and dwc3_ep0_xfer_complete()
        routes to it only while ep0state is EP0_SETUP_PHASE -- which is the
        state the PBL's ctx+0xa1==1 corresponds to.  So the delivery is the
        8 bytes in RAM plus one endpoint event on ep0 OUT.
        """
        trb = self.trbs.get(0)
        if not trb:
            return False
        packet = bytes(packet[:8]).ljust(8, b"\0")
        uc.mem_write(trb, packet)
        wLength = struct.unpack("<H", packet[6:8])[0]
        # Three-phase transfer when the setup asked for data: the data stage
        # runs on the direction bRequestType declared (ctx+0xa0, from
        # 0x1110dc) and the status stage on the opposite endpoint.  A
        # zero-data request (SET_ADDRESS, SET_CONFIGURATION) is two-phase:
        # the parser tail arms its status IN directly (FUN_001110c0's
        # `iVar6 == 0` arm at 0x1115b8) and only the status XferNotReady is
        # ever owed.
        self._data_dir = (packet[0] >> 7) & 1
        if wLength:
            self._phase = "data"
            self._signals.append((self._data_dir, DEPEVT_STATUS_CONTROL_DATA))
        else:
            self._phase = "status"
            self._signals.append((1, DEPEVT_STATUS_CONTROL_STATUS))
        word = ep_event(endpoint=0, event=DEPEVT_XFERCOMPLETE, status=0)
        ok = self.post(uc, "setup", word)
        self.setup_log.append((packet, trb))
        return ok

    def post(self, uc, kind, word):
        """Queue `word` in the event ring the guest programmed at GEVNT*."""
        if not self._consumer(uc)[0]:
            self._deferred.append((kind, word))
            return False
        return self._push(uc, kind, word)

    def _push(self, uc, kind, word):
        # The consumer's position lives in the PBL's own struct.  Several events
        # can be posted before the guest gets to move it (the model posts the
        # data-stage completion from inside the DEPCMD hook, i.e. mid-dispatch),
        # so the cursor may only be rebased when the consumer has actually
        # passed it -- which means it drained everything queued and then some,
        # i.e. a fresh or re-initialised buffer.
        base, size = self._consumer(uc)
        if not base:
            return False
        guest_pos = self._rd(uc, EVT_STRUCT + 4) % size
        if base != self._ring_base or (guest_pos - self._pos) % size < size // 2:
            self._ring_base, self._pos = base, guest_pos
        addr = base + self._pos
        uc.mem_write(addr, struct.pack("<I", word))
        self._pos = (self._pos + 4) % size
        self._count += 4
        uc.mem_write(self.base + GEVNTCOUNT, struct.pack("<I", self._count & 0xFFFC))
        self.events.append((kind, word, addr))
        return True

    def _consumer(self, uc):
        base = self._rd(uc, self.base + GEVNTADRLO) | (self._rd(uc, self.base + GEVNTADRHI) << 32)
        size = self._rd(uc, self.base + GEVNTSIZ) & 0xFFF
        return (base, size) if base and size >= 4 else (0, 0)

    @staticmethod
    def _guest_pos(uc):
        try:
            return struct.unpack("<I", bytes(uc.mem_read(EVT_STRUCT + 4, 4)))[0]
        except Exception:
            return 0

    @staticmethod
    def _rd(uc, address):
        try:
            return struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
        except Exception:
            return 0

    # --- report -----------------------------------------------------------
    def describe(self):
        for packet, trb in self.setup_log:
            yield trb, 1, f"ep0 TRB <= {packet.hex()} ({self.name})"
        for ep, trb, buf, direction, data in self.bulk_log:
            head, more = data[:16].hex(), len(data) > 16
            if direction == "in":
                yield buf, 1, f"bulk IN {len(data)} bytes from {buf:#x}: {head}{'...' if more else ''} ({self.name})"
            else:
                yield buf, 1, f"bulk OUT {len(data)} bytes to {buf:#x}: {head}{'...' if more else ''} ({self.name})"
        for kind, word, addr in self.events:
            yield addr, 1, f"posted {kind} event {word:#010x} ({self.name})"
        for pc, ep, cmd, p0, p1, p2 in self.ep_cmds:
            yield (
                self.base + DEP_BASE + ep * 0x10 + 0xC,
                1,
                f"ep{ep} {DEPCMD_NAMES.get(cmd, cmd)} from {pc:#x} "
                f"p0={p0:#010x} p1={p1:#010x} p2={p2:#010x} ({self.name})",
            )
        for off in (GEVNTCOUNT, DSTS):
            if off in self.reads:
                yield self.base + off, self.reads[off], f"read {off:#x} ({self.name})"
