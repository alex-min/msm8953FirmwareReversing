# endpoint (mainline dwc3_ep0_xfernotready: DEPEVT_STATUS_CONTROL_STATUS
# arms the status on the event's endpoint, opposite of ep0_expect_in).
if self._phase == "idle" and ep == 0:
    # This is a data transfer on ep0 (the r7=5 case)
    self._phase = "data"
    ok = self._complete(uc, ep, trb, status=DEPEVT_STATUS_SHORT)
    if ok:
        self._phase = "status"
        self._signals.append((1, DEPEVT_STATUS_CONTROL_STATUS))  # ep0 status phase
elif self._phase == "data":
    ok = self._complete(uc, ep, trb, status=DEPEVT_STATUS_SHORT)
    if ok:
        self._phase = "status"
        self._signals.append((1 - self._data_dir, DEPEVT_STATUS_CONTROL_STATUS))
elif self._phase == "status":
    self._complete(uc, ep, trb, status=0)
    self._phase = "idle"