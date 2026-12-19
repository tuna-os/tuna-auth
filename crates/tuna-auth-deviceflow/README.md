# tuna-auth-deviceflow

Pure RFC 8628 device-flow logic: no I/O, no HTTP client, no system clock
(the caller passes `SystemTime`).

- `parse_device_authorization` parses the §3.2 response (16 KiB cap, https
  verification URI only).
- `DeviceAuthorization::eidp_mechanism` builds the `eidp` authSelection
  mechanism.
- `Poller` implements the §3.5 polling loop: interval and `slow_down`
  honoured (sticky +5 s), early polls refused, device code expires.

This covers the SECURITY.md device-flow checklist items "polling interval and
`slow_down` honoured" and "the device code expires". ID-token validation is a
later broker slice. The broker wires this in after #3 merges.
