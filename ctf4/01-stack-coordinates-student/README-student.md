# 1. Stack coordinates (10 points)

**Service:** https://pebble.dcs.gla.ac.uk:5011/

A maintenance binary reads a hex-encoded note into a fixed-size stack
structure. It accepts a request at `POST /run` in this form:

```json
{"payload_hex": "..."}
```

Run `client.py` in Windows IDLE, Command Prompt, or PowerShell to view
`GET /info`. The source is included for study. Work out which bytes are
adjacent to the note buffer, the required offset, and the byte order
needed to set the checkpoint to the value announced by the service.

Submit the returned `GLA{...}` value to CTFd.

Hint: x86-64 uses little-endian integers. `p64()` in the starter client
converts a number to the eight bytes expected by the service.
