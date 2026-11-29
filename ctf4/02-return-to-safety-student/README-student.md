# 2. Return to safety (25 points)

**Service:** https://pebble.dcs.gla.ac.uk:5012/

This binary has NX enabled: injected input cannot be executed as new
machine code. It also has a deliberately fixed code layout for this
teaching exercise. The service reveals its non-secret function address
and the distance to the saved return address through `GET /info`.

Use the supplied `client.py` on Windows. Construct a byte string that
fills the local buffer and replaces the saved return address with the
address of the existing `win` function. Send it to `POST /run` as
`payload_hex`.

Submit the returned `GLA{...}` value to CTFd.

Hint: this is a `ret2win` exercise. The overwritten value is an address,
so use `p64(address)` rather than typing its hexadecimal characters.
