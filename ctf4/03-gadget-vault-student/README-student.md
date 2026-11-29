# 3. Gadget vault (45 points)

**Service:** https://pebble.dcs.gla.ac.uk:5013/

The vault has NX enabled, so a payload must reuse the executable code
already present. `GET /info` gives the supplied gadget addresses, the
overflow offset, and three public constants. The source shows the exact
instructions in each gadget.

Create a ROP chain that:

1. Loads `part_a` into `rdi`.
2. Loads `part_b` into `rsi`.
3. Uses the addition gadget so `rdi` becomes their sum.
4. Loads `token` into `rsi`.
5. Returns into `open_vault`.

Each address and each 64-bit value occupies one eight-byte little-endian
stack slot. Start with padding up to the saved return address. Submit the
returned `GLA{...}` value to CTFd.

Hint: write the intended stack contents on paper first. The sequence is
more useful than trying addresses one at a time.
