# Replay-window mix-up - 25 points
Service: https://pebble.dcs.gla.ac.uk:5022/

OSCORE detects replays with a Partial IV and replay window. This service authenticates a captured command but tracks duplicates with the wrong field. Fetch /capture, inspect server.py, preserve signed data and change only the field that bypasses the flawed replay check. POST it to /command.
