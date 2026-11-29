# OSCORE option confusion - 40 points
Service: https://pebble.dcs.gla.ac.uk:5023/

OSCORE distinguishes encrypted, integrity-protected and unprotected options. This relay authenticates its payload but dispatches on an outer option omitted from the tag. Fetch /capture, identify the critical option in server.py, preserve signed data and change the option before POSTing to /relay.
