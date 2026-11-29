import hashlib

data = {
  "salt": "a951344c80cedc14",
  "digest": "9f97c75ee8b34e957a7a46ff7a5d12624b24742f6352f57e30d59214126a585d",
  "algorithm": "SHA-256(UTF-8(salt + ':' + password))",
  "wordlist": "wordlist.txt (CTFd attachment)",
  "submit": {
    "password": "candidate"
  }
}

with open("wordlist.txt", "r") as file:
    words = file.readlines()

    for word in words:
        salt = data["salt"]
        word = word.strip("\n")
        candidate = hashlib.sha256((salt + ":" + word).encode()).hexdigest()
        ans = "Not correct"

        if candidate == data["digest"]:
            ans = word
            print(ans)


