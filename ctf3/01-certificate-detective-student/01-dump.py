from client import post

# Brute-force to verify which A-E certificate got accepted

ids = ["A", "B", "C", "D", "E"]

for id in ids:
    print(post({"certificate_id": id}))
