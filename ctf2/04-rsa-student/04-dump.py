from client import post
import math

data = {
  "n": 781378799,
  "e": 65537,
  "c": 73978444,
  "scheme": "textbook RSA: c = pow(m, e, n); m is an integer, 0 < m < n",
  "submit": {
    "m": "recovered integer in decimal"
  }
}

# RSA security depends on n being the product of two LARGE primes (p and q): n = p * q
# n here is 781378799 (only 9 digits), so we can just brute-force divide to find p and q.
def findPQ(n):
    for i in range(2, int(math.sqrt(n) + 1)):
        if n % i == 0:
            return i, n // i

p, q = findPQ(data["n"])

print(f"P: {p} and Q: {q}")

# phi(n) = (p-1)(q-1), Euler's totient of n. Only computable if you know p and q.
phi = (p - 1) * (q - 1)

# d is the private key: the modular inverse of e, so that d undoes e
# e * d = 1 (mod phi(n)) means that when you multiply e and d together and divide by phi(n), the remainder is 1.
d = pow(data["e"], -1, phi)

# Encryption was c = m^e (mod n), so decryption is just m = c^d (mod n).
m = pow(data["c"], d, data["n"])

print(m)

# print(post({"m": m}))