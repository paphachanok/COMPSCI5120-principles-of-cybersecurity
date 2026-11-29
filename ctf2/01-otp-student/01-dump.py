# Challenge
# def __init__(self):
#     self.otp_key = secrets.token_bytes(16)
#     self.otp_known = b"course-demo-text!"
#     self.otp_secret = secrets.token_bytes(16)

# def public(self):
#     return {"known_plaintext": self.otp_known.decode(),
#             "known_ciphertext_hex": xor_bytes(self.otp_known, self.otp_key).hex(),
#             "secret_ciphertext_hex": xor_bytes(self.otp_secret, self.otp_key).hex(),
#             "submit": {"secret_hex": "recovered 16-byte secret, as 32 hex characters"}}


# Soln
data = {
  "known_plaintext": "course-demo-text!", # convert str -> byte
  "known_ciphertext_hex": "c34520c78fac7572294b730454b7618f", # convert hex -> byte
  "secret_ciphertext_hex": "fb08b1dca638b7bd849c227f16c6cce4",
  "submit": {
    "secret_hex": "recovered 16-byte secret, as 32 hex characters"
  }
}

def xor_bytes(left, right):
    return bytes(a ^ b for a, b in zip(left, right))

# 1st XOR
known_plaintext = data["known_plaintext"].encode()
known_ciphertext_hex = bytes.fromhex(data["known_ciphertext_hex"])
key = xor_bytes(known_plaintext, known_ciphertext_hex)
print(key)

# 2nd XOR
secret_ciphertext_hex = bytes.fromhex(data["secret_ciphertext_hex"])
ans = xor_bytes(key, secret_ciphertext_hex)
print(ans.hex())


