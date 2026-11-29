import socketserver

FLAG_FILE = "flag.txt"


class AccessControlHandler(socketserver.StreamRequestHandler):

    def send(self, message):
        self.wfile.write(message.encode())
        self.wfile.flush()

    def handle(self):
        self.send("=== UofG Access Control Service ===\n\n")

        self.send("Username: ")
        username = self.rfile.readline().decode().strip()

        self.send("Role: ")
        role = self.rfile.readline().decode().strip().lower()

        self.send("Department: ")
        department = self.rfile.readline().decode().strip().lower()

        allowed_roles = ["admin", "lecturer"]
        allowed_departments = ["computing", "it"]

        if role in allowed_roles and department in allowed_departments or username == "guest":
            self.send("\nAccess granted.\n")

            if role == "admin" or username == "guest":
                with open(FLAG_FILE, "r") as f:
                    flag = f.read().strip()

                self.send("Protected resource:\n")
                self.send(flag + "\n")
            else:
                self.send("Standard access only.\n")

        else:
            self.send("\nAccess denied.\n")


class ChallengeServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with ChallengeServer(("0.0.0.0", 5001), AccessControlHandler) as server:
        print("Challenge 3 listening on port 5001")
        server.serve_forever()
