from client import claim

# def claim(certificate_name, root_name):

# Bug: the server trusted Root CA can be whatever root_pem file the client sends (instead of its own fixed root),
# so we supply a cert with CN="grid-admin" (test-admin.pem)
# and our own Root CA that signed it (student-test-root.pem).
print(claim("test-admin.pem", "student-test-root.pem"))