"""Print the software details Part 1 of the report needs (run inside the venv, in each environment)."""
import os
import platform
import sys

import cryptography
from cryptography.hazmat.backends.openssl import backend

print("OS:              ", platform.platform())
print("Machine/arch:    ", platform.machine())
print("Processor:       ", platform.processor() or "(see OS commands in the plan)")
print("Logical CPUs:    ", os.cpu_count())
print("Python:          ", sys.version.split()[0])
print("cryptography:    ", cryptography.__version__)
print("OpenSSL:         ", backend.openssl_version_text())
