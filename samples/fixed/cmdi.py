import subprocess
host = input()
subprocess.run(["ping", "--", host])
