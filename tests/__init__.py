# SentinelGate

# The historical integration suite explicitly exercises the local lab demo.
# Offline startup is tested in independent subprocesses.
import os

os.environ["SENTINELGATE_MODE"] = "demo"
