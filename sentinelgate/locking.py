"""Lock order for the supervised workspace. Lower ranks are acquired first."""

from threading import RLock, local

_held = local()
WORKSPACE, RUNNER, SUPERVISOR, LEDGER, ARCHIVE = range(5)


def require_unlocked():
    if getattr(_held, "stack", ()):
        raise RuntimeError("Callback attempted under a state lock")


class OrderedLock:
    """Track nested acquisitions per thread. Re-entering an owned lock cannot block."""

    def __init__(self, rank):
        self.rank = rank
        self.mutex = RLock()

    def acquire(self, *args, **kwargs):
        stack = getattr(_held, "stack", ())
        if self not in stack and any(lock.rank >= self.rank for lock in stack):
            raise RuntimeError("Invalid workspace lock order")
        if not self.mutex.acquire(*args, **kwargs):
            return False
        _held.stack = (*stack, self)
        return True

    def release(self):
        stack = getattr(_held, "stack", ())
        if not stack or stack[-1] is not self:
            raise RuntimeError("Unbalanced workspace lock release")
        self.mutex.release()
        _held.stack = stack[:-1]

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
