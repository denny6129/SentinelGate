"""Shared SentinelGate utilities (locking & branding)."""

# --- Merged from sentinelgate/locking.py ---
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

# --- Merged from sentinelgate/branding.py ---
from base64 import b64encode

DARK_PALETTE = {
    "bg": "#0B1220",
    "surface": "#121A2B",
    "ink": "#E6EBF5",
    "accent": "#5B8CFF",
    "muted": "#7A87A3",
}
LIGHT_PALETTE = {
    "bg": "#F6F8FC",
    "surface": "#F6F8FC",
    "ink": "#0B1220",
    "accent": "#2A56D6",
    "muted": "#7A87A3",
}

TAGLINE = "Rules decide. Humans overrule."


def _logo_svg(ink: str, accent: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 56" '
        'width="48" height="42" class="sg-brand-mark" role="img" '
        'aria-label="SentinelGate arch gate">'
        f'<path d="M12 47V25a20 20 0 0 1 40 0v22" fill="none" stroke="{ink}" '
        'stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
        '<circle cx="32" cy="31" r="6" fill="none" '
        f'stroke="{accent}" stroke-width="4"/>'
        f'<path d="M6 47h52" fill="none" stroke="{ink}" stroke-width="5" '
        'stroke-linecap="round"/>'
        '</svg>'
    )


def _favicon_svg() -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        '<rect width="64" height="64" rx="14" fill="#0B1220"/>'
        '<path d="M14 51V27a18 18 0 0 1 36 0v24" fill="none" '
        'stroke="#FFFFFF" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
        '<circle cx="32" cy="34" r="6" fill="#0B1220" stroke="#76A0FF" '
        'stroke-width="4"/>'
        '<path d="M8 51h48" fill="none" stroke="#FFFFFF" stroke-width="5" '
        'stroke-linecap="round"/>'
        '</svg>'
    )


DARK_LOGO_SVG = _logo_svg(DARK_PALETTE["ink"], DARK_PALETTE["accent"])
LIGHT_LOGO_SVG = _logo_svg(LIGHT_PALETTE["ink"], LIGHT_PALETTE["accent"])


def wordmark_html(
    theme: str = "dark",
    *,
    include_tagline: bool = False,
    class_name: str = "sg-wordmark",
) -> str:
    """Return a self-contained, two-tone SentinelGate wordmark."""
    palettes = {"dark": DARK_PALETTE, "light": LIGHT_PALETTE}
    try:
        palette = palettes[theme]
    except KeyError:
        raise ValueError("theme must be 'dark' or 'light'") from None

    tagline = (
        f'<span class="sg-brand-tagline" style="color:{palette["muted"]}">{TAGLINE}</span>'
        if include_tagline
        else ""
    )
    return (
        f'<span class="{class_name}" role="img" aria-label="SentinelGate">'
        f'<span style="color:{palette["ink"]}">Sentinel</span>'
        f'<span style="color:{palette["accent"]}">Gate</span>'
        f'{tagline}'
        '</span>'
    )


WORDMARK_HTML = wordmark_html()

# Existing consumers use this name. CSS variables let the same mark follow either
# local theme while preserving a reliable standalone default.
LOGO_SVG = _logo_svg(
    "var(--sg-ink,light-dark(#0B1220,#E6EBF5))",
    "var(--sg-accent,light-dark(#2A56D6,#5B8CFF))",
)
FAVICON_SVG = _favicon_svg()
FAVICON_LINK = (
    '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'
    + b64encode(FAVICON_SVG.encode("ascii")).decode("ascii") + '">'
    + '<link rel="apple-touch-icon" type="image/svg+xml" href="data:image/svg+xml;base64,'
    + b64encode(FAVICON_SVG.encode("ascii")).decode("ascii") + '">'
)

__all__ = [
    "DARK_PALETTE",
    "LIGHT_PALETTE",
    "DARK_LOGO_SVG",
    "LIGHT_LOGO_SVG",
    "TAGLINE",
    "WORDMARK_HTML",
    "wordmark_html",
    "LOGO_SVG",
    "FAVICON_SVG",
    "FAVICON_LINK",
]
