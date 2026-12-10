"""Static, self-contained product identity shared by both local interfaces."""

from base64 import b64encode

# The shield frames a gate and keyhole; currentColor adapts to the dashboard theme.
LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
    'width="48" height="48" class="sg-brand-mark" role="img" '
    'aria-label="SentinelGate security shield and keyhole">'
    '<path d="M32 3 56 12v19c0 14-9 24-24 30C17 55 8 45 8 31V12Z" '
    'fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round"/>'
    '<path d="M20 43V21h24v22M20 21l5-5h14l5 5" fill="none" '
    'stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M32 26a5 5 0 0 0-3 9v5h6v-5a5 5 0 0 0-3-9Z" '
    'fill="currentColor"/>'
    '</svg>'
)
FAVICON_LINK = (
    '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'
    + b64encode(LOGO_SVG.encode("ascii")).decode("ascii") + '">'
)
