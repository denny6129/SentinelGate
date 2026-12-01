"""Static, self-contained product identity shared by both local interfaces."""

from base64 import b64encode

# A shield encloses two gate pillars and a verification mark. The dark field
# keeps the mark legible on both light and dark application surfaces.
LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
    'width="44" height="44" class="sg-brand-mark" aria-hidden="true" focusable="false">'
    '<path d="M32 3 57 13v20c0 12-10 22-25 28C17 55 7 45 7 33V13Z" '
    'fill="#102638" stroke="#43C6BE" stroke-width="2.5" stroke-linejoin="round"/>'
    '<path d="M18 42V20h28v22M18 20l5-5h18l5 5" fill="none" '
    'stroke="#43C6BE" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="m25 33 5 5 10-12" fill="none" stroke="#F5FBFA" '
    'stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>'
)
FAVICON_LINK = (
    '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'
    + b64encode(LOGO_SVG.encode("ascii")).decode("ascii") + '">'
)
