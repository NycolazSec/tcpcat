#!/usr/bin/env python3
"""Build the README artwork in this directory, in tcpcat's brand.

    python3 docs/assets/readme/generate.py

Standard library only. Colors and fonts follow tcpcat.io (navy ink, blue
accent #1f4fd1, IBM Plex with system fallbacks) and the "visor" logo. The SVG
files are committed, so GitHub serves them without running anything.
"""

import os

OUT = os.path.dirname(os.path.abspath(__file__))

SANS = "'IBM Plex Sans', -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = ("'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, "
        "'DejaVu Sans Mono', monospace")

# The logo's cat head, in its own 12..52 x 6..60 box, and its visor.
HEAD = ("M13 26 L17 7 L28.5 17.5 H35.5 L47 7 L51 26 V43 "
        "C51 53 42.5 59 32 59 C21.5 59 13 53 13 43 Z")
VISOR = (19, 31, 26, 7)

ACCENT = "#1f4fd1"
ACCENT_BRIGHT = "#4d7cf5"
OK, WARN, BAD = "#3fcf8e", "#f0b44c", "#f2685f"
TERM_BG, TERM_BAR, TERM_LINE = "#070e1a", "#0e1829", "#22324f"
TERM_TEXT, TERM_SOFT = "#e8edf5", "#8494ad"
TILE_BG, TILE_LINE, TILE_INK, TILE_SOFT = "#0b1424", "#22324f", "#e8edf5", "#a9b6c9"

THEMES = {
    "dark": dict(bg0="#0b1424", bg1="#13203a", border="#1e2d4a", dots="#a9b6c9",
                 dots_op=0.10, glow=0.42, ink="#e8edf5", soft="#a9b6c9",
                 head="#e8edf5", pill_bg="#0e1a2f", pill_line="#2a3b5c",
                 pill_text="#c3cede", shadow=0.55),
    "light": dict(bg0="#ffffff", bg1="#f1f5fb", border="#e2e7ee", dots="#0d1626",
                  dots_op=0.07, glow=0.13, ink="#0d1626", soft="#3d4a5c",
                  head="#0d1626", pill_bg="#ffffff", pill_line="#c7d0db",
                  pill_text="#3d4a5c", shadow=0.20),
}

MOTION_OFF = ("@media (prefers-reduced-motion: reduce) {"
              " .in, .type, .shine, .cursor, .pulse { animation: none !important; }"
              " .type, .pulse { display: none; } }")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def write(name, svg):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(svg)
    print("wrote", name, len(svg), "bytes")


def hero(theme):
    c = THEMES[theme]
    W, H = 1280, 420

    # The logo, scaled from its 40 x 54 box.
    mx, my, ms = 64, 60, 2.3
    vx = mx + (VISOR[0] - 12) * ms
    vy = my + (VISOR[1] - 6) * ms
    vw, vh = VISOR[2] * ms, VISOR[3] * ms

    # The terminal card.
    tx, ty, tw, th = 700, 56, 520, 308
    x0 = tx + 26
    rows = [
        ("22/tcp", "OpenSSH 9.6", OK, "key-based logins only"),
        ("443/tcp", "nginx 1.26", OK, "TLS 1.3, post-quantum"),
        ("3306/tcp", "MySQL 8.0", WARN, "reachable from anywhere"),
        ("6379/tcp", "Redis 7.2", BAD, "no password: close it"),
    ]
    pills = ["Open source, AGPL-3.0", "Offline AI", "MCP server",
             "Linux · macOS · Windows"]

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
         f'viewBox="0 0 {W} {H}" role="img" aria-labelledby="title desc">',
         '<title id="title">tcpcat: know what your servers expose</title>',
         '<desc id="desc">See what is reachable, decide what should be, prove '
         'it is fixed. An example scan of 203.0.113.10: SSH accepts key-based '
         'logins only, HTTPS offers TLS 1.3 with a post-quantum key exchange, '
         'MySQL is reachable from anywhere, and Redis has no password. '
         'tcpcat\'s AI says to close 6379 first, then restrict 3306.</desc>',
         "<style>",
         ".in { animation: in .5s ease-out both; }",
         "@keyframes in { from { opacity: 0; transform: translateY(6px); }"
         " to { opacity: 1; transform: none; } }",
         ".type { animation: type 1.2s steps(28) .4s both; }",
         "@keyframes type { from { transform: translateX(-270px); } to { transform: none; } }",
         ".cursor { animation: blink 1.1s steps(1) infinite; }",
         "@keyframes blink { 50% { opacity: 0; } }",
         ".shine { animation: shine 5s ease-in-out 1.5s infinite; }",
         f"@keyframes shine {{ 0% {{ transform: translateX(0); }}"
         f" 30%, 100% {{ transform: translateX({vw + 40:.0f}px); }} }}",
         MOTION_OFF,
         "</style>",
         "<defs>",
         f'<clipPath id="card"><rect width="{W}" height="{H}" rx="18"/></clipPath>',
         f'<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
         f'<stop offset="0" stop-color="{c["bg0"]}"/>'
         f'<stop offset="1" stop-color="{c["bg1"]}"/></linearGradient>',
         f'<radialGradient id="glow" cx="1040" cy="30" r="520" '
         f'gradientUnits="userSpaceOnUse">'
         f'<stop offset="0" stop-color="{ACCENT}" stop-opacity="{c["glow"]}"/>'
         f'<stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></radialGradient>',
         f'<pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">'
         f'<circle cx="2" cy="2" r="1.2" fill="{c["dots"]}" '
         f'fill-opacity="{c["dots_op"]}"/></pattern>',
         '<radialGradient id="fade" cx="0.5" cy="0.5" r="0.7">'
         '<stop offset="0" stop-color="#fff"/>'
         '<stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>',
         f'<mask id="dotmask"><rect width="{W}" height="{H}" fill="url(#fade)"/></mask>',
         f'<linearGradient id="topline" x1="0" x2="1">'
         f'<stop offset="0" stop-color="{ACCENT}" stop-opacity="0"/>'
         f'<stop offset=".5" stop-color="{ACCENT_BRIGHT}"/>'
         f'<stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></linearGradient>',
         '<linearGradient id="sheen" x1="0" x2="1">'
         '<stop offset="0" stop-color="#fff" stop-opacity="0"/>'
         '<stop offset=".5" stop-color="#fff" stop-opacity=".75"/>'
         '<stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>',
         f'<clipPath id="visor"><rect x="{vx:.1f}" y="{vy:.1f}" width="{vw:.1f}" '
         f'height="{vh:.1f}" rx="{vh / 2:.1f}"/></clipPath>',
         f'<clipPath id="term"><rect x="{tx}" y="{ty}" width="{tw}" height="{th}" '
         f'rx="12"/></clipPath>',
         '<filter id="blur" x="-30%" y="-30%" width="160%" height="160%">'
         '<feGaussianBlur stdDeviation="16"/></filter>',
         "</defs>",
         '<g clip-path="url(#card)">',
         f'<rect width="{W}" height="{H}" fill="url(#bg)"/>',
         f'<rect width="{W}" height="{H}" fill="url(#dots)" mask="url(#dotmask)"/>',
         f'<rect width="{W}" height="{H}" fill="url(#glow)"/>',
         f'<rect width="{W}" height="3" fill="url(#topline)"/>',
         "</g>",
         f'<rect x=".75" y=".75" width="{W - 1.5}" height="{H - 1.5}" rx="17.5" '
         f'fill="none" stroke="{c["border"]}" stroke-width="1.5"/>']

    # Logo and wordmark.
    s += [f'<g transform="translate({mx} {my}) scale({ms})">'
          f'<path d="{HEAD}" transform="translate(-12 -6)" fill="{c["head"]}"/></g>',
          f'<rect x="{vx:.1f}" y="{vy:.1f}" width="{vw:.1f}" height="{vh:.1f}" '
          f'rx="{vh / 2:.1f}" fill="{ACCENT}"/>',
          f'<g clip-path="url(#visor)"><rect class="shine" x="{vx - 34:.1f}" '
          f'y="{vy:.1f}" width="30" height="{vh:.1f}" fill="url(#sheen)"/></g>',
          f'<text x="176" y="158" font-family="{SANS}" font-size="86" '
          f'font-weight="600" letter-spacing="-2.4" fill="{c["ink"]}">tcpcat</text>',
          f'<text x="64" y="238" font-family="{SANS}" font-size="36" '
          f'font-weight="600" letter-spacing="-0.6" fill="{c["ink"]}">'
          f'Know what your servers expose.</text>',
          f'<text x="64" y="276" font-family="{SANS}" font-size="17" '
          f'fill="{c["soft"]}">See what is reachable, decide what should be, '
          f'prove it is fixed.</text>']

    # Pills, centered text so a wider fallback font stays inside.
    px = 64
    for label in pills:
        w = len(label) * 7.3 + 30
        s.append(f'<rect x="{px:.1f}" y="306" width="{w:.1f}" height="30" rx="15" '
                 f'fill="{c["pill_bg"]}" stroke="{c["pill_line"]}"/>')
        s.append(f'<text x="{px + w / 2:.1f}" y="325.5" text-anchor="middle" '
                 f'font-family="{SANS}" font-size="13" fill="{c["pill_text"]}">'
                 f'{esc(label)}</text>')
        px += w + 10

    # Terminal card.
    s += [f'<rect x="{tx + 10}" y="{ty + 18}" width="{tw - 20}" height="{th - 6}" '
          f'rx="12" fill="#000814" fill-opacity="{c["shadow"]}" filter="url(#blur)"/>',
          f'<rect x="{tx}" y="{ty}" width="{tw}" height="{th}" rx="12" '
          f'fill="{TERM_BG}"/>',
          f'<g clip-path="url(#term)">',
          f'<rect x="{tx}" y="{ty}" width="{tw}" height="36" fill="{TERM_BAR}"/>',
          f'<rect x="{tx}" y="{ty + 36}" width="{tw}" height="1" fill="{TERM_LINE}"/>']
    for i in range(3):
        s.append(f'<circle cx="{tx + 22 + i * 16}" cy="{ty + 18}" r="4.5" '
                 f'fill="{TERM_LINE}"/>')
    s.append(f'<text x="{tx + tw / 2}" y="{ty + 22.5}" text-anchor="middle" '
             f'font-family="{MONO}" font-size="12" fill="{TERM_SOFT}">'
             f'tcpcat · 203.0.113.10</text>')

    y = ty + 72
    s += [f'<text x="{x0}" y="{y}" font-family="{MONO}" font-size="14.5" '
          f'fill="{ACCENT_BRIGHT}">$</text>',
          f'<text x="{x0 + 18}" y="{y}" font-family="{MONO}" font-size="14.5" '
          f'fill="{TERM_TEXT}">tcpcat -sV --ai 203.0.113.10</text>',
          f'<rect class="type" x="{x0 + 286}" y="{y - 16}" width="270" height="22" '
          f'fill="{TERM_BG}"/>']

    y += 34
    s.append(f'<g class="in" style="animation-delay:1.7s">'
             f'<text x="{x0}" y="{y}" font-family="{MONO}" font-size="11.5" '
             f'letter-spacing="1" fill="{TERM_SOFT}">PORT</text>'
             f'<text x="{x0 + 96}" y="{y}" font-family="{MONO}" font-size="11.5" '
             f'letter-spacing="1" fill="{TERM_SOFT}">SERVICE</text>'
             f'<text x="{x0 + 236}" y="{y}" font-family="{MONO}" font-size="11.5" '
             f'letter-spacing="1" fill="{TERM_SOFT}">VERDICT</text></g>')
    delay = 2.0
    for port, service, color, verdict in rows:
        y += 27
        s.append(f'<g class="in" style="animation-delay:{delay:.1f}s">'
                 f'<text x="{x0}" y="{y}" font-family="{MONO}" font-size="14" '
                 f'fill="{TERM_SOFT}">{port}</text>'
                 f'<text x="{x0 + 96}" y="{y}" font-family="{MONO}" font-size="14" '
                 f'fill="{TERM_TEXT}">{esc(service)}</text>'
                 f'<circle cx="{x0 + 241}" cy="{y - 4.5}" r="4.5" fill="{color}"/>'
                 f'<text x="{x0 + 254}" y="{y}" font-family="{MONO}" font-size="14" '
                 f'fill="{color}">{esc(verdict)}</text></g>')
        delay += 0.45

    y += 40
    s.append(f'<g class="in" style="animation-delay:{delay + 0.3:.1f}s">'
             f'<rect x="{x0}" y="{y - 15}" width="30" height="21" rx="5" '
             f'fill="{ACCENT}"/>'
             f'<text x="{x0 + 15}" y="{y}" text-anchor="middle" font-family="{SANS}" '
             f'font-size="12" font-weight="700" fill="#ffffff">AI</text>'
             f'<text x="{x0 + 44}" y="{y}" font-family="{MONO}" font-size="14" '
             f'fill="{TERM_TEXT}">Close 6379 first, then restrict 3306.</text>'
             f'<text x="{x0 + 44}" y="{y + 24}" font-family="{MONO}" font-size="14" '
             f'fill="{TERM_SOFT}">22 and 443 are as expected.</text></g>')
    s.append(f'<rect class="in cursor" style="animation-delay:{delay + 0.6:.1f}s" '
             f'x="{x0 + 44 + 27 * 8.45:.1f}" y="{y + 11}" width="8.5" height="17" '
             f'fill="{ACCENT_BRIGHT}"/>')
    s += ["</g>", "</svg>"]
    return "\n".join(s) + "\n"


def tile(name, title, body):
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" '
         f'viewBox="0 0 64 64" role="img" aria-label="{esc(title)}">',
         f'<title>{esc(title)}</title>',
         f'<rect x="1" y="1" width="62" height="62" rx="15" fill="{TILE_BG}" '
         f'stroke="{TILE_LINE}" stroke-width="1.5"/>',
         f'<g fill="none" stroke-width="2.4" stroke-linecap="round" '
         f'stroke-linejoin="round">',
         body,
         "</g></svg>"]
    write(f"icon-{name}.svg", "\n".join(s) + "\n")


def icons():
    i, a, soft = TILE_INK, ACCENT_BRIGHT, TILE_SOFT
    tile("see", "See", f'<circle cx="32" cy="32" r="15" stroke="{soft}" stroke-opacity=".55"/>'
         f'<circle cx="32" cy="32" r="8" stroke="{soft}" stroke-opacity=".55"/>'
         f'<path d="M32 32 L43 21" stroke="{a}"/>'
         f'<circle cx="41" cy="25" r="2.6" fill="{a}" stroke="none"/>'
         f'<circle cx="32" cy="32" r="2.2" fill="{i}" stroke="none"/>')
    tile("decide", "Decide", f'<rect x="19" y="15" width="22" height="30" rx="3" stroke="{i}"/>'
         f'<path d="M24 23 H36 M24 29 H33" stroke="{soft}"/>'
         f'<circle cx="42" cy="42" r="8.5" fill="{ACCENT}" stroke="{TILE_BG}" stroke-width="2"/>'
         f'<path d="M38.3 42.2 L41 44.8 L45.8 39.6" stroke="#ffffff" stroke-width="2.2"/>')
    tile("prove", "Prove", f'<path d="M32 14 L45.5 19.5 V30.5 C45.5 39.5 40 45.5 32 49 '
         f'C24 45.5 18.5 39.5 18.5 30.5 V19.5 Z" stroke="{i}"/>'
         f'<path d="M25.5 31.5 L30 36 L38.5 27.5" stroke="{a}" stroke-width="3"/>')
    tile("engine", "Scanner engine", f'<path d="M35 13 L21 35 H31 L28.5 51 L43 27 H33 Z" '
         f'stroke="{i}" fill="{ACCENT}" fill-opacity=".9"/>')
    tile("ai", "Offline AI", f'<path d="M23 17 H41 A6 6 0 0 1 47 23 V34 A6 6 0 0 1 41 40 '
         f'H31 L24 46 V40 H23 A6 6 0 0 1 17 34 V23 A6 6 0 0 1 23 17 Z" stroke="{i}"/>'
         f'<circle cx="25" cy="28.5" r="2.3" fill="{a}" stroke="none"/>'
         f'<circle cx="32" cy="28.5" r="2.3" fill="{a}" stroke="none"/>'
         f'<circle cx="39" cy="28.5" r="2.3" fill="{a}" stroke="none"/>')
    tile("vulns", "Vulnerabilities", f'<path d="M32 15 L48.5 45 H15.5 Z" stroke="{i}"/>'
         f'<path d="M32 26 V35" stroke="{a}" stroke-width="3"/>'
         f'<circle cx="32" cy="40.5" r="1.9" fill="{a}" stroke="none"/>')
    tile("alerts", "Alerts on change", f'<path d="M23.5 40 V30 A8.5 8.5 0 0 1 40.5 30 V40 '
         f'L43.5 43 H20.5 Z" stroke="{i}"/>'
         f'<path d="M29 47 A3 3 0 0 0 35 47" stroke="{i}"/>'
         f'<circle cx="42" cy="21" r="4.5" fill="{a}" stroke="{TILE_BG}" stroke-width="2"/>')
    tile("mcp", "MCP server", f'<path d="M27 14 V22 M37 14 V22" stroke="{i}"/>'
         f'<rect x="21.5" y="22" width="21" height="13" rx="3.5" stroke="{i}"/>'
         f'<path d="M32 35 V41 C32 46 36 49 42 49" stroke="{a}" stroke-width="3"/>')
    tile("aistack", "Self-hosted AI", f'<path d="M32 16 L46 23 L32 30 L18 23 Z" stroke="{i}"/>'
         f'<path d="M18 31 L32 38 L46 31" stroke="{soft}"/>'
         f'<path d="M18 39 L32 46 L46 39" stroke="{a}"/>')


def footer(theme):
    c = THEMES[theme]
    W, H = 1280, 90
    cx, cy, ms = W / 2, 45, 0.9
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
         f'viewBox="0 0 {W} {H}" role="img" aria-label="tcpcat">',
         "<title>tcpcat</title>",
         "<style>",
         ".pulse { animation: pulse 7s linear infinite; }",
         "@keyframes pulse { from { transform: translateX(0); }"
         f" to {{ transform: translateX({W + 200}px); }} }}",
         MOTION_OFF,
         "</style>",
         "<defs>",
         f'<linearGradient id="rule" x1="0" x2="1">'
         f'<stop offset="0" stop-color="{ACCENT}" stop-opacity="0"/>'
         f'<stop offset=".5" stop-color="{ACCENT}" stop-opacity=".9"/>'
         f'<stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></linearGradient>',
         '<linearGradient id="spark" x1="0" x2="1">'
         f'<stop offset="0" stop-color="{ACCENT_BRIGHT}" stop-opacity="0"/>'
         f'<stop offset=".7" stop-color="{ACCENT_BRIGHT}"/>'
         '<stop offset="1" stop-color="#ffffff"/></linearGradient>',
         "</defs>",
         f'<rect x="40" y="{cy - 0.75}" width="{W - 80}" height="1.5" fill="url(#rule)"/>',
         f'<rect class="pulse" x="-160" y="{cy - 1.5}" width="120" height="3" rx="1.5" '
         f'fill="url(#spark)"/>',
         f'<circle cx="{cx}" cy="{cy}" r="34" fill="{c["bg0"] if theme == "dark" else "#ffffff"}" '
         f'stroke="{c["border"]}" stroke-width="1.5"/>',
         f'<g transform="translate({cx - 20 * ms:.1f} {cy - 27 * ms:.1f}) scale({ms})">'
         f'<path d="{HEAD}" transform="translate(-12 -6)" fill="{c["head"]}"/>'
         f'<rect x="{VISOR[0] - 12}" y="{VISOR[1] - 6}" width="{VISOR[2]}" '
         f'height="{VISOR[3]}" rx="3.5" fill="{ACCENT}"/></g>',
         "</svg>"]
    return "\n".join(s) + "\n"


def main():
    for theme in THEMES:
        write(f"hero-{theme}.svg", hero(theme))
        write(f"footer-{theme}.svg", footer(theme))
    icons()


if __name__ == "__main__":
    main()
