"""Generate the animated README banner and the GitHub social-preview image (SVG; PNGs are rendered from them with a headless browser)."""
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
LINES = [("host", "localhost", False), ("db_password", "Tr0ub4dor&3x", True), ("timeout", "30", False), ("api_key", "AKIAFAKEEXAMPLE12345", True), ("region", "eu-west-1", False),
         ("token", "ghp_fakeTokenValue0123456", True), ("retries", "3", False), ("client_secret", "s3cr3t-fake-value", True), ("mode", "strict", False), ("password", "Summer2024!", True)]


def logo(x: int, y: int, s: float) -> str:
    return (f'<g transform="translate({x} {y}) scale({s})"><path d="M32 6 54 15v18c0 13-10 21-22 25C20 54 10 46 10 33V15z" fill="#2a1706" stroke="#ff7a1a" stroke-width="4" stroke-linejoin="round"/>'
            f'<path d="M22 33l8 8 14-16" fill="none" stroke="#3ddc84" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/></g>')


def build(w: int, h: int, social: bool) -> str:
    dur = 7.0
    code_x, y0, step = (w - 520) if not social else (w - 430), (46 if not social else 96), (26 if not social else 40)
    fs = 15 if not social else 20
    css, body = [], []
    for i, (k, v, secret) in enumerate(LINES):
        y = y0 + i * step
        body.append(f'<text x="{code_x}" y="{y}" class="c">{k} = {"" if secret else escape(v)}</text>')
        if secret:
            cw = fs * 0.6
            x = code_x + (len(k) + 3) * cw
            marker = f"[REDACTED:{'long' if len(v) >= 20 else 'medium'}]"
            t = (y / h) * 100
            css.append(f".r{i}{{animation:r{i} {dur}s infinite}}@keyframes r{i}{{0%,{t:.1f}%{{opacity:0}}{t + 1.5:.1f}%,92%{{opacity:1}}100%{{opacity:0}}}}")
            body.append(f'<g class="r{i}"><rect x="{x - 3:.0f}" y="{y - fs}" width="{len(marker) * cw + 8:.0f}" height="{fs + 8}" fill="url(#hatch)" stroke="#ff7a1a" stroke-opacity=".55"/>'
                        f'<text x="{x + 2:.0f}" y="{y}" class="g">{marker}</text></g>')
            body.append(f'<text x="{x:.0f}" y="{y}" class="s" style="animation:s{i} {dur}s infinite">{escape(v)}</text>')
            css.append(f"@keyframes s{i}{{0%,{t:.1f}%{{opacity:.9}}{t + 1.5:.1f}%,92%{{opacity:0}}100%{{opacity:.9}}}}")
    tag = "Find the secrets before someone else does." if not social else "Find the secrets before someone else does."
    title_size, title_y = (88, 176) if not social else (104, 318)
    sub_y = title_y + (50 if not social else 58)
    chips = ["READ-ONLY", "OFFLINE", "NO TELEMETRY", "AD-AWARE", "MITRE ATT&amp;CK"]
    chip_y = h - 56 if not social else h - 110
    chips_svg, cx = [], 66 if not social else 86
    for c in chips:
        cwid = len(c.replace("&amp;", "&")) * 9.2 + 26
        chips_svg.append(f'<g><rect x="{cx}" y="{chip_y}" width="{cwid:.0f}" height="30" rx="15" fill="#15171d" stroke="#2b2e34"/><text x="{cx + cwid / 2:.0f}" y="{chip_y + 20}" text-anchor="middle" class="chip">{c}</text></g>')
        cx += cwid + 10
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="CREDWATCH — {tag}">
<defs>
<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#08080b"/><stop offset=".6" stop-color="#0d0d12"/><stop offset="1" stop-color="#1a0d04"/></linearGradient>
<linearGradient id="beam" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff7a1a" stop-opacity="0"/><stop offset="1" stop-color="#ff7a1a" stop-opacity=".35"/></linearGradient>
<pattern id="hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="4" height="8" fill="#000"/><rect x="4" width="4" height="8" fill="#1d1005"/></pattern>
<pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" stroke="#fff" stroke-opacity=".035"/></pattern>
<radialGradient id="glow" cx=".78" cy=".35" r=".6"><stop offset="0" stop-color="#ff7a1a" stop-opacity=".16"/><stop offset="1" stop-color="#ff7a1a" stop-opacity="0"/></radialGradient>
<linearGradient id="fade" x1="0" x2="1"><stop offset="0" stop-color="#08080b"/><stop offset=".42" stop-color="#08080b" stop-opacity=".85"/><stop offset=".62" stop-color="#08080b" stop-opacity="0"/></linearGradient>
<style>
.c{{font:{fs}px "JetBrains Mono",Consolas,"Courier New",monospace;fill:#7f8590}}.s{{font:{fs}px "JetBrains Mono",Consolas,monospace;fill:#ff6b6b}}.g{{font:700 {fs}px "JetBrains Mono",Consolas,monospace;fill:#3ddc84}}
.chip{{font:700 12px "JetBrains Mono",Consolas,monospace;letter-spacing:.14em;fill:#aab0ba}}
.t1{{font:800 {title_size}px "Inter","Inter Variable","Segoe UI",Helvetica,Arial,sans-serif;letter-spacing:-3px;fill:#ece8df}}.t2{{font:500 {26 if not social else 30}px "Inter","Inter Variable","Segoe UI",Helvetica,Arial,sans-serif;fill:#b4b8c0}}.t3{{font:700 13px "JetBrains Mono",Consolas,monospace;letter-spacing:.34em;fill:#ff7a1a}}
.beam{{animation:sweep {dur}s linear infinite}}@keyframes sweep{{from{{transform:translateY(-60px)}}to{{transform:translateY({h + 10}px)}}}}
{''.join(css)}
@media (prefers-reduced-motion:reduce){{*{{animation:none!important}}}}
</style>
</defs>
<rect width="{w}" height="{h}" fill="url(#bg)"/><rect width="{w}" height="{h}" fill="url(#grid)"/><rect width="{w}" height="{h}" fill="url(#glow)"/>
{''.join(body)}
<g class="beam"><rect x="{code_x - 40}" width="{w - code_x + 40}" height="62" fill="url(#beam)"/><rect x="{code_x - 40}" y="60" width="{w - code_x + 40}" height="2" fill="#ff7a1a"/></g>
<rect width="{w}" height="{h}" fill="url(#fade)"/>
{logo(60 if not social else 80, (22 if not social else 70), 1.15 if not social else 1.5)}
<text x="{160 if not social else 196}" y="{74 if not social else 142}" class="t3">WINDOWS CREDENTIAL &amp; ACTIVE DIRECTORY AUDITOR</text>
<text x="{66 if not social else 86}" y="{title_y}" class="t1">CREDWATCH</text>
<text x="{68 if not social else 88}" y="{sub_y}" class="t2">{tag}</text>
{''.join(chips_svg)}
</svg>
'''


def main() -> None:
    (ROOT / "assets" / "banner.svg").write_text(build(1280, 320, False), encoding="utf-8")
    (ROOT / "assets" / "social-preview.svg").write_text(build(1280, 640, True), encoding="utf-8")
    print("banner + social preview written")


if __name__ == "__main__":
    main()
