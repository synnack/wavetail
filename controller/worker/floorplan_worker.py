#!/usr/bin/env python3
"""Sandboxed floorplan import worker.

Reads one uploaded file, extracts a canonical floorplan model and emits
sanitized SVG previews.  The controller invokes this as a separate process
with resource limits; this script never listens on the network.
"""
import argparse
import base64
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.sax.saxutils as saxutils

MAX_INPUT = 48 * 1024 * 1024
MAX_WALLS = 2000
MAX_SVG = 8 * 1024 * 1024


def warn(out, msg):
    if msg not in out:
        out.append(msg)


def fail(msg):
    raise RuntimeError(msg)


def parse_length_m(s):
    if not s:
        return None
    m = re.match(r'^\s*([0-9.+\-eE]+)\s*([a-zA-Z%]*)\s*$', str(s))
    if not m:
        return None
    try:
        v = float(m.group(1))
    except ValueError:
        return None
    u = m.group(2).lower()
    factors = {
        '': 1.0, 'm': 1.0, 'mm': 0.001, 'cm': 0.01, 'km': 1000.0,
        'in': 0.0254, '"': 0.0254, 'ft': 0.3048, "'": 0.3048,
        'pt': 0.0254 / 72.0, 'pc': 0.0254 / 6.0, 'px': 1.0,
    }
    f = factors.get(u)
    return None if f is None else v * f


def parse_physical_length_m(s):
    if not s:
        return None
    m = re.match(r'^\s*([0-9.+\-eE]+)\s*([a-zA-Z]+)\s*$', str(s))
    if not m:
        return None
    try:
        v = float(m.group(1))
    except ValueError:
        return None
    u = m.group(2).lower()
    factors = {'m': 1.0, 'mm': 0.001, 'cm': 0.01, 'km': 1000.0,
               'in': 0.0254, 'ft': 0.3048, 'pt': 0.0254 / 72.0, 'pc': 0.0254 / 6.0}
    f = factors.get(u)
    return None if f is None else v * f


def parse_unitless_px(s):
    if not s:
        return None
    t = str(s).strip().lower()
    if t.endswith('px'):
        t = t[:-2].strip()
    if not t or any(c.isalpha() or c == '%' for c in t):
        return None
    try:
        v = float(t)
        return v if math.isfinite(v) and v > 0 else None
    except ValueError:
        return None


def parse_paint_luminance(s):
    if not s:
        return None
    t = str(s).strip().lower()
    if t in ('none', 'transparent') or t.startswith('url('):
        return None
    if t.startswith('#'):
        h = t[1:]
        try:
            if len(h) == 3:
                vals = [int(h[i]*2, 16) / 255.0 for i in range(3)]
            elif len(h) == 6:
                vals = [int(h[i:i+2], 16) / 255.0 for i in (0, 2, 4)]
            else:
                return None
            return sum(vals) / 3.0
        except ValueError:
            return None
    if t.startswith('rgb(') and t.endswith(')'):
        try:
            vals = [float(x.strip().rstrip('%')) / 255.0 for x in t[4:-1].split(',') if x.strip()]
            if len(vals) == 3:
                return sum(max(0.0, min(1.0, v)) for v in vals) / 3.0
        except ValueError:
            return None
    return {'black': 0.0, 'white': 1.0, 'gray': 0.5, 'grey': 0.5,
            'darkgray': 0.4, 'darkgrey': 0.4, 'silver': 0.75}.get(t)


def guess_wall_profile(thickness_m, exterior):
    if thickness_m <= 0:
        return None
    if thickness_m <= 0.04:
        return 'low_e_glazing' if exterior else 'glass'
    if thickness_m <= 0.15:
        return 'low_e_glazing' if exterior else 'metalstud_rockwool_gypsum'
    return 'brick' if exterior else 'concrete'


def extract_svg_wall_segments(text, view, warnings):
    """Prefer dark filled architectural wall blocks (centerline segments)."""
    vx, vy, vw, vh = view
    filled = []
    token_re = re.compile(r'<(/?)([A-Za-z0-9_:.-]+)([^>]*)>', re.S)
    for m in token_re.finditer(text):
        if m.group(1):
            continue
        name = local_name(m.group(2))
        if name != 'rect':
            continue
        attrs = m.group(3)
        try:
            x = float(attr(attrs, 'x') or 0); y = float(attr(attrs, 'y') or 0)
            w = float(attr(attrs, 'width') or 0); h = float(attr(attrs, 'height') or 0)
        except ValueError:
            continue
        if not (math.isfinite(w) and math.isfinite(h) and w > 0 and h > 0):
            continue
        fill_attr = attr(attrs, 'fill')
        fill_lum = 0.0 if fill_attr is None else parse_paint_luminance(fill_attr)
        stroke_lum = parse_paint_luminance(attr(attrs, 'stroke'))
        is_bg = w >= vw * 0.98 and h >= vh * 0.98 and fill_lum is not None and fill_lum > 0.85 and stroke_lum is None
        if is_bg:
            continue
        if fill_lum is not None and fill_lum < 0.45:
            if w >= h:
                filled.append(((x, y + h / 2.0), (x + w, y + h / 2.0), min(w, h)))
            else:
                filled.append(((x + w / 2.0, y), (x + w / 2.0, y + h), min(w, h)))
    if len(filled) >= 3:
        return filled
    return [(a, b, 0.0) for a, b in parse_svg_geometry(text, warnings)]


def attr(tag, name):
    m = re.search(r'\b' + re.escape(name) + r'\s*=\s*(["\'])(.*?)\1', tag, re.I | re.S)
    return m.group(2) if m else None


def local_name(tag):
    return tag.rsplit('}', 1)[-1].lower()


def path_segments(d):
    """Parse a useful subset of SVG path data into line segments."""
    tokens = re.findall(r'[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?', d or '')
    segs = []
    cur = (0.0, 0.0)
    start = cur
    cmd = None
    i = 0
    def num():
        nonlocal i
        if i >= len(tokens):
            return None
        try:
            v = float(tokens[i]); i += 1; return v
        except ValueError:
            return None
    while i < len(tokens):
        t = tokens[i]
        if re.match(r'^[A-Za-z]$', t):
            cmd = t; i += 1
            if cmd in 'Zz':
                if cur != start: segs.append((cur, start))
                cur = start
                continue
        if cmd is None:
            break
        try:
            if cmd in 'Mm':
                x = num(); y = num()
                if x is None or y is None: break
                if cmd == 'm': x += cur[0]; y += cur[1]
                cur = (x, y); start = cur
                cmd = 'l' if cmd == 'm' else 'L'
            elif cmd in 'Ll':
                x = num(); y = num()
                if x is None or y is None: break
                if cmd == 'l': x += cur[0]; y += cur[1]
                segs.append((cur, (x, y))); cur = (x, y)
            elif cmd in 'Hh':
                x = num()
                if x is None: break
                if cmd == 'h': x += cur[0]
                segs.append((cur, (x, cur[1]))); cur = (x, cur[1])
            elif cmd in 'Vv':
                y = num()
                if y is None: break
                if cmd == 'v': y += cur[1]
                segs.append((cur, (cur[0], y))); cur = (cur[0], y)
            elif cmd in 'Cc':
                for _ in range(4):
                    if num() is None: break
                x = num(); y = num()
                if x is None or y is None: break
                if cmd == 'c': x += cur[0]; y += cur[1]
                segs.append((cur, (x, y))); cur = (x, y)
            elif cmd in 'SsQq':
                for _ in range(2):
                    if num() is None: break
                x = num(); y = num()
                if x is None or y is None: break
                if cmd.islower(): x += cur[0]; y += cur[1]
                segs.append((cur, (x, y))); cur = (x, y)
            elif cmd in 'Tt':
                x = num(); y = num()
                if x is None or y is None: break
                if cmd == 't': x += cur[0]; y += cur[1]
                segs.append((cur, (x, y))); cur = (x, y)
            elif cmd in 'Aa':
                for _ in range(5):
                    if num() is None: break
                x = num(); y = num()
                if x is None or y is None: break
                if cmd == 'a': x += cur[0]; y += cur[1]
                segs.append((cur, (x, y))); cur = (x, y)
            else:
                i += 1
        except Exception:
            break
    return segs


def parse_transform(s):
    """Return a 2x3 affine matrix for common SVG transforms."""
    m = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    if not s:
        return m
    def mul(a, b):
        return (
            a[0]*b[0] + a[2]*b[1], a[1]*b[0] + a[3]*b[1],
            a[0]*b[2] + a[2]*b[3], a[1]*b[2] + a[3]*b[3],
            a[0]*b[4] + a[2]*b[5] + a[4], a[1]*b[4] + a[3]*b[5] + a[5],
        )
    for name, args in re.findall(r'(\w+)\s*\(([^)]*)\)', s):
        vals = [float(x) for x in re.findall(r'[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?', args)]
        if name == 'translate' and vals:
            tx = vals[0]; ty = vals[1] if len(vals) > 1 else 0.0
            t = (1, 0, 0, 1, tx, ty)
        elif name == 'scale' and vals:
            sx = vals[0]; sy = vals[1] if len(vals) > 1 else sx
            t = (sx, 0, 0, sy, 0, 0)
        elif name == 'rotate' and vals:
            a = math.radians(vals[0]); c, sn = math.cos(a), math.sin(a)
            t = (c, sn, -sn, c, 0, 0)
            if len(vals) >= 3:
                cx, cy = vals[1], vals[2]
                t = mul((1,0,0,1,cx,cy), mul(t, (1,0,0,1,-cx,-cy)))
        elif name == 'matrix' and len(vals) >= 6:
            t = tuple(vals[:6])
        else:
            continue
        m = mul(m, t)
    return m


def apply_matrix(m, p):
    return (m[0]*p[0] + m[2]*p[1] + m[4], m[1]*p[0] + m[3]*p[1] + m[5])


def parse_svg_geometry(text, warnings):
    if len(text.encode('utf-8', 'replace')) > MAX_SVG:
        fail('SVG too large')
    text = re.sub(r'<!DOCTYPE[^>]*>', '', text, flags=re.I | re.S)
    text = re.sub(r'<!ENTITY[^>]*>', '', text, flags=re.I | re.S)
    segs = []
    stack = [(1.0, 0.0, 0.0, 1.0, 0.0, 0.0)]
    token_re = re.compile(r'<(/?)([A-Za-z0-9_:.-]+)([^>]*)>', re.S)
    pos = 0
    for m in token_re.finditer(text):
        if len(segs) >= MAX_WALLS * 8:
            break
        pos = m.start()
        closing, name, attrs = m.group(1), local_name(m.group(2)), m.group(3)
        if closing:
            if len(stack) > 1 and name not in ('line','rect','polyline','polygon','path','image'):
                stack.pop()
            continue
        selfclose = attrs.rstrip().endswith('/')
        if name in ('svg', 'g'):
            if not selfclose:
                stack.append(stack[-1] if 'transform' not in attrs else parse_transform(attr(attrs, 'transform')))
            continue
        mat = stack[-1]
        if 'transform' in attrs:
            mat = parse_transform(attr(attrs, 'transform'))
            def mul(a, b):
                return (a[0]*b[0]+a[2]*b[1], a[1]*b[0]+a[3]*b[1], a[0]*b[2]+a[2]*b[3], a[1]*b[2]+a[3]*b[3], a[0]*b[4]+a[2]*b[5]+a[4], a[1]*b[4]+a[3]*b[5]+a[5])
            mat = mul(stack[-1], mat)
        def add(a, b):
            a = apply_matrix(mat, a); b = apply_matrix(mat, b)
            if (a[0]-b[0])**2 + (a[1]-b[1])**2 > 1e-12:
                segs.append((a, b))
        if name == 'line':
            try:
                add((float(attr(attrs,'x1') or 0), float(attr(attrs,'y1') or 0)),
                    (float(attr(attrs,'x2') or 0), float(attr(attrs,'y2') or 0)))
            except ValueError: pass
        elif name == 'rect':
            try:
                x = float(attr(attrs,'x') or 0); y = float(attr(attrs,'y') or 0)
                w = float(attr(attrs,'width') or 0); h = float(attr(attrs,'height') or 0)
                for a,b in [((x,y),(x+w,y)),((x+w,y),(x+w,y+h)),((x+w,y+h),(x,y+h)),((x,y+h),(x,y))]: add(a,b)
            except ValueError: pass
        elif name in ('polyline','polygon'):
            nums = [float(v) for v in re.findall(r'[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?', attr(attrs,'points') or '')]
            pts = list(zip(nums[0::2], nums[1::2]))
            for a,b in zip(pts, pts[1:]): add(a,b)
            if name == 'polygon' and len(pts) > 2: add(pts[-1], pts[0])
        elif name == 'path':
            for a,b in path_segments(attr(attrs,'d') or ''): add(a,b)
        if not selfclose and name in ('g','svg'):
            pass
    return segs


def make_floor(floor_id, name, elevation, segs, warnings, background=None, width_m=None, height_m=None, scale=1.0, scale_source='assumed', confidence=0.1, material_hints=None, crop=True, wall_profiles=None):
    clean = []
    clean_profiles = []
    for idx, (a, b) in enumerate(segs[:MAX_WALLS * 4]):
        if all(math.isfinite(v) for v in (a[0], a[1], b[0], b[1])) and (a[0]-b[0])**2 + (a[1]-b[1])**2 > 1e-10:
            clean.append((a, b))
            clean_profiles.append(wall_profiles[idx] if wall_profiles is not None and idx < len(wall_profiles) else None)
    if len(clean) > MAX_WALLS:
        warn(warnings, f'floor {floor_id}: wall count truncated to {MAX_WALLS}')
        clean = clean[:MAX_WALLS]
        clean_profiles = clean_profiles[:MAX_WALLS]
    if clean:
        minx = min(min(a[0], b[0]) for a, b in clean)
        miny = min(min(a[1], b[1]) for a, b in clean)
        maxx = max(max(a[0], b[0]) for a, b in clean)
        maxy = max(max(a[1], b[1]) for a, b in clean)
    else:
        minx = miny = 0.0
        maxx = width_m or 10.0
        maxy = height_m or 10.0
    if not crop:
        minx = miny = 0.0
        maxx = width_m if width_m is not None else maxx
        maxy = height_m if height_m is not None else maxy
    w = (maxx - minx) if width_m is None else width_m
    h = (maxy - miny) if height_m is None else height_m
    if not (w > 0): w = 10.0
    if not (h > 0): h = 10.0
    walls = []
    for idx, (a, b) in enumerate(clean):
        walls.append({
            'id': f'w{idx+1}',
            'start': {'x': round(a[0]-minx, 6), 'y': round(a[1]-miny, 6)},
            'end': {'x': round(b[0]-minx, 6), 'y': round(b[1]-miny, 6)},
            'profile': clean_profiles[idx] if idx < len(clean_profiles) else None,
            'attenuation_db': None,
            'material_hint': (material_hints or {}).get(idx),
        })
    svg = emit_svg(w, h, walls, background)
    return {
        'id': str(floor_id), 'name': name or str(floor_id), 'elevation_m': elevation,
        'width_m': round(w, 6), 'height_m': round(h, 6),
        'scale_m_per_unit': scale, 'scale_source': scale_source, 'scale_confidence': confidence,
        'walls': walls, 'openings': [], 'rooms': [], 'svg': svg,
    }


def emit_svg(width_m, height_m, walls, background=None):
    esc = lambda s: saxutils.escape(str(s), {'"': '&quot;'})
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width_m}m" height="{height_m}m" viewBox="0 0 {width_m} {height_m}">',
             f'<rect x="0" y="0" width="{width_m}" height="{height_m}" fill="#ffffff"/>']
    if background:
        mime, b64 = background
        if mime in ('image/png', 'image/jpeg'):
            parts.append(f'<image x="0" y="0" width="{width_m}" height="{height_m}" preserveAspectRatio="none" href="data:{mime};base64,{b64}"/>')
    sw = max(0.03, min(width_m, height_m) / 600.0)
    for w in walls:
        a, b = w['start'], w['end']
        parts.append(f'<line x1="{a["x"]}" y1="{a["y"]}" x2="{b["x"]}" y2="{b["y"]}" stroke="#334e68" stroke-width="{sw}" stroke-linecap="square"/>')
    parts.append('</svg>')
    return ''.join(parts)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def detect_image_dims(data):
    if data[:8] == b'\x89PNG\r\n\x1a\n' and len(data) >= 24:
        return int.from_bytes(data[16:20], 'big'), int.from_bytes(data[20:24], 'big')
    if data[:2] == b'\xff\xd8':
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xff: i += 1; continue
            marker = data[i+1]; i += 2
            if marker in (0xd8, 0xd9): continue
            if i + 2 > len(data): break
            ln = int.from_bytes(data[i:i+2], 'big')
            if marker in range(0xc0, 0xc4):
                if i + 7 <= len(data):
                    return int.from_bytes(data[i+5:i+7], 'big'), int.from_bytes(data[i+3:i+5], 'big')
            i += ln
    return None


def import_svg(path, options, warnings):
    data = open(path, 'rb').read()
    text = data.decode('utf-8', 'replace')
    floor_id = str(options.get('floor_id') or '0')
    vb = re.search(r'<svg[^>]*\bviewBox\s*=\s*["\']([^"\']+)', text, re.I)
    view = (0.0, 0.0, 0.0, 0.0)
    if vb:
        try:
            vals = [float(x) for x in re.split(r'[ ,]+', vb.group(1).strip()) if x]
            if len(vals) == 4:
                view = (vals[0], vals[1], vals[2], vals[3])
        except ValueError:
            pass
    if view[2] <= 0 or view[3] <= 0:
        mw = re.search(r'<svg[^>]*\bwidth\s*=\s*["\']([^"\']+)', text, re.I)
        mh = re.search(r'<svg[^>]*\bheight\s*=\s*["\']([^"\']+)', text, re.I)
        view = (0.0, 0.0, parse_unitless_px(mw.group(1) if mw else '') or 0.0,
                parse_unitless_px(mh.group(1) if mh else '') or 0.0)
    segs = extract_svg_wall_segments(text, view, warnings)
    w = options.get('width_m')
    h = options.get('height_m')
    scale = options.get('scale_m_per_unit')
    scale_source = 'explicit'
    conf = 1.0
    mw = re.search(r'<svg[^>]*\bwidth\s*=\s*["\']([^"\']+)', text, re.I)
    mh = re.search(r'<svg[^>]*\bheight\s*=\s*["\']([^"\']+)', text, re.I)
    w_attr = mw.group(1) if mw else None
    h_attr = mh.group(1) if mh else None
    if not scale:
        if w:
            denom = view[2] if view[2] > 0 else max((max(a[0], b[0]) for a, b in segs), default=1) - min((min(a[0], b[0]) for a, b in segs), default=0)
            scale = w / max(1e-9, denom)
            scale_source = 'explicit_width'
        elif h:
            denom = view[3] if view[3] > 0 else max((max(a[1], b[1]) for a, b in segs), default=1) - min((min(a[1], b[1]) for a, b in segs), default=0)
            scale = h / max(1e-9, denom)
            scale_source = 'explicit_height'
        else:
            wm = parse_physical_length_m(w_attr)
            hm = parse_physical_length_m(h_attr)
            px_w = parse_unitless_px(w_attr)
            px_h = parse_unitless_px(h_attr)
            if wm:
                scale = wm / view[2] if view[2] > 0 else 0.001
                scale_source, conf = 'svg_units', 0.95
            elif hm:
                scale = hm / view[3] if view[3] > 0 else 0.001
                scale_source, conf = 'svg_units', 0.95
            elif view[2] > 0 and view[3] > 0 and (px_w or px_h):
                width_m = (px_w * 0.01) if px_w else (px_h * 0.01 * view[2] / view[3])
                scale = width_m / view[2]
                scale_source, conf = 'svg_px_10mm', 0.5
                warn(warnings, 'unitless SVG size assumed at 10 mm/px; calibrate scale if needed')
            elif view[2] > 0 and view[3] > 0:
                scale, scale_source, conf = 0.001, 'svg_viewbox_mm', 0.4
                warn(warnings, 'SVG has no physical units; assuming viewBox units are millimetres')
            else:
                scale, scale_source, conf = 0.01, 'assumed', 0.1
                warn(warnings, 'SVG has no physical units; calibrate scale in review')
    origin_x, origin_y = view[0], view[1]
    scaled = []
    thicknesses = []
    for a, b, thickness_units in segs:
        sa = ((a[0]-origin_x)*scale, (a[1]-origin_y)*scale)
        sb = ((b[0]-origin_x)*scale, (b[1]-origin_y)*scale)
        scaled.append((sa, sb))
        thicknesses.append(thickness_units * scale)
    if scaled:
        minx = min(min(a[0], b[0]) for a, b in scaled); maxx = max(max(a[0], b[0]) for a, b in scaled)
        miny = min(min(a[1], b[1]) for a, b in scaled); maxy = max(max(a[1], b[1]) for a, b in scaled)
    else:
        minx = maxx = miny = maxy = 0.0
    tol = max(maxx - minx, maxy - miny) * 0.02
    def near(v, lo, hi):
        return v <= lo + tol or v >= hi - tol
    profiles = []
    for (sa, sb), th in zip(scaled, thicknesses):
        horizontal = abs(sb[0] - sa[0]) >= abs(sb[1] - sa[1])
        if horizontal:
            exterior = near(sa[1], miny, maxy) and near(sb[1], miny, maxy)
        else:
            exterior = near(sa[0], minx, maxx) and near(sb[0], minx, maxx)
        profiles.append(guess_wall_profile(th, exterior))
    width_m = w if w else (view[2] * scale if view[2] > 0 else (max((max(a[0],b[0]) for a,b in scaled), default=10.0)))
    height_m = h if h else (view[3] * scale if view[3] > 0 else (max((max(a[1],b[1]) for a,b in scaled), default=10.0)))
    elevation = float(options.get('elevation_m') or 0.0)
    floor = make_floor(floor_id, options.get('name') or ('Floor ' + floor_id), elevation, scaled, warnings, width_m=width_m, height_m=height_m, scale=scale, scale_source=scale_source, confidence=conf, crop=False, wall_profiles=profiles)
    return [floor]


def import_pdf(path, options, warnings):
    page = int(options.get('page') or 1)
    page = max(1, min(1000, page))
    tmp = tempfile.mkdtemp(prefix='pdf-')
    try:
        svg_path = os.path.join(tmp, 'page.svg')
        have_vector = False
        if shutil.which('pdftocairo'):
            r = subprocess.run(['pdftocairo', '-svg', '-f', str(page), '-l', str(page), path, svg_path],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
            if r.returncode == 0 and os.path.exists(svg_path):
                have_vector = True
        if have_vector:
            text = open(svg_path, 'r', encoding='utf-8', errors='replace').read()
            segs = parse_svg_geometry(text, warnings)
            if segs:
                m = re.search(r'<svg[^>]*\bwidth\s*=\s*["\']([^"\']+)', text, re.I)
                wm = parse_length_m(m.group(1)) if m else None
                scale = options.get('scale_m_per_unit')
                if scale:
                    source, conf = 'explicit', 1.0
                elif wm:
                    vb = re.search(r'<svg[^>]*\bviewBox\s*=\s*["\']([^"\']+)', text, re.I)
                    denom = None
                    if vb:
                        try: denom = float(vb.group(1).replace(',', ' ').split()[2])
                        except Exception: denom = None
                    scale = wm / denom if denom else 0.001
                    source, conf = 'pdf_units', 0.9
                else:
                    scale, source, conf = 0.001, 'assumed', 0.1
                    warn(warnings, 'PDF vector page has no physical units; calibrate scale in review')
                scaled = [((a[0]*scale, a[1]*scale), (b[0]*scale, b[1]*scale)) for a, b in segs]
                fid = str(options.get('floor_id') or '0')
                elevation = float(options.get('elevation_m') or 0.0)
                return [make_floor(fid, options.get('name') or f'PDF page {page}', elevation, scaled, warnings, width_m=options.get('width_m'), height_m=options.get('height_m'), scale=scale, scale_source=source, confidence=conf)]
        # Raster fallback: render PNG and embed as background; user traces/calibrates.
        if not shutil.which('pdftoppm'):
            fail('PDF backend requires pdftocairo/pdftoppm (poppler-utils)')
        png_prefix = os.path.join(tmp, 'page')
        dpi = max(30, min(300, int(options.get('dpi') or 120)))
        r = subprocess.run(['pdftoppm', '-png', '-r', str(dpi), '-f', str(page), '-l', str(page), '-singlefile', path, png_prefix],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        png = png_prefix + '.png'
        if r.returncode != 0 or not os.path.exists(png):
            fail('PDF page render failed')
        data = open(png, 'rb').read()
        dims = detect_image_dims(data)
        if not dims:
            fail('could not determine rendered PDF image size')
        pw, ph = dims
        width_m = options.get('width_m') or 10.0
        height_m = options.get('height_m') or (width_m * ph / max(1, pw))
        scale = options.get('scale_m_per_unit') or (width_m / pw)
        warn(warnings, 'PDF is raster/scanned; walls need manual tracing and scale calibration')
        b64 = base64.b64encode(data).decode('ascii')
        fid = str(options.get('floor_id') or '0')
        elevation = float(options.get('elevation_m') or 0.0)
        return [make_floor(fid, options.get('name') or f'PDF page {page}', elevation, [], warnings, background=('image/png', b64), width_m=width_m, height_m=height_m, scale=scale, scale_source='raster_assumed', confidence=0.1)]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def dxf_material_hint(layer):
    l = (layer or '').lower()
    for key, hint in [('concrete','concrete'), ('beton','concrete'), ('brick','brick'), ('gypsum','wood_gypsum'), ('wood','wood_gypsum'), ('glass','glass'), ('window','glass'), ('metal','metalstud_rockwool_gypsum'), ('steel','metalstud_rockwool_gypsum')]:
        if key in l:
            return hint
    return None


def import_dxf(path, options, warnings):
    try:
        import ezdxf
    except Exception:
        fail('DXF backend requires Python package ezdxf')
    try:
        doc = ezdxf.readfile(path)
    except Exception as e:
        fail(f'DXF parse failed: {e}')
    msp = doc.modelspace()
    unit = int(doc.header.get('$INSUNITS', 0) or 0)
    unit_m = {1: 0.0254, 2: 0.3048, 4: 0.001, 5: 0.01, 6: 1.0, 14: 0.1}.get(unit, 1.0)
    if unit == 0:
        warn(warnings, 'DXF has no $INSUNITS; assuming metres (calibrate if needed)')
    by_floor = {}
    def floor_key(layer):
        m = re.search(r'(?i)(?:floor|level|storey|story|geschoss|verdieping)[^0-9]*(-?[0-9]+)', layer or '')
        if m:
            k = m.group(1).lstrip('+')
        else:
            m = re.search(r'(?i)(-?[0-9]+)[^0-9]*(?:floor|level|storey|story)', layer or '')
            k = m.group(1).lstrip('+') if m else '0'
        if k not in by_floor and len(by_floor) >= 64:
            return '1'
        return k
    def add(a, b, layer=''):
        fk = floor_key(layer)
        ent = by_floor.setdefault(fk, {'segs': [], 'hints': {}})
        if len(ent['segs']) >= MAX_WALLS * 4: return
        if not all(math.isfinite(v) for v in (a[0], a[1], b[0], b[1])): return
        if (a[0]-b[0])**2 + (a[1]-b[1])**2 <= 1e-12: return
        ent['hints'][len(ent['segs'])] = dxf_material_hint(layer)
        ent['segs'].append(((a[0]*unit_m, a[1]*unit_m), (b[0]*unit_m, b[1]*unit_m)))
    def process(e, depth=0):
        if depth > 4: return
        t = e.dxftype(); layer = getattr(e.dxf, 'layer', '')
        low = (layer or '').lower()
        if any(k in low for k in ('text','dim','annot','hatch','furn','defpoints')) or t in ('TEXT','MTEXT','DIMENSION','HATCH','POINT'):
            return
        if t == 'LINE':
            add((e.dxf.start.x, e.dxf.start.y), (e.dxf.end.x, e.dxf.end.y), layer)
        elif t == 'LWPOLYLINE':
            pts = [(p[0], p[1]) for p in e.get_points()]
            for a, b in zip(pts, pts[1:]): add(a, b, layer)
            if getattr(e, 'closed', False) and len(pts) > 2: add(pts[-1], pts[0], layer)
        elif t == 'POLYLINE':
            pts = [(v.dxf.location.x, v.dxf.location.y) for v in e.vertices]
            for a, b in zip(pts, pts[1:]): add(a, b, layer)
            if getattr(e, 'is_closed', False) and len(pts) > 2: add(pts[-1], pts[0], layer)
        elif t == 'CIRCLE':
            c = e.dxf.center; r = e.dxf.radius
            for i in range(16):
                a0 = 2*math.pi*i/16; a1 = 2*math.pi*(i+1)/16
                add((c.x+r*math.cos(a0), c.y+r*math.sin(a0)), (c.x+r*math.cos(a1), c.y+r*math.sin(a1)), layer)
        elif t == 'ARC':
            c = e.dxf.center; r = e.dxf.radius
            a0 = math.radians(e.dxf.start_angle); a1 = math.radians(e.dxf.end_angle)
            if a1 <= a0: a1 += 2*math.pi
            for i in range(12):
                t0 = a0 + (a1-a0)*i/12; t1 = a0 + (a1-a0)*(i+1)/12
                add((c.x+r*math.cos(t0), c.y+r*math.sin(t0)), (c.x+r*math.cos(t1), c.y+r*math.sin(t1)), layer)
        elif t == 'SPLINE':
            try:
                pts = [(p.x, p.y) for p in e.flattening(0.05)]
                for a, b in zip(pts, pts[1:]): add(a, b, layer)
            except Exception: pass
        elif t == 'ELLIPSE':
            try:
                pts = [(p.x, p.y) for p in e.flattening(0.05)]
                for a, b in zip(pts, pts[1:]): add(a, b, layer)
            except Exception: pass
        elif t == 'INSERT':
            try:
                for sub in e.virtual_entities(): process(sub, depth+1)
            except Exception: pass
    for e in msp:
        process(e)
    if not by_floor:
        fail('DXF contains no supported wall geometry')
    if len(by_floor) > 1:
        warn(warnings, f'DXF floor layers detected ({len(by_floor)} floors); verify floor elevations/offsets in review')
    def num_key(k):
        try: return (0, int(k))
        except Exception: return (1, k)
    keys = sorted(by_floor.keys(), key=num_key)
    nums = []
    for k in keys:
        try: nums.append(int(k))
        except Exception: pass
    base = min(nums) if nums else 0
    out = []
    for fid in keys:
        ent = by_floor[fid]
        try: elev = (int(fid) - base) * 3.0
        except Exception: elev = 0.0
        out.append(make_floor(fid, f'Floor {fid}', elev, ent['segs'], warnings, width_m=options.get('width_m'), height_m=options.get('height_m'), scale=1.0, scale_source='dxf_units', confidence=0.9, material_hints=ent['hints']))
    return out

def import_dwg(path, options, warnings):
    tmp = tempfile.mkdtemp(prefix='dwg-')
    try:
        out_dxf = os.path.join(tmp, 'converted.dxf')
        conv = shutil.which('dwg2dxf')
        if conv:
            r = subprocess.run([conv, '-o', out_dxf, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            if r.returncode != 0 or not os.path.exists(out_dxf):
                fail('dwg2dxf conversion failed')
            return import_dxf(out_dxf, options, warnings)
        oda = os.environ.get('WAVETAIL_ODA_CONVERTER') or shutil.which('ODAFileConverter')
        if oda:
            outdir = os.path.join(tmp, 'oda')
            os.makedirs(outdir, exist_ok=True)
            r = subprocess.run([oda, tmp, outdir, 'ACAD2018', 'DXF', '0', '1', os.path.basename(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
            if r.returncode == 0:
                for name in os.listdir(outdir):
                    if name.lower().endswith('.dxf'):
                        return import_dxf(os.path.join(outdir, name), options, warnings)
        fail('DWG backend requires dwg2dxf (libredwg-tools) or ODAFileConverter')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def import_ifc(path, options, warnings):
    tmpzip = None
    if path.lower().endswith('.ifczip'):
        import zipfile
        try:
            zf = zipfile.ZipFile(path)
            names = [n for n in zf.namelist() if n.lower().endswith('.ifc')]
            if not names:
                fail('ifczip contains no .ifc file')
            tmpzip = tempfile.mkdtemp(prefix='ifczip-')
            target = os.path.join(tmpzip, 'model.ifc')
            with zf.open(names[0]) as src, open(target, 'wb') as dst:
                total = 0
                while True:
                    chunk = src.read(65536)
                    if not chunk: break
                    total += len(chunk)
                    if total > 128 * 1024 * 1024:
                        fail('ifczip .ifc exceeds 128 MiB')
                    dst.write(chunk)
            path = target
        except RuntimeError:
            raise
        except Exception as e:
            fail(f'ifczip extract failed: {e}')
    try:
        return _import_ifc_open(path, options, warnings)
    finally:
        if tmpzip:
            shutil.rmtree(tmpzip, ignore_errors=True)


def _import_ifc_open(path, options, warnings):
    try:
        import ifcopenshell
        import ifcopenshell.geom
        import ifcopenshell.util.unit
        import ifcopenshell.util.placement
        import ifcopenshell.util.element
    except Exception:
        fail('IFC backend requires Python package ifcopenshell')
    try:
        model = ifcopenshell.open(path)
    except Exception as e:
        fail(f'IFC parse failed: {e}')
    try:
        unit_scale = ifcopenshell.util.unit.calculate_unit_scale(model)
    except Exception:
        unit_scale = 1.0
    settings = ifcopenshell.geom.settings()
    try:
        settings.set('use-world-coords', True)
    except Exception:
        pass
    storeys = list(model.by_type('IfcBuildingStorey'))[:64]
    storey_by_id = {s.GlobalId: s for s in storeys}
    floors = {}
    for s in storeys:
        fid = re.sub(r'[^A-Za-z0-9_.-]+', '_', (s.Name or s.GlobalId[-8:])).strip('_') or '1'
        elev = float(getattr(s, 'Elevation', 0.0) or 0.0) * unit_scale
        floors[s.GlobalId] = {'id': fid, 'name': s.Name or f'Storey {fid}', 'elev': elev, 'segs': [], 'hints': {}}
    # Walls and slabs. Extract world-space vertices, project walls to an OBB line.
    for typ in ('IfcWall', 'IfcWallStandardCase'):
        for e in model.by_type(typ):
            try:
                shape = ifcopenshell.geom.create_shape(settings, e)
                verts = shape.geometry.verts
                if not verts: continue
                pts = [(verts[i]*unit_scale, verts[i+1]*unit_scale, verts[i+2]*unit_scale) for i in range(0, len(verts)-2, 3)]
                # Container storey
                cont = None
                try:
                    c = ifcopenshell.util.element.get_container(e)
                    while c is not None and not c.is_a('IfcBuildingStorey'):
                        c = ifcopenshell.util.element.get_container(c)
                    if c is not None: cont = c.GlobalId
                except Exception: pass
                if cont not in floors:
                    if floors:
                        cont = next(iter(floors))
                    else:
                        fid = '0'; floors['_'] = {'id': fid, 'name': 'IFC Storey', 'elev': 0.0, 'segs': [], 'hints': {}}; cont = '_'
                f = floors[cont]
                xs = [p[0] for p in pts]; ys = [p[1] for p in pts]
                cx = sum(xs)/len(xs); cy = sum(ys)/len(ys)
                # PCA on XY
                sxx = sum((x-cx)**2 for x in xs); syy = sum((y-cy)**2 for y in ys); sxy = sum((x-cx)*(y-cy) for x,y in zip(xs,ys))
                ang = 0.5 * math.atan2(2*sxy, sxx - syy)
                ux, uy = math.cos(ang), math.sin(ang)
                proj = [(x-cx)*ux + (y-cy)*uy for x,y in zip(xs,ys)]
                perp = [-(x-cx)*uy + (y-cy)*ux for x,y in zip(xs,ys)]
                a = (cx + min(proj)*ux, cy + min(proj)*uy)
                b = (cx + max(proj)*ux, cy + max(proj)*uy)
                if (a[0]-b[0])**2 + (a[1]-b[1])**2 > 1e-6:
                    f['segs'].append((a,b))
                    hint = None
                    try:
                        mats = ifcopenshell.util.element.get_materials(e)
                        names = ' '.join((getattr(m, 'Name', '') or '') for m in mats)
                        hint = dxf_material_hint(names)
                    except Exception: pass
                    f['hints'][len(f['segs'])-1] = hint
            except Exception as ex:
                warn(warnings, f'IFC wall {getattr(e, "GlobalId", "?")}: geometry skipped ({ex})')
    out = []
    for f in floors.values():
        if not f['segs']:
            continue
        # widths/heights computed by make_floor; material hints passed
        fl = make_floor(f['id'], f['name'], f['elev'], f['segs'], warnings, material_hints=f['hints'])
        out.append(fl)
    if not out:
        fail('IFC contains no supported wall geometry')
    return out


def import_raster(path, options, warnings):
    data = open(path, 'rb').read()
    dims = detect_image_dims(data)
    if not dims:
        fail('unsupported raster image (need PNG/JPEG)')
    pw, ph = dims
    width_m = options.get('width_m') or (pw * 0.01)
    height_m = options.get('height_m') or (ph * 0.01 if not options.get('width_m') else (width_m * ph / max(1, pw)))
    scale = options.get('scale_m_per_unit') or (width_m / pw)
    mime = 'image/png' if data[:8] == b'\x89PNG\r\n\x1a\n' else 'image/jpeg'
    b64 = base64.b64encode(data).decode('ascii')
    warn(warnings, 'raster image imported as background at assumed 10 mm/px; trace walls and calibrate scale in review')
    fid = str(options.get('floor_id') or '0')
    elevation = float(options.get('elevation_m') or 0.0)
    return [make_floor(fid, options.get('name') or ('Floor ' + fid), elevation, [], warnings, background=(mime, b64), width_m=width_m, height_m=height_m, scale=scale, scale_source='raster_assumed', confidence=0.1)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', required=True)
    ap.add_argument('--output-dir', required=True)
    ap.add_argument('--format', default='auto')
    ap.add_argument('--filename', default='')
    ap.add_argument('--options', default='{}')
    args = ap.parse_args()
    try:
        if not os.path.isfile(args.input):
            fail('input file missing')
        if os.path.getsize(args.input) > MAX_INPUT:
            fail('input file too large')
        options = json.loads(args.options or '{}')
        if not isinstance(options, dict):
            fail('options must be an object')
        fmt = (args.format or 'auto').lower()
        name = args.filename or os.path.basename(args.input)
        ext = os.path.splitext(name)[1].lower()
        if fmt == 'auto':
            fmt = {'.pdf':'pdf','.dxf':'dxf','.dwg':'dwg','.ifc':'ifc','.ifczip':'ifc','.svg':'svg','.png':'raster','.jpg':'raster','.jpeg':'raster'}.get(ext, '')
        warnings = []
        if fmt == 'pdf': floors = import_pdf(args.input, options, warnings)
        elif fmt == 'dxf': floors = import_dxf(args.input, options, warnings)
        elif fmt == 'dwg': floors = import_dwg(args.input, options, warnings)
        elif fmt == 'ifc': floors = import_ifc(args.input, options, warnings)
        elif fmt == 'svg': floors = import_svg(args.input, options, warnings)
        elif fmt == 'raster': floors = import_raster(args.input, options, warnings)
        else: fail(f'unsupported format: {fmt or ext or "unknown"}')
        if len(floors) > 64:
            warn(warnings, 'floor count truncated to 64')
            floors = floors[:64]
        model = {
            'schema_version': 1,
            'source': {
                'format': fmt, 'filename': os.path.basename(name), 'sha256': sha256_file(args.input),
                'parser': f'wavetail-floorplan-worker:{fmt}', 'warnings': warnings,
            },
            'floors': floors,
        }
        os.makedirs(args.output_dir, exist_ok=True)
        model_path = os.path.join(args.output_dir, 'model.json')
        with open(model_path, 'w', encoding='utf-8') as f:
            json.dump(model, f, ensure_ascii=False)
        print(json.dumps({'ok': True, 'model_file': model_path, 'warnings': warnings}))
    except Exception as e:
        print(json.dumps({'ok': False, 'error': str(e)}))
        sys.exit(1)

if __name__ == '__main__':
    main()
