use std::env;
use std::ffi::{c_char, c_double, c_int, c_long, c_short, c_uint, c_ulong, c_ushort, c_void, CString};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

const VERSION: &str = "1.7.0";

// ---------------- Minimal X11 / XShape / Cairo FFI ----------------

type Display = c_void;
type Visual = c_void;
type Window = c_ulong;
type Pixmap = c_ulong;
type Drawable = c_ulong;
type Colormap = c_ulong;
type Atom = c_ulong;
type CairoSurface = c_void;
type CairoT = c_void;

const TRUE_COLOR: c_int = 4;
const INPUT_OUTPUT: c_uint = 1;
const CW_BACK_PIXEL: c_ulong = 1 << 1;
const CW_BORDER_PIXEL: c_ulong = 1 << 3;
const CW_OVERRIDE_REDIRECT: c_ulong = 1 << 9;
const CW_EVENT_MASK: c_ulong = 1 << 11;
const CW_COLORMAP: c_ulong = 1 << 13;
const EXPOSURE_MASK: c_long = 1 << 15;
const ALLOC_NONE: c_int = 0;

const SHAPE_BOUNDING: c_int = 0;
const SHAPE_INPUT: c_int = 2;
const SHAPE_SET: c_int = 0;

const CAIRO_OPERATOR_CLEAR: c_int = 0;
const CAIRO_OPERATOR_SOURCE: c_int = 1;
const CAIRO_OPERATOR_OVER: c_int = 2;
const CAIRO_LINE_CAP_ROUND: c_int = 1;
const CAIRO_LINE_JOIN_ROUND: c_int = 1;
const CAIRO_FONT_SLANT_NORMAL: c_int = 0;
const CAIRO_FONT_WEIGHT_BOLD: c_int = 1;

const POLLIN: c_short = 0x0001;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct XVisualInfo {
    visual: *mut Visual,
    visualid: c_ulong,
    screen: c_int,
    depth: c_int,
    class: c_int,
    red_mask: c_ulong,
    green_mask: c_ulong,
    blue_mask: c_ulong,
    colormap_size: c_int,
    bits_per_rgb: c_int,
}

#[repr(C)]
struct XSetWindowAttributes {
    background_pixmap: Pixmap,
    background_pixel: c_ulong,
    border_pixmap: Pixmap,
    border_pixel: c_ulong,
    bit_gravity: c_int,
    win_gravity: c_int,
    backing_store: c_int,
    backing_planes: c_ulong,
    backing_pixel: c_ulong,
    save_under: c_int,
    event_mask: c_long,
    do_not_propagate_mask: c_long,
    override_redirect: c_int,
    colormap: Colormap,
    cursor: c_ulong,
}

#[repr(C)]
struct XRectangle {
    x: c_short,
    y: c_short,
    width: c_ushort,
    height: c_ushort,
}

#[repr(C)]
struct XEvent {
    pad: [c_long; 24],
}

#[repr(C)]
#[derive(Default)]
struct CairoTextExtents {
    x_bearing: c_double,
    y_bearing: c_double,
    width: c_double,
    height: c_double,
    x_advance: c_double,
    y_advance: c_double,
}

#[link(name = "X11")]
extern "C" {
    fn XOpenDisplay(display_name: *const c_char) -> *mut Display;
    fn XCloseDisplay(display: *mut Display) -> c_int;
    fn XDefaultScreen(display: *mut Display) -> c_int;
    fn XRootWindow(display: *mut Display, screen_number: c_int) -> Window;
    fn XDisplayWidth(display: *mut Display, screen_number: c_int) -> c_int;
    fn XDisplayHeight(display: *mut Display, screen_number: c_int) -> c_int;
    fn XDefaultVisual(display: *mut Display, screen_number: c_int) -> *mut Visual;
    fn XDefaultDepth(display: *mut Display, screen_number: c_int) -> c_int;
    fn XMatchVisualInfo(display: *mut Display, screen: c_int, depth: c_int, class: c_int, vinfo: *mut XVisualInfo) -> c_int;
    fn XCreateColormap(display: *mut Display, w: Window, visual: *mut Visual, alloc: c_int) -> Colormap;
    fn XCreateWindow(
        display: *mut Display,
        parent: Window,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
        border_width: c_uint,
        depth: c_int,
        class: c_uint,
        visual: *mut Visual,
        valuemask: c_ulong,
        attributes: *mut XSetWindowAttributes,
    ) -> Window;
    fn XCreatePixmap(display: *mut Display, d: Drawable, width: c_uint, height: c_uint, depth: c_uint) -> Pixmap;
    fn XFreePixmap(display: *mut Display, pixmap: Pixmap) -> c_int;
    fn XMapRaised(display: *mut Display, w: Window) -> c_int;
    fn XUnmapWindow(display: *mut Display, w: Window) -> c_int;
    fn XFlush(display: *mut Display) -> c_int;
    fn XSync(display: *mut Display, discard: c_int) -> c_int;
    fn XPending(display: *mut Display) -> c_int;
    fn XNextEvent(display: *mut Display, event_return: *mut XEvent) -> c_int;
    fn XConnectionNumber(display: *mut Display) -> c_int;
    fn XInternAtom(display: *mut Display, atom_name: *const c_char, only_if_exists: c_int) -> Atom;
    fn XGetSelectionOwner(display: *mut Display, selection: Atom) -> Window;
    fn XChangeProperty(
        display: *mut Display,
        w: Window,
        property: Atom,
        type_: Atom,
        format: c_int,
        mode: c_int,
        data: *const u8,
        nelements: c_int,
    ) -> c_int;
}

#[link(name = "Xext")]
extern "C" {
    fn XShapeCombineRectangles(
        display: *mut Display,
        dest: Window,
        dest_kind: c_int,
        x_off: c_int,
        y_off: c_int,
        rectangles: *const XRectangle,
        n_rects: c_int,
        op: c_int,
        ordering: c_int,
    );
    fn XShapeCombineMask(
        display: *mut Display,
        dest: Window,
        dest_kind: c_int,
        x_off: c_int,
        y_off: c_int,
        src: Pixmap,
        op: c_int,
    );
}

#[link(name = "cairo")]
extern "C" {
    fn cairo_xlib_surface_create(
        dpy: *mut Display,
        drawable: Drawable,
        visual: *mut Visual,
        width: c_int,
        height: c_int,
    ) -> *mut CairoSurface;
    fn cairo_xlib_surface_create_for_bitmap(
        dpy: *mut Display,
        bitmap: Pixmap,
        screen: *mut c_void,
        width: c_int,
        height: c_int,
    ) -> *mut CairoSurface;
    fn cairo_surface_destroy(surface: *mut CairoSurface);
    fn cairo_surface_flush(surface: *mut CairoSurface);
    fn cairo_create(target: *mut CairoSurface) -> *mut CairoT;
    fn cairo_destroy(cr: *mut CairoT);
    fn cairo_set_operator(cr: *mut CairoT, op: c_int);
    fn cairo_set_source_rgba(cr: *mut CairoT, r: c_double, g: c_double, b: c_double, a: c_double);
    fn cairo_paint(cr: *mut CairoT);
    fn cairo_set_line_width(cr: *mut CairoT, width: c_double);
    fn cairo_set_line_cap(cr: *mut CairoT, cap: c_int);
    fn cairo_set_line_join(cr: *mut CairoT, join: c_int);
    fn cairo_new_path(cr: *mut CairoT);
    fn cairo_move_to(cr: *mut CairoT, x: c_double, y: c_double);
    fn cairo_line_to(cr: *mut CairoT, x: c_double, y: c_double);
    fn cairo_arc(cr: *mut CairoT, xc: c_double, yc: c_double, radius: c_double, a1: c_double, a2: c_double);
    fn cairo_close_path(cr: *mut CairoT);
    fn cairo_stroke(cr: *mut CairoT);
    fn cairo_fill(cr: *mut CairoT);
    fn cairo_fill_preserve(cr: *mut CairoT);
    fn cairo_select_font_face(cr: *mut CairoT, family: *const c_char, slant: c_int, weight: c_int);
    fn cairo_set_font_size(cr: *mut CairoT, size: c_double);
    fn cairo_text_extents(cr: *mut CairoT, utf8: *const c_char, extents: *mut CairoTextExtents);
    fn cairo_show_text(cr: *mut CairoT, utf8: *const c_char);
}

#[link(name = "X11")]
extern "C" {
    fn XScreenOfDisplay(display: *mut Display, screen_number: c_int) -> *mut c_void;
}

extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    fn getuid() -> c_uint;
}

// ---------------- Minimal Zero-Dependency JSON Parser ----------------

#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(pairs) = self {
            for (k, v) in pairs {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }
    fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self { Some(s.as_str()) } else { None }
    }
    fn as_f64(&self) -> Option<f64> {
        if let Json::Num(n) = self { Some(*n) } else { None }
    }
    fn as_bool(&self) -> Option<bool> {
        if let Json::Bool(b) = self { Some(*b) } else { None }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        if let Json::Arr(a) = self { Some(a.as_slice()) } else { None }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self { bytes: s.as_bytes(), pos: 0 }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn parse_value(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(Json::Str),
            Some(b't') => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(Json::Bool(true))
                } else {
                    Err("invalid true".into())
                }
            }
            Some(b'f') => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(Json::Bool(false))
                } else {
                    Err("invalid false".into())
                }
            }
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(Json::Null)
                } else {
                    Err("invalid null".into())
                }
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_num(),
            _ => Err(format!("unexpected char at {}", self.pos)),
        }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected quote".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape".into());
                }
                match self.bytes[self.pos] {
                    b'"' => { out.push('"'); self.pos += 1; }
                    b'\\' => { out.push('\\'); self.pos += 1; }
                    b'/' => { out.push('/'); self.pos += 1; }
                    b'n' => { out.push('\n'); self.pos += 1; }
                    b'r' => { out.push('\r'); self.pos += 1; }
                    b't' => { out.push('\t'); self.pos += 1; }
                    b'u' => {
                        self.pos += 1;
                        if self.pos + 4 > self.bytes.len() {
                            return Err("short unicode escape".into());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|e| e.to_string())?;
                        let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.pos + 6 <= self.bytes.len()
                            && self.bytes[self.pos] == b'\\'
                            && self.bytes[self.pos + 1] == b'u'
                        {
                            let hex2 = std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6]).map_err(|e| e.to_string())?;
                            let low = u32::from_str_radix(hex2, 16).map_err(|e| e.to_string())?;
                            self.pos += 6;
                            let cp = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            if let Some(ch) = char::from_u32(cp) { out.push(ch); }
                        } else if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => { out.push(other as char); self.pos += 1; }
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|e| e.to_string())?;
                let ch = s.chars().next().ok_or("eof")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }
    fn parse_num(&mut self) -> Result<Json, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' => self.pos += 1,
                _ => break,
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        let n: f64 = s.parse().map_err(|_| format!("invalid num: {}", s))?;
        Ok(Json::Num(n))
    }
    fn parse_arr(&mut self) -> Result<Json, String> {
        self.pos += 1;
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => { self.pos += 1; return Ok(Json::Arr(arr)); }
                _ => return Err("expected , or ]".into()),
            }
        }
    }
    fn parse_obj(&mut self) -> Result<Json, String> {
        self.pos += 1;
        let mut pairs = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            let k = self.parse_str()?;
            if self.peek() != Some(b':') {
                return Err("expected :".into());
            }
            self.pos += 1;
            let v = self.parse_value()?;
            pairs.push((k, v));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => { self.pos += 1; return Ok(Json::Obj(pairs)); }
                _ => return Err("expected , or }".into()),
            }
        }
    }
}

// ---------------- Annotation Model ----------------

#[derive(Clone)]
struct Color {
    r: f64,
    g: f64,
    b: f64,
}

fn parse_color(hex: Option<&str>) -> Color {
    let s = hex.unwrap_or("#00E5FF").trim().trim_start_matches('#');
    if s.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&s[0..2], 16),
            u8::from_str_radix(&s[2..4], 16),
            u8::from_str_radix(&s[4..6], 16),
        ) {
            return Color { r: r as f64 / 255.0, g: g as f64 / 255.0, b: b as f64 / 255.0 };
        }
    }
    Color { r: 0.0, g: 0.898, b: 1.0 }
}

#[derive(Clone)]
enum Annotation {
    Box {
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        normalized: bool,
        label: String,
        color: Color,
        stroke: f64,
        fill_alpha: f64,
    },
    Circle {
        x: f64,
        y: f64,
        r: f64,
        normalized: bool,
        label: String,
        color: Color,
        stroke: f64,
        fill_alpha: f64,
    },
    Arrow {
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        normalized: bool,
        label: String,
        color: Color,
        stroke: f64,
    },
    Caption {
        text: String,
        position: String,
        color: Color,
    },
}

fn parse_items(j: &Json) -> Vec<Annotation> {
    let mut out = Vec::new();
    let Some(arr) = j.as_arr() else { return out; };
    for it in arr {
        let kind = it.get("type").and_then(|v| v.as_str()).unwrap_or("box");
        let normalized = it.get("normalized").and_then(|v| v.as_bool()).unwrap_or(false);
        let color = parse_color(it.get("color").and_then(|v| v.as_str()));
        let stroke = it.get("strokeWidth").or_else(|| it.get("stroke_width")).and_then(|v| v.as_f64()).unwrap_or(3.0).clamp(1.0, 20.0);
        let fill_alpha = it.get("fillOpacity").or_else(|| it.get("fill_opacity")).and_then(|v| v.as_f64()).unwrap_or(0.14).clamp(0.0, 0.85);
        let label = it.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string();
        match kind {
            "box" | "rect" => {
                let x = it.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let y = it.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let w = it.get("width").or_else(|| it.get("w")).and_then(|v| v.as_f64()).unwrap_or(120.0);
                let h = it.get("height").or_else(|| it.get("h")).and_then(|v| v.as_f64()).unwrap_or(60.0);
                out.push(Annotation::Box { x, y, w, h, normalized, label, color, stroke, fill_alpha });
            }
            "circle" | "ring" => {
                let x = it.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let y = it.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let r = it.get("radius").or_else(|| it.get("r")).and_then(|v| v.as_f64()).unwrap_or(36.0);
                out.push(Annotation::Circle { x, y, r, normalized, label, color, stroke, fill_alpha });
            }
            "arrow" | "line" => {
                let x1 = it.get("x1").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let y1 = it.get("y1").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let x2 = it.get("x2").and_then(|v| v.as_f64()).unwrap_or(100.0);
                let y2 = it.get("y2").and_then(|v| v.as_f64()).unwrap_or(100.0);
                out.push(Annotation::Arrow { x1, y1, x2, y2, normalized, label, color, stroke });
            }
            "caption" | "subtitle" | "toast" => {
                let text = it.get("text").or_else(|| it.get("label")).and_then(|v| v.as_str()).unwrap_or("").to_string();
                let position = it.get("position").and_then(|v| v.as_str()).unwrap_or("top").to_string();
                if !text.is_empty() {
                    out.push(Annotation::Caption { text, position, color });
                }
            }
            _ => {}
        }
    }
    out
}

// ---------------- Cairo Drawing ----------------

unsafe fn rounded_rect(cr: *mut CairoT, x: f64, y: f64, w: f64, h: f64, r: f64) {
    let rad = r.min(w / 2.0).min(h / 2.0).max(0.0);
    let pi = std::f64::consts::PI;
    cairo_new_path(cr);
    cairo_arc(cr, x + w - rad, y + rad, rad, -pi / 2.0, 0.0);
    cairo_arc(cr, x + w - rad, y + h - rad, rad, 0.0, pi / 2.0);
    cairo_arc(cr, x + rad, y + h - rad, rad, pi / 2.0, pi);
    cairo_arc(cr, x + rad, y + rad, rad, pi, 1.5 * pi);
    cairo_close_path(cr);
}

unsafe fn draw_pill_label(cr: *mut CairoT, x: f64, y: f64, text: &str, color: &Color, mask_mode: bool, font_size: f64) {
    if text.is_empty() {
        return;
    }
    let Ok(c_text) = CString::new(text) else { return; };
    let font_family = CString::new("Sans").unwrap();
    cairo_select_font_face(cr, font_family.as_ptr(), CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, font_size);
    let mut ext = CairoTextExtents::default();
    cairo_text_extents(cr, c_text.as_ptr(), &mut ext);
    let pad_x = 10.0;
    let pad_y = 6.0;
    let pw = ext.width + pad_x * 2.0;
    let ph = ext.height + pad_y * 2.0;
    let bx = x.max(8.0);
    let by = (y - ph - 6.0).max(8.0);

    rounded_rect(cr, bx, by, pw, ph, 7.0);
    if mask_mode {
        cairo_set_source_rgba(cr, 1.0, 1.0, 1.0, 1.0);
        cairo_fill(cr);
    } else {
        cairo_set_source_rgba(cr, 0.07, 0.09, 0.13, 0.90);
        cairo_fill_preserve(cr);
        cairo_set_source_rgba(cr, color.r, color.g, color.b, 0.95);
        cairo_set_line_width(cr, 1.5);
        cairo_stroke(cr);

        cairo_set_source_rgba(cr, 0.97, 0.98, 1.0, 1.0);
        cairo_move_to(cr, bx + pad_x - ext.x_bearing, by + pad_y - ext.y_bearing);
        cairo_show_text(cr, c_text.as_ptr());
    }
}

unsafe fn draw_annotations(cr: *mut CairoT, sw: f64, sh: f64, items: &[Annotation], mask_mode: bool, composited: bool) {
    cairo_set_operator(cr, CAIRO_OPERATOR_CLEAR);
    cairo_paint(cr);
    cairo_set_operator(cr, if mask_mode { CAIRO_OPERATOR_SOURCE } else { CAIRO_OPERATOR_OVER });
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    cairo_set_line_join(cr, CAIRO_LINE_JOIN_ROUND);

    for item in items {
        match item {
            Annotation::Box { x, y, w, h, normalized, label, color, stroke, fill_alpha } => {
                let (rx, ry, rw, rh) = if *normalized { (x * sw, y * sh, w * sw, h * sh) } else { (*x, *y, *w, *h) };
                rounded_rect(cr, rx, ry, rw, rh, 8.0);
                if mask_mode {
                    cairo_set_source_rgba(cr, 1.0, 1.0, 1.0, 1.0);
                    cairo_set_line_width(cr, *stroke + 2.0);
                    cairo_stroke(cr);
                } else {
                    if composited && *fill_alpha > 0.0 {
                        cairo_set_source_rgba(cr, color.r, color.g, color.b, *fill_alpha);
                        cairo_fill_preserve(cr);
                    }
                    cairo_set_source_rgba(cr, color.r, color.g, color.b, 0.96);
                    cairo_set_line_width(cr, *stroke);
                    cairo_stroke(cr);
                }
                draw_pill_label(cr, rx, ry, label, color, mask_mode, 14.0);
            }
            Annotation::Circle { x, y, r, normalized, label, color, stroke, fill_alpha } => {
                let (cx, cy, cr_rad) = if *normalized { (x * sw, y * sh, r * sw.min(sh)) } else { (*x, *y, *r) };
                cairo_new_path(cr);
                cairo_arc(cr, cx, cy, cr_rad, 0.0, 2.0 * std::f64::consts::PI);
                if mask_mode {
                    cairo_set_source_rgba(cr, 1.0, 1.0, 1.0, 1.0);
                    cairo_set_line_width(cr, *stroke + 2.0);
                    cairo_stroke(cr);
                } else {
                    if composited && *fill_alpha > 0.0 {
                        cairo_set_source_rgba(cr, color.r, color.g, color.b, *fill_alpha);
                        cairo_fill_preserve(cr);
                    }
                    cairo_set_source_rgba(cr, color.r, color.g, color.b, 0.96);
                    cairo_set_line_width(cr, *stroke);
                    cairo_stroke(cr);
                }
                draw_pill_label(cr, cx - cr_rad, cy - cr_rad, label, color, mask_mode, 14.0);
            }
            Annotation::Arrow { x1, y1, x2, y2, normalized, label, color, stroke } => {
                let (ax1, ay1, ax2, ay2) = if *normalized { (x1 * sw, y1 * sh, x2 * sw, y2 * sh) } else { (*x1, *y1, *x2, *y2) };
                let angle = (ay2 - ay1).atan2(ax2 - ax1);
                let head = (*stroke * 4.5).max(14.0);
                let wing = 0.45;
                cairo_new_path(cr);
                cairo_move_to(cr, ax1, ay1);
                cairo_line_to(cr, ax2, ay2);
                cairo_move_to(cr, ax2 - head * (angle - wing).cos(), ay2 - head * (angle - wing).sin());
                cairo_line_to(cr, ax2, ay2);
                cairo_line_to(cr, ax2 - head * (angle + wing).cos(), ay2 - head * (angle + wing).sin());
                if mask_mode {
                    cairo_set_source_rgba(cr, 1.0, 1.0, 1.0, 1.0);
                    cairo_set_line_width(cr, *stroke + 2.0);
                    cairo_stroke(cr);
                } else {
                    cairo_set_source_rgba(cr, color.r, color.g, color.b, 0.98);
                    cairo_set_line_width(cr, *stroke);
                    cairo_stroke(cr);
                }
                draw_pill_label(cr, ax1, ay1, label, color, mask_mode, 14.0);
            }
            Annotation::Caption { text, position, color } => {
                let Ok(c_text) = CString::new(text.as_str()) else { continue; };
                let font_family = CString::new("Sans").unwrap();
                cairo_select_font_face(cr, font_family.as_ptr(), CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
                cairo_set_font_size(cr, 18.0);
                let mut ext = CairoTextExtents::default();
                cairo_text_extents(cr, c_text.as_ptr(), &mut ext);
                let pad_x = 18.0;
                let pad_y = 11.0;
                let pw = ext.width + pad_x * 2.0;
                let ph = ext.height + pad_y * 2.0;
                let (bx, by) = match position.as_str() {
                    "bottom" => ((sw - pw) / 2.0, sh - ph - 48.0),
                    "top-left" => (24.0, 28.0),
                    "top-right" => (sw - pw - 24.0, 28.0),
                    "bottom-left" => (24.0, sh - ph - 48.0),
                    "bottom-right" => (sw - pw - 24.0, sh - ph - 48.0),
                    _ => ((sw - pw) / 2.0, 28.0),
                };
                rounded_rect(cr, bx, by, pw, ph, 12.0);
                if mask_mode {
                    cairo_set_source_rgba(cr, 1.0, 1.0, 1.0, 1.0);
                    cairo_fill(cr);
                } else {
                    cairo_set_source_rgba(cr, 0.06, 0.08, 0.12, 0.92);
                    cairo_fill_preserve(cr);
                    cairo_set_source_rgba(cr, color.r, color.g, color.b, 0.95);
                    cairo_set_line_width(cr, 2.0);
                    cairo_stroke(cr);
                    cairo_set_source_rgba(cr, 0.98, 0.99, 1.0, 1.0);
                    cairo_move_to(cr, bx + pad_x - ext.x_bearing, by + pad_y - ext.y_bearing);
                    cairo_show_text(cr, c_text.as_ptr());
                }
            }
        }
    }
}

// ---------------- Overlay X11 Window ----------------

struct OverlayWindow {
    dpy: *mut Display,
    win: Window,
    width: c_int,
    height: c_int,
    composited: bool,
    surface: *mut CairoSurface,
    mask_pixmap: Pixmap,
    mask_surface: *mut CairoSurface,
    mapped: bool,
}

impl OverlayWindow {
    unsafe fn new() -> Result<Self, String> {
        let dpy = XOpenDisplay(ptr::null());
        if dpy.is_null() {
            return Err("Failed to open X11 display (check DISPLAY env)".into());
        }
        let screen = XDefaultScreen(dpy);
        let root = XRootWindow(dpy, screen);
        let width = XDisplayWidth(dpy, screen);
        let height = XDisplayHeight(dpy, screen);

        let cm_atom = XInternAtom(dpy, CString::new(format!("_NET_WM_CM_S{}", screen)).unwrap().as_ptr(), 0);
        let has_cm = XGetSelectionOwner(dpy, cm_atom) != 0;

        let mut vinfo = std::mem::zeroed::<XVisualInfo>();
        let composited = has_cm && XMatchVisualInfo(dpy, screen, 32, TRUE_COLOR, &mut vinfo) != 0;

        let (visual, depth) = if composited {
            (vinfo.visual, vinfo.depth)
        } else {
            (XDefaultVisual(dpy, screen), XDefaultDepth(dpy, screen))
        };

        let mut attrs = std::mem::zeroed::<XSetWindowAttributes>();
        attrs.override_redirect = 1;
        attrs.background_pixel = 0;
        attrs.border_pixel = 0;
        attrs.event_mask = EXPOSURE_MASK;
        let mut mask = CW_OVERRIDE_REDIRECT | CW_BACK_PIXEL | CW_BORDER_PIXEL | CW_EVENT_MASK;
        if composited {
            attrs.colormap = XCreateColormap(dpy, root, visual, ALLOC_NONE);
            mask |= CW_COLORMAP;
        }

        let win = XCreateWindow(
            dpy, root, 0, 0, width as c_uint, height as c_uint, 0,
            depth, INPUT_OUTPUT, visual, mask, &mut attrs,
        );

        // Set dock/above hints (best-effort alongside override_redirect)
        let wt_atom = XInternAtom(dpy, b"_NET_WM_WINDOW_TYPE\0".as_ptr() as *const c_char, 0);
        let dock_atom = XInternAtom(dpy, b"_NET_WM_WINDOW_TYPE_DOCK\0".as_ptr() as *const c_char, 0);
        let atom_type = XInternAtom(dpy, b"ATOM\0".as_ptr() as *const c_char, 0);
        XChangeProperty(dpy, win, wt_atom, atom_type, 32, 0, &dock_atom as *const Atom as *const u8, 1);

        // 100% click-through: empty ShapeInput region!
        XShapeCombineRectangles(dpy, win, SHAPE_INPUT, 0, 0, ptr::null(), 0, SHAPE_SET, 0);

        let surface = cairo_xlib_surface_create(dpy, win, visual, width, height);
        let (mask_pixmap, mask_surface) = if !composited {
            let pm = XCreatePixmap(dpy, win, width as c_uint, height as c_uint, 1);
            let ms = cairo_xlib_surface_create_for_bitmap(dpy, pm, XScreenOfDisplay(dpy, screen), width, height);
            (pm, ms)
        } else {
            (0, ptr::null_mut())
        };

        Ok(Self { dpy, win, width, height, composited, surface, mask_pixmap, mask_surface, mapped: false })
    }

    unsafe fn render(&mut self, items: &[Annotation]) {
        if items.is_empty() {
            if self.mapped {
                XUnmapWindow(self.dpy, self.win);
                self.mapped = false;
                XFlush(self.dpy);
            }
            return;
        }
        if !self.composited && !self.mask_surface.is_null() {
            let mcr = cairo_create(self.mask_surface);
            draw_annotations(mcr, self.width as f64, self.height as f64, items, true, false);
            cairo_destroy(mcr);
            cairo_surface_flush(self.mask_surface);
            XShapeCombineMask(self.dpy, self.win, SHAPE_BOUNDING, 0, 0, self.mask_pixmap, SHAPE_SET);
        }
        // Re-assert empty input shape so clicks ALWAYS pass through
        XShapeCombineRectangles(self.dpy, self.win, SHAPE_INPUT, 0, 0, ptr::null(), 0, SHAPE_SET, 0);

        if !self.mapped {
            XMapRaised(self.dpy, self.win);
            self.mapped = true;
            XSync(self.dpy, 0);
        }

        let cr = cairo_create(self.surface);
        draw_annotations(cr, self.width as f64, self.height as f64, items, false, self.composited);
        cairo_destroy(cr);
        cairo_surface_flush(self.surface);
        XFlush(self.dpy);
    }
}

impl Drop for OverlayWindow {
    fn drop(&mut self) {
        unsafe {
            if !self.surface.is_null() { cairo_surface_destroy(self.surface); }
            if !self.mask_surface.is_null() { cairo_surface_destroy(self.mask_surface); }
            if self.mask_pixmap != 0 { XFreePixmap(self.dpy, self.mask_pixmap); }
            if !self.dpy.is_null() { XCloseDisplay(self.dpy); }
        }
    }
}

// ---------------- IPC Socket Helpers ----------------

fn socket_path() -> PathBuf {
    let uid = unsafe { getuid() };
    PathBuf::from(format!("/tmp/pcc-overlay-{}.sock", uid))
}

fn send_ipc(payload: &str) -> Result<String, String> {
    let sp = socket_path();
    let mut stream = UnixStream::connect(&sp).map_err(|e| format!("connect {}: {}", sp.display(), e))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.write_all(payload.as_bytes()).map_err(|e| e.to_string())?;
    if !payload.ends_with('\n') {
        stream.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

fn run_daemon() -> Result<(), String> {
    let sp = socket_path();
    if sp.exists() {
        let _ = fs::remove_file(&sp);
    }
    let listener = UnixListener::bind(&sp).map_err(|e| format!("bind {}: {}", sp.display(), e))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sp, fs::Permissions::from_mode(0o600));
    }

    let mut overlay = unsafe { OverlayWindow::new()? };
    let x_fd = unsafe { XConnectionNumber(overlay.dpy) };
    let sock_fd = listener.as_raw_fd();

    let mut items: Vec<Annotation> = Vec::new();
    let mut expires_at: Option<Instant> = None;

    loop {
        let timeout_ms: c_int = match expires_at {
            Some(exp) => {
                let now = Instant::now();
                if now >= exp {
                    items.clear();
                    expires_at = None;
                    unsafe { overlay.render(&items); }
                    500
                } else {
                    exp.duration_since(now).as_millis().min(500) as c_int
                }
            }
            None => 500,
        };

        let mut fds = [
            PollFd { fd: x_fd, events: POLLIN, revents: 0 },
            PollFd { fd: sock_fd, events: POLLIN, revents: 0 },
        ];
        unsafe { poll(fds.as_mut_ptr(), 2, timeout_ms); }

        // Handle X11 expose events
        unsafe {
            let mut need_redraw = false;
            while XPending(overlay.dpy) > 0 {
                let mut ev = std::mem::zeroed::<XEvent>();
                XNextEvent(overlay.dpy, &mut ev);
                need_redraw = true;
            }
            if need_redraw && !items.is_empty() {
                overlay.render(&items);
            }
        }

        // Handle IPC connections
        while let Ok((mut stream, _)) = listener.accept() {
            stream.set_read_timeout(Some(Duration::from_millis(500))).ok();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                let resp = match JsonParser::new(line.trim()).parse_value() {
                    Ok(cmd) => {
                        let action = cmd.get("action").and_then(|v| v.as_str()).unwrap_or("show");
                        match action {
                            "clear" => {
                                items.clear();
                                expires_at = None;
                                unsafe { overlay.render(&items); }
                                format!("{{\"ok\":true,\"action\":\"clear\",\"activeCount\":0,\"screen\":[{},{}],\"composited\":{}}}", overlay.width, overlay.height, overlay.composited)
                            }
                            "status" => {
                                let rem = expires_at.map(|e| e.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(0);
                                format!("{{\"ok\":true,\"action\":\"status\",\"version\":\"{}\",\"pid\":{},\"activeCount\":{},\"remainingMs\":{},\"screen\":[{},{}],\"composited\":{},\"backend\":\"x11-rust\"}}",
                                    VERSION, std::process::id(), items.len(), rem, overlay.width, overlay.height, overlay.composited)
                            }
                            "quit" | "stop" => {
                                let _ = stream.write_all(b"{\"ok\":true,\"action\":\"quit\"}\n");
                                let _ = fs::remove_file(&sp);
                                return Ok(());
                            }
                            _ => {
                                let clear_existing = cmd.get("clear_existing").or_else(|| cmd.get("clearExisting")).and_then(|v| v.as_bool()).unwrap_or(true);
                                if clear_existing {
                                    items.clear();
                                }
                                if let Some(arr) = cmd.get("items") {
                                    items.extend(parse_items(arr));
                                }
                                let dur = cmd.get("duration_ms").or_else(|| cmd.get("durationMs")).and_then(|v| v.as_f64()).unwrap_or(8000.0) as u64;
                                expires_at = if dur > 0 { Some(Instant::now() + Duration::from_millis(dur)) } else { None };
                                unsafe { overlay.render(&items); }
                                format!("{{\"ok\":true,\"action\":\"show\",\"activeCount\":{},\"durationMs\":{},\"screen\":[{},{}],\"composited\":{},\"backend\":\"x11-rust\"}}",
                                    items.len(), dur, overlay.width, overlay.height, overlay.composited)
                            }
                        }
                    }
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'")),
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(b"\n");
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: pcc-overlay [--version | --daemon | --show <json> | --clear | --status]");
        std::process::exit(1);
    }
    match args[1].as_str() {
        "--version" => {
            println!("{{\"ok\":true,\"name\":\"pcc-overlay\",\"version\":\"{}\",\"backend\":\"x11-rust\"}}", VERSION);
        }
        "--daemon" => {
            if let Err(e) = run_daemon() {
                eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                std::process::exit(1);
            }
        }
        "--clear" => match send_ipc("{\"action\":\"clear\"}") {
            Ok(r) => println!("{}", r),
            Err(e) => { eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'")); std::process::exit(1); }
        },
        "--status" => match send_ipc("{\"action\":\"status\"}") {
            Ok(r) => println!("{}", r),
            Err(e) => { eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'")); std::process::exit(1); }
        },
        "--show" => {
            let payload = args.get(2).cloned().unwrap_or_else(|| "{}".into());
            match send_ipc(&payload) {
                Ok(r) => println!("{}", r),
                Err(e) => { eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'")); std::process::exit(1); }
            }
        }
        _ => {
            eprintln!("Unknown arg: {}", args[1]);
            std::process::exit(1);
        }
    }
}
