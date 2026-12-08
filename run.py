"""SMART TIME standalone defensive security utility."""
from __future__ import annotations

import argparse
from collections import Counter
import html
import json
import os
from pathlib import Path
import re
import stat
import sys

import analyzer
from product import PRODUCT

VERSION = "1.0.0"
LIMIT = 8 * 1024 * 1024
LEVEL = {"info": 0, "low": 1, "medium": 2, "high": 3}
ROOT = Path(__file__).resolve().parent
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean(value):
    return CONTROL.sub(" ", str(value))


def read_local(value):
    if value == "-":
        data = sys.stdin.buffer.read(LIMIT + 1)
    else:
        if re.match(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|[/\\]{2})", value):
            raise ValueError("المدخل ملف محلي أو -، وليس رابطاً.")
        if not stat.S_ISREG(os.stat(value).st_mode):
            raise ValueError("المدخل لازم يكون ملف اعتيادي.")
        fd = os.open(value, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("المدخل لازم يكون ملف اعتيادي.")
            data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("الحد الأعلى 8 MiB؛ بعض الصيغ لها حدود أقل.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("احفظ المدخل بترميز UTF-8.") from None
    if not text.strip():
        raise ValueError("المدخل فارغ.")
    return text


def inspect_file(path):
    return {"version": VERSION, "product": PRODUCT["name"], **analyzer.audit(read_local(path))}


def severity(report):
    return max((f["severity"] for f in report["findings"]), key=LEVEL.get, default="none")


def compare(before, after):
    def buckets(report):
        return Counter((r["severity"], r["message"]) for r in report["findings"])

    def rows(difference):
        return [{"severity": s, "message": m, "count": n}
                for (s, m), n in sorted(difference.items(), key=lambda kv: (-LEVEL[kv[0][0]], kv[0][1]))]

    old, new = buckets(before), buckets(after)
    delta = rows(new - old)
    return {"version": VERSION, "product": PRODUCT["name"], "summary": "مقارنة الملاحظات وفق الشدة ونص القاعدة، لا مقارنة الهويات.",
            "findings": delta, "added": delta, "removed": rows(old - new),
            "unchanged": sum((old & new).values()), "before_count": sum(old.values()), "after_count": sum(new.values())}


VIEW = r"""
"use strict";
(() => {
  const canvas = document.querySelector("#chart"), g = canvas.getContext("2d");
  if (!g) return;
  const counts = JSON.parse(canvas.dataset.values), palette = ["#73bdff","#58dfbf","#ffd88a","#f5849b"];
  let az = -.48, el = .30, anchor = null;
  const ref = Math.max(1, ...counts), scale = n => .56 + 3.7 * n / ref;
  const later = () => window.requestAnimationFrame(draw);
  function draw() {
    const W = canvas.clientWidth, H = canvas.clientHeight, dpr = Math.min(window.devicePixelRatio||1, 2);
    if (!W || !H) return;
    canvas.width = Math.round(W*dpr); canvas.height = Math.round(H*dpr);
    g.setTransform(dpr,0,0,dpr,0,0); g.clearRect(0,0,W,H);
    const size = Math.min(W/13.5, H/8.3), c = Math.cos(az), s = Math.sin(az),
          ce = Math.cos(el), se = Math.sin(el);
    function proj([x,y,z]) {
      const a=x*c-z*s, b=x*s+z*c;
      const v=y*ce-b*se, depth=y*se+b*ce;
      const factor=18/(18+depth);
      return {x:W*.50+a*size*factor, y:H*.60-v*size*factor, z:depth};
    }
    function line(a,b) {
      a=proj(a);b=proj(b);g.beginPath();g.moveTo(a.x,a.y);g.lineTo(b.x,b.y);g.stroke();
    }
    g.lineWidth=1;g.strokeStyle="#29435c";
    for(let k=-6;k<=6;k+=2) line([k,0,-3],[k,0,3]);
    for(let k=-3;k<=3;k++) line([-6,0,k],[6,0,k]);
    const faces = [[0,1,2,3],[0,4,5,1],[1,5,6,2],[2,6,7,3],[3,7,4,0],[4,7,6,5]],
          detailed = [], labels = [];
    counts.forEach((v,i) => {
      const x=(i-1.5)*2.75, lo=x-.8, hi=x+.8, h=scale(v);
      const points = [[lo,0,-.7],[hi,0,-.7],[hi,0,.7],[lo,0,.7],[lo,h,-.7],[hi,h,-.7],[hi,h,.7],[lo,h,.7]].map(proj);
      faces.forEach((face,j) => {
        const pts=face.map(idx=>points[idx]);
        detailed.push({pts, depth:pts.reduce((n,p)=>n+p.z,0)/4, color:palette[i], bright:[.24,.72,.52,.62,.46,.98][j] * (v ? 1:.36)});
      });
      const p=proj([x,h+.28,0]);labels.push({x:p.x,y:p.y,n:v,color:palette[i]});
    });
    for(const face of detailed.sort((a,b)=>b.depth-a.depth)) {
      g.beginPath();face.pts.forEach((p,i)=>i?g.lineTo(p.x,p.y):g.moveTo(p.x,p.y));g.closePath();
      g.globalAlpha=face.bright;g.fillStyle=face.color;g.fill();g.globalAlpha=.72;
      g.strokeStyle=face.color;g.stroke();g.globalAlpha=1;
    }
    g.font="700 16px system-ui"; g.textAlign="center";
    for(const lab of labels){g.fillStyle=lab.color;g.fillText(String(lab.n),lab.x,Math.max(19,lab.y));}
  }
  function rotate(delta, height=0) {az+=delta;el=Math.min(.70,Math.max(.13,el+height));later();}
  canvas.addEventListener("pointerdown",e=>{canvas.setPointerCapture(e.pointerId);anchor=[e.clientX,e.clientY];});
  canvas.addEventListener("pointermove",e=>{if(anchor){rotate((e.clientX-anchor[0])*.012,(e.clientY-anchor[1])*.008);anchor=[e.clientX,e.clientY];}});
  canvas.addEventListener("pointerup",()=>{anchor=null;});
  canvas.addEventListener("pointercancel",()=>{anchor=null;});
  canvas.addEventListener("keydown",e=>{
    const steps={ArrowLeft:[-.16,0],ArrowRight:[.16,0],ArrowUp:[0,-.06],ArrowDown:[0,.06]};
    if(steps[e.key]){e.preventDefault();rotate(...steps[e.key]);}
  });
  document.querySelectorAll("[data-rotate]").forEach(b=>b.addEventListener("click",()=>rotate(Number(b.dataset.rotate))));
  document.querySelector("#reset").addEventListener("click",()=>{ az=-.48;el=.30;later();});
  if("ResizeObserver" in window) new ResizeObserver(later).observe(canvas);
  else window.addEventListener("resize", later);
  later();
})();
"""


def metric_panels(details, esc):
    cards = []
    for field, label in PRODUCT["view_metrics"]:
        value = details
        for seg in field.split("."):
            value = value.get(seg) if isinstance(value, dict) else None
        if isinstance(value, list):
            value = len(value)
        if isinstance(value, bool):
            value = "نعم" if value else "لا"
        if value is None:
            value = "غير متوفر"
        cards.append(f'<div class="metric"><span>{esc(label)}</span><strong><bdi>{esc(value)}</bdi></strong></div>')
    trace = ""
    if PRODUCT["command"] == "event-timeline" and details.get("entries"):
        events = "".join(f'<tr><td><bdi>{esc(e["utc"])}</bdi></td><td>{esc(e["input_line"])}</td></tr>'
                         for e in details["entries"])
        trace = ('<div class="wrap"><table><thead><tr><th>وقت الحدث UTC</th><th>رقم السطر</th></tr></thead>'
                 f'<tbody>{events}</tbody></table></div>')
    return (f'<section><h2>{esc(PRODUCT["view_title"])}</h2>'
            f'<div class="metrics">{"".join(cards)}</div>{trace}</section>')


def review_html(report):
    esc = lambda x: html.escape(clean(x), quote=True)
    count = Counter(f["severity"] for f in report["findings"])
    values = [count[s] for s in LEVEL]
    accent = ("#80d2ff", "#a8a2ff", "#80e3bb", "#ffbd8b", "#8ee0e5", "#82b7ff")[
        sum((i + 1) * ord(ch) for i, ch in enumerate(PRODUCT["slug"])) % 6]
    labels = ("معلومات", "منخفض", "متوسط", "عالٍ")
    legend = "".join(f'<li class="k{i}">{label}<strong>{values[i]}</strong></li>' for i,label in enumerate(labels))
    rows = "".join(
        f'<tr><td>{esc(r["severity"])}</td><td>{esc(r["message"])}</td><td>{esc(r.get("fix", ""))}</td></tr>'
        for r in report["findings"]
    ) or '<tr><td colspan="3">لا توجد ملاحظات ضمن القواعد المطبّقة.</td></tr>'
    return (
        '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(PRODUCT["name"])}</title><style>:root{{--accent:{accent}}}'
        'body{background:#0b1628;color:#e6f1ff;font:16px/1.7 system-ui,sans-serif;max-width:1020px;margin:24px auto;padding:0 16px}'
        'h1{font-size:clamp(2rem,7vw,4rem);margin:.15rem 0;line-height:1.2}h1,h2{color:var(--accent)}'
        'header,section{border:1px solid #293e5c;border-radius:16px;background:#112039;padding:clamp(12px,3vw,24px);margin-bottom:14px}'
        'header{background:linear-gradient(130deg,#172b45,#101f37 75%);border-top:3px solid var(--accent)}'
        'table{width:100%;background:#10213b;border-collapse:collapse;overflow-wrap:anywhere}'
        'th,td{text-align:right;border:1px solid #355173;padding:9px}.wrap{overflow:auto}'
        'canvas{display:block;width:100%;height:clamp(215px,40vw,340px);background:#081426;border-radius:10px;touch-action:pan-y}'
        'button{font:inherit;background:#142d4b;color:#e6f1ff;border:1px solid #537594;border-radius:8px;padding:4px 10px;min-height:44px;margin:2px}'
        'button:focus-visible,canvas:focus-visible{outline:2px solid var(--accent)}'
        'ul{padding:0;list-style:none;display:grid;grid-template-columns:repeat(4,1fr);gap:8px}'
        'li{border:1px solid currentColor;background:#09182c;border-radius:8px;padding:6px;min-width:0;text-align:center}'
        'li strong{display:block;font-size:1.25rem}.k0{color:#73bdff}.k1{color:#58dfbf}.k2{color:#ffd88a}.k3{color:#f5849b}'
        '@media(max-width:430px){ul{grid-template-columns:repeat(2,1fr)}th,td{padding:5px}}'
        '.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(126px,1fr));gap:9px;margin:8px 0}.metric{border-radius:9px;background:#09182c;border:1px solid #2f5171;padding:10px}.metric strong{display:block;color:var(--accent);overflow-wrap:anywhere}'
        '</style></head><body>' 
        f'<header><p>SMART TIME · {esc(PRODUCT["group_ar"])} · v{VERSION}</p>'
        f'<h1><bdi>{esc(PRODUCT["name"])}</bdi></h1><p>{esc(PRODUCT["pitch_ar"])}</p></header>'
        + metric_panels(report.get("details", {}), esc)
        + f'<section><h2>خريطة الأولوية 3D</h2><p>{esc(report["summary"])}</p>'
        f'<canvas id="chart" tabindex="0" role="img" aria-label="عدد الملاحظات حسب الشدة، الأرقام موجودة أسفل الرسم" data-values="{esc(json.dumps(values))}"></canvas>'
        f'<p>لفّ الرسم بالسحب أو الأسهم.</p><div><button type="button" data-rotate="-.22">لف يسار</button>'
        '<button type="button" data-rotate=".22">لف يمين</button><button id="reset" type="button">إعادة العرض</button></div>'
        f'<ul aria-label="الأرقام حسب الشدة">{legend}</ul></section>'
        f'<section><h2>وين تراجع أول شي؟</h2><div class="wrap"><table><thead><tr><th>الشدة</th><th>الملاحظة</th><th>التوصية</th></tr></thead><tbody>{rows}</tbody></table></div>'
        f'<p>حدود المراجعة: {esc(PRODUCT["limit_ar"])}</p></section>'
        f'<section><h2>تحدّي الأداة</h2><p>{esc(PRODUCT["mission_ar"])}</p>'
        f'<details><summary>التفسير والخطوة الدفاعية</summary><p>{esc(PRODUCT["interpret_ar"])}</p><p>{esc(PRODUCT["next_ar"])}</p></details></section>'
        f'<script>{VIEW}</script></body></html>'
    )


def human(result):
    print(clean(result["summary"]))
    if "removed" in result:
        print(f'أضيف {len(result["added"])} نوع ملاحظة، وزال {len(result["removed"])} نوع، وبقي {result["unchanged"]} تكرار.')
    for f in result["findings"]:
        print(f'[{f["severity"].upper()}] {clean(f["message"])}')
        if f.get("fix"):
            print(f'  التوصية: {clean(f["fix"])}')
    for f in result.get("removed", []):
        print(f'[- {f["severity"].upper()}] {clean(f["message"])} ×{f["count"]}')
    if result.get("details"):
        print(clean(json.dumps(result["details"], ensure_ascii=False, allow_nan=False)))
    if not result["findings"] and "removed" not in result:
        print("لا توجد ملاحظات وفق القواعد التي راجعتها الأداة.")


def parser():
    p = argparse.ArgumentParser(description=PRODUCT["pitch_ar"])
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="action", required=True)
    audit = sub.add_parser("audit", help="افحص ملفاً محلياً")
    audit.add_argument("input", help=PRODUCT["format_ar"])
    audit.add_argument("--report", metavar="OUTPUT.html", help="احفظ تقرير HTML جديداً لا يتصل بالشبكة")
    change = sub.add_parser("compare", help="قارن ملاحظات ملفين قبل وبعد")
    change.add_argument("before")
    change.add_argument("after")
    for option in (audit, change):
        option.add_argument("--json", action="store_true")
        option.add_argument("--fail-on", choices=("low", "medium", "high"))
    game = sub.add_parser("mission", help="اختبر حكمك الأمني على مثال اصطناعي")
    game.add_argument("--guess", choices=("none", *LEVEL))
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action == "mission":
            print(clean(PRODUCT["mission_ar"]))
            if args.guess is None:
                print("بعد مراجعة عينة examples، جرّب: python run.py mission --guess none|info|low|medium|high")
                return 0
            actual = severity(inspect_file(str(ROOT / PRODUCT["example"])))
            correct = actual == args.guess
            print(f'نتيجتك: {100 if correct else 0}/100 · أعلى شدة: {actual}')
            print(clean(PRODUCT["interpret_ar"]))
            print(f'الخطوة التالية: {clean(PRODUCT["next_ar"])}')
            return 0 if correct else 4
        if args.action == "audit":
            result = inspect_file(args.input)
            if args.report:
                if Path(args.report).suffix.lower() != ".html" or re.match(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|[/\\]{2})", args.report):
                    raise ValueError("اختر مسار HTML محلياً جديداً.")
                with Path(args.report).open("x", encoding="utf-8") as out:
                    out.write(review_html(result))
        else:
            if args.before == args.after == "-":
                raise ValueError("استعمل الإدخال القياسي لملف واحد فقط.")
            result = compare(inspect_file(args.before), inspect_file(args.after))
        if args.json:
            print(json.dumps(result, ensure_ascii=False, allow_nan=False))
        else:
            human(result)
        return 2 if args.fail_on and any(LEVEL[f["severity"]] >= LEVEL[args.fail_on] for f in result["findings"]) else 0
    except FileExistsError:
        print("خطأ: ملف التقرير موجود ولم أغيّره.", file=sys.stderr)
    except OSError:
        print("خطأ: تعذّرت قراءة الملف أو كتابة التقرير. تحقّق من المسار والصلاحيات.", file=sys.stderr)
    except (ValueError, RecursionError) as e:
        print(f"خطأ: {clean(e)}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
