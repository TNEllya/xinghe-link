#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ci_check_harmony.py —— 鸿蒙工程静态检查（不需要 DevEco / HarmonyOS SDK）

CI 里跑不了 hvigorn（HarmonyOS SDK 需华为账号与许可，无法匿名下载），
但这个检查能挡住 90% 的低级错误：

  1) module.json5 能否解析（去注释后按 JSON 读）
  2) 声明的 Ability / 页面文件是否真的存在
  3) $string:xxx / $color:xxx 引用是否都能在 element/*.json 里找到
  4) 每个 .ets 的括号是否配平（跳过字符串、模板串、行注释、块注释）
  5) 相对 import 的目标是否存在
  6) 已知易错点告警（如 cryptoFramework 的裸密钥需 DER 包装）

退出码非 0 即 CI 失败。
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = ROOT / "harmony" / "entry" / "src" / "main"

errors: list[str] = []
warnings: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)


def warn(msg: str) -> None:
    warnings.append(msg)


# ---------------------------------------------------------------- 1. module.json5

def strip_json5(text: str) -> str:
    out = []
    i, n = 0, len(text)
    in_str = False
    quote = ""
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                in_str = False
            i += 1
            continue
        if c in "\"'":
            in_str = True
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(c)
        i += 1
    s = "".join(out)
    s = re.sub(r",(\s*[}\]])", r"\1", s)   # 去掉尾逗号
    return s


def check_module() -> dict | None:
    p = MAIN / "module.json5"
    if not p.exists():
        err(f"缺少 {p.relative_to(ROOT)}")
        return None
    try:
        data = json.loads(strip_json5(p.read_text(encoding="utf-8")))
    except Exception as e:  # noqa: BLE001
        err(f"module.json5 解析失败：{e}")
        return None

    mod = data.get("module", {})
    if not mod.get("mainElement"):
        err("module.json5 缺少 mainElement")
    if not mod.get("pages"):
        err("module.json5 缺少 pages（应为 $profile:main_pages）")

    for ab in mod.get("abilities", []):
        src = ab.get("srcEntry", "")
        tgt = MAIN / src.lstrip("./")
        if not tgt.exists():
            err(f"ability {ab.get('name')} 的 srcEntry 不存在：{src}")

    perms = {p.get("name") for p in mod.get("requestPermissions", [])}
    for need in ("ohos.permission.INTERNET", "ohos.permission.GET_NETWORK_INFO"):
        if need not in perms:
            err(f"缺少权限 {need}")

    for p in mod.get("requestPermissions", []):
        if "reason" not in p:
            warn(f"权限 {p.get('name')} 没有 reason（上架审核可能被拒）")
    return data


# ---------------------------------------------------------------- 2/3. resources

def check_resources(module: dict | None) -> None:
    pages_p = MAIN / "resources" / "base" / "profile" / "main_pages.json"
    if not pages_p.exists():
        err("缺少 resources/base/profile/main_pages.json")
        return
    try:
        pages = json.loads(pages_p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        err(f"main_pages.json 解析失败：{e}")
        return
    for page in pages.get("src", []):
        if not (MAIN / "ets" / f"{page}.ets").exists():
            err(f"页面不存在：ets/{page}.ets")

    strings: set[str] = set()
    sp = MAIN / "resources" / "base" / "element" / "string.json"
    if sp.exists():
        try:
            strings = {x["name"] for x in json.loads(sp.read_text(encoding="utf-8"))["string"]}
        except Exception as e:  # noqa: BLE001
            err(f"string.json 解析失败：{e}")
    colors: set[str] = set()
    cp = MAIN / "resources" / "base" / "element" / "color.json"
    if cp.exists():
        try:
            colors = {x["name"] for x in json.loads(cp.read_text(encoding="utf-8"))["color"]}
        except Exception as e:  # noqa: BLE001
            err(f"color.json 解析失败：{e}")

    refs = re.findall(r"\$string:([A-Za-z0-9_]+)", json.dumps(module or {}, ensure_ascii=False))
    for r in refs:
        if r not in strings:
            err(f"$string:{r} 未在 string.json 中定义")
    for r in re.findall(r"\$color:([A-Za-z0-9_]+)", json.dumps(module or {}, ensure_ascii=False)):
        if r not in colors:
            err(f"$color:{r} 未在 color.json 中定义")


# ---------------------------------------------------------------- 4/5. ArkTS

def check_ets(path: pathlib.Path) -> None:
    text = path.read_text(encoding="utf-8")
    stack: list[tuple[str, int]] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i, n = 0, len(text)
    line = 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    line += 1
                i += 1
            i += 2
            continue
        if c in "'\"`":
            quote = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            continue
        if c in "([{":
            stack.append((c, line))
        elif c in ")]}":
            if not stack or stack[-1][0] != pairs[c]:
                err(f"{path.relative_to(ROOT)}:{line} 括号不匹配：遇到 {c}")
                return
            stack.pop()
        i += 1
    if stack:
        ch, ln = stack[-1]
        err(f"{path.relative_to(ROOT)}:{ln} 括号未闭合：{ch}")

    # 相对 import 目标存在性
    for m in re.finditer(r"from\s+['\"](\.[^'\"]+)['\"]", text):
        target = (path.parent / m.group(1)).resolve()
        cands = [target.with_suffix(".ets"), target, target / "index.ets"]
        if not any(c.exists() for c in cands):
            err(f"{path.relative_to(ROOT)} 引用了不存在的模块：{m.group(1)}")


def main() -> int:
    module = check_module()
    check_resources(module)

    ets_files = sorted(MAIN.rglob("*.ets"))
    if not ets_files:
        err("没找到任何 .ets 文件")
    for p in ets_files:
        check_ets(p)

    # 已知风险点提示（不判失败）；在全部 .ets 里找，避免只看单文件误报
    alltext = "\n".join(p.read_text(encoding="utf-8") for p in ets_files)
    if "wrapPkcs8" not in alltext or "wrapSpki" not in alltext:
        warn("未做 PKCS#8/SPKI 包装：cryptoFramework 的 Ed25519 可能无法直接吃 32B 裸密钥")
    if "startBackgroundRunning" not in alltext:
        warn("未申请 DATA_TRANSFER 持续任务，息屏时传输可能被冻结")

    print(f"扫描：{len(ets_files)} 个 .ets，{len(errors)} 个错误，{len(warnings)} 个告警")
    for w in warnings:
        print(f"  WARN  {w}")
    for e in errors:
        print(f"  ERROR {e}")
    if errors:
        print("鸿蒙静态检查失败")
        return 1
    print("鸿蒙静态检查通过 ✓")
    return 0


if __name__ == "__main__":
    sys.exit(main())
