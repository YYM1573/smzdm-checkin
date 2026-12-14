#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读探测：签到奖励接口 + 连续签到奖励查询（不执行任何写操作）。"""
import os
import sys
import json
import requests
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checkin as C

cookie = (os.getenv("SMZDM_COOKIE") or "").strip()
if not cookie:
    print("缺少 SMZDM_COOKIE"); sys.exit(1)

base = "https://user-api.smzdm.com"
for path in ("/checkin/all_reward", "/checkin/show_view_v2", "/task/list_v2"):
    params = C.build_params(cookie)
    try:
        r = requests.post(base + path, headers=C.android_headers(cookie), data=params, timeout=20)
        print("=== %s HTTP %s ===" % (path, r.status_code))
        payload = r.json()
        # 脱敏打印结构（不回显 cookie/token）
        data = payload.get("data", {})
        if path == "/checkin/all_reward":
            print("  error_code:", payload.get("error_code"), "| msg:", payload.get("error_msg"))
            print("  data keys:", list(data.keys()) if isinstance(data, dict) else type(data).__name__)
            print("  data:", json.dumps(data, ensure_ascii=False)[:600])
        elif path == "/checkin/show_view_v2":
            print("  error_code:", payload.get("error_code"), "| msg:", payload.get("error_msg"))
            print("  continue_checkin_reward_show:", data.get("continue_checkin_reward_show") if isinstance(data, dict) else None)
            print("  data:", json.dumps(data, ensure_ascii=False)[:600])
        else:
            print("  error_code:", payload.get("error_code"), "| msg:", payload.get("error_msg"))
            if isinstance(data, list):
                print("  任务数:", len(data))
                for t in data[:8]:
                    if isinstance(t, dict):
                        print("    -", {k: t.get(k) for k in ("id","name","title","status","reward_status","type") if k in t})
            else:
                print("  data:", json.dumps(data, ensure_ascii=False)[:600])
    except Exception as e:
        print("=== %s 异常: %s: %s ===" % (path, type(e).__name__, str(e)[:120]))
