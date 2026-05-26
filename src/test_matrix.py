"""
test_matrix.py - Chay tat ca test cases va in bang ket qua
python test_matrix.py
"""

import subprocess, os, sys

DETECTOR = r"bin\detector.exe"

# (file, category, expected_verdict)
TEST_CASES = [
    (r"testcases\clean_calc.exe",       "Clean PE",        "CLEAN"),
    (r"testcases\clean_notepad.exe",    "Clean PE",        "CLEAN"),
    (r"testcases\clean_write.exe",      "Clean PE",        "CLEAN"),
    (r"testcases\manip_calc.exe",       "PE Manipulated",  "SUSPICIOUS"),
    (r"testcases\manip_notepad.exe",    "PE Manipulated",  "SUSPICIOUS"),
    (r"testcases\mypk_calc.exe",        "Custom MYPK",     "PACKED"),
    (r"testcases\mypk_notepad.exe",     "Custom MYPK",     "PACKED"),
    (r"testcases\upx_obfuscation.exe",  "UPX Packed",      "PACKED"),
    (r"testcases\upx_packer.exe",       "UPX Packed",      "PACKED"),
    (r"testcases\upx_pe_manip.exe",     "UPX Packed",      "PACKED"),
]

def run_detector(filepath):
    try:
        r = subprocess.run(
            [DETECTOR, filepath],
            capture_output=True, timeout=10,
            encoding="utf-8", errors="ignore"
        )
        out = r.stdout
        # Lay Score
        score = 0
        for line in out.splitlines():
            if "Score" in line and "packed>=" in line:
                try: score = int(line.split(":")[1].strip().split()[0])
                except: pass
        # Lay Verdict
        verdict = "UNKNOWN"
        for line in out.splitlines():
            if "VERDICT" in line:
                if "PACKED" in line:    verdict = "PACKED"
                elif "SUSPICIOUS" in line: verdict = "SUSPICIOUS"
                elif "CLEAN" in line:   verdict = "CLEAN"
        return verdict, score
    except Exception as e:
        return "ERROR", 0

# ── Header ──────────────────────────────────────
print()
print("=" * 72)
print("  S09 Packing Detector - Test Case Matrix Report")
print("  MITRE T1027 - Obfuscated Files/Information")
print("=" * 72)
print(f"  {'#':2}  {'File':28}  {'Category':16}  "
      f"{'Expected':12}  {'Actual':12}  {'Score':6}  {'Result':6}")
print(f"  {'--':2}  {'-'*28}  {'-'*16}  "
      f"{'-'*12}  {'-'*12}  {'-'*6}  {'-'*6}")

# ── Run tests ────────────────────────────────────
correct = 0
results = []

for i, (fpath, cat, expected) in enumerate(TEST_CASES, 1):
    fname   = os.path.basename(fpath)
    actual, score = run_detector(fpath)

    ok = (actual == expected)
    if ok: correct += 1
    status = "✓ OK" if ok else "✗ FAIL"

    # Color
    if actual == "PACKED":      col = "\x1b[91m"
    elif actual == "SUSPICIOUS":col = "\x1b[93m"
    elif actual == "CLEAN":     col = "\x1b[92m"
    else:                       col = "\x1b[97m"
    rst = "\x1b[0m"

    print(f"  {i:2}  {fname:28}  {cat:16}  "
          f"{expected:12}  {col}{actual:12}{rst}  "
          f"{score:6}  {status}")
    results.append((fname, cat, expected, actual, score, ok))

# ── Summary ──────────────────────────────────────
print(f"  {'--':2}  {'-'*28}  {'-'*16}  "
      f"{'-'*12}  {'-'*12}  {'-'*6}  {'-'*6}")
print()

total    = len(TEST_CASES)
accuracy = correct / total * 100

print(f"  Total files : {total}")
print(f"  Correct     : {correct}/{total}")
print(f"  Accuracy    : {accuracy:.0f}%")
print()

# Phan tich theo loai
categories = {}
for _, cat, exp, act, _, ok in results:
    if cat not in categories:
        categories[cat] = {"total":0,"correct":0}
    categories[cat]["total"]   += 1
    categories[cat]["correct"] += int(ok)

print(f"  {'Category':20}  {'Correct':8}  {'Accuracy':8}")
print(f"  {'-'*20}  {'-'*8}  {'-'*8}")
for cat, v in categories.items():
    acc = v["correct"]/v["total"]*100
    print(f"  {cat:20}  "
          f"{v['correct']}/{v['total']:6}  {acc:.0f}%")

print()
print("=" * 72)
if accuracy == 100:
    print("  \x1b[92m[+] PERFECT SCORE - 100% accuracy!\x1b[0m")
else:
    fails = [r for r in results if not r[5]]
    print(f"  \x1b[91m[-] {len(fails)} test(s) failed:\x1b[0m")
    for f in fails:
        print(f"      {f[0]}: expected {f[2]}, got {f[3]}")
print("=" * 72)
print()
print("  Chup man hinh nay de dua vao bao cao Phan C!")