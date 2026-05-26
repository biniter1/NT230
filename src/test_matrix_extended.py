"""
test_matrix_extended.py - Test matrix mo rong voi edge cases
python src\test_matrix_extended.py
"""

import subprocess, os

DETECTOR = r"bin\detector.exe"

# (file, category, expected, ghi_chu)
TEST_CASES = [
    # ── Batch 1: Clean files (da test) ──────────────────
    (r"testcases\clean_calc.exe",       "Clean PE",         "CLEAN",      "Windows calc"),
    (r"testcases\clean_notepad.exe",    "Clean PE",         "CLEAN",      "Windows notepad"),
    (r"testcases\clean_write.exe",      "Clean PE",         "CLEAN",      "Windows write"),

    # ── Batch 2: UPX packed (da test) ───────────────────
    (r"testcases\upx_obfuscation.exe",  "UPX Packed",       "PACKED",     "UPX packed exe"),
    (r"testcases\upx_packer.exe",       "UPX Packed",       "PACKED",     "UPX packed exe"),
    (r"testcases\upx_pe_manip.exe",     "UPX Packed",       "PACKED",     "UPX packed exe"),
    (r"testcases\upx_git.exe",           "UPX Real SW",      "PACKED",     "Git packed UPX"),
    (r"testcases\upx_curl.exe",          "UPX Real SW",      "PACKED",     "curl packed UPX"),
    # ── Batch 3: Custom MYPK (da test) ──────────────────
    (r"testcases\mypk_notepad.exe",     "Custom MYPK",      "PACKED",     "MYPK packed notepad"),
    (r"testcases\mypk_calc.exe",        "Custom MYPK",      "PACKED",     "MYPK packed calc"),
    (r"testcases\mypk_obfuscation.exe", "Custom MYPK",      "PACKED",     "MYPK packed obfusc"),

    # ── Batch 4: PE Manipulated (da test) ───────────────
    (r"testcases\manip_notepad.exe",    "PE Manipulated",   "SUSPICIOUS", "Notepad + .s09 section"),
    (r"testcases\manip_calc.exe",       "PE Manipulated",   "SUSPICIOUS", "Calc + .s09 section"),
    (r"testcases\mypk_pe_manip.exe",     "Custom MYPK",      "PACKED",     "MYPK pe_manip"),
    # ── Batch 5: EDGE CASES – False positive test ────────
    (r"testcases\minimal_imports.exe",  "Legit Few Imports","SUSPICIOUS", "Benign but 2 imports"),
    (r"testcases\notepad_overlay.exe",  "Legit + Overlay",  "SUSPICIOUS", "Notepad + random overlay"),

    # ── Batch 6: Real software UPX (neu co) ─────────────
    (r"testcases\upx_python.exe",       "Real SW UPX",      "PACKED",     "Python packed by UPX"),
    (r"testcases\upx_git.exe",          "Real SW UPX",      "PACKED",     "Git packed by UPX"),
    (r"testcases\upx_7zip.exe",         "Real SW UPX",      "PACKED",     "7zip packed by UPX"),
]

def run_detector(filepath):
    if not os.path.exists(filepath):
        return "SKIP", 0
    try:
        r = subprocess.run(
            [DETECTOR, filepath],
            capture_output=True, timeout=15,
            encoding="utf-8", errors="ignore"
        )
        out = r.stdout
        score = 0
        for line in out.splitlines():
            if "Score" in line and "packed>=" in line:
                try: score = int(line.split(":")[1].strip().split()[0])
                except: pass
        verdict = "UNKNOWN"
        for line in out.splitlines():
            if "VERDICT" in line:
                if "PACKED"     in line: verdict = "PACKED"
                elif "SUSPICIOUS" in line: verdict = "SUSPICIOUS"
                elif "CLEAN"    in line: verdict = "CLEAN"
        return verdict, score
    except Exception as e:
        return "ERROR", 0

# ── Header ──────────────────────────────────────────
print()
print("=" * 80)
print("  S09 Detection Tool – Extended Test Matrix (Edge Cases)")
print("  MITRE T1027 – Obfuscated Files/Information")
print("=" * 80)
print(f"  {'#':2}  {'File':28}  {'Category':18}  "
      f"{'Expected':12}  {'Actual':12}  {'Score':6}  {'Result':8}  Note")
print(f"  {'--':2}  {'-'*28}  {'-'*18}  "
      f"{'-'*12}  {'-'*12}  {'-'*6}  {'-'*8}  {'-'*20}")

correct = total = fp = fn = skipped = 0
results = []
categories = {}

for i, (fpath, cat, expected, note) in enumerate(TEST_CASES, 1):
    fname = os.path.basename(fpath)
    actual, score = run_detector(fpath)

    if actual == "SKIP":
        print(f"  {i:2}  {fname:28}  {cat:18}  "
              f"{expected:12}  {'(skip)':12}  {0:6}  {'SKIP':8}  {note}")
        skipped += 1
        continue

    total += 1
    ok = (actual == expected)
    if ok: correct += 1

    # False positive: expected CLEAN/SUSPICIOUS, got PACKED
    if expected in ["CLEAN"] and actual == "PACKED": fp += 1
    # False negative: expected PACKED, got CLEAN
    if expected == "PACKED" and actual == "CLEAN":   fn += 1

    status = "✓ OK  " if ok else "✗ FAIL"

    if actual == "PACKED":        col = "\x1b[91m"
    elif actual == "SUSPICIOUS":  col = "\x1b[93m"
    elif actual == "CLEAN":       col = "\x1b[92m"
    else:                         col = "\x1b[97m"
    rst = "\x1b[0m"

    print(f"  {i:2}  {fname:28}  {cat:18}  "
          f"{expected:12}  {col}{actual:12}{rst}  "
          f"{score:6}  {status}  {note}")

    if cat not in categories:
        categories[cat] = {"total":0,"correct":0}
    categories[cat]["total"]   += 1
    categories[cat]["correct"] += int(ok)
    results.append((fname, cat, expected, actual, score, ok))

# ── Summary ──────────────────────────────────────────
print(f"\n  {'--':2}  {'-'*28}  {'-'*18}  "
      f"{'-'*12}  {'-'*12}  {'-'*6}  {'-'*8}")
print()

accuracy = correct/total*100 if total else 0
fpr = fp/total*100 if total else 0
fnr = fn/total*100 if total else 0

print(f"  Files tested   : {total}  (skipped: {skipped})")
print(f"  Correct        : {correct}/{total}")
print(f"  Accuracy       : {accuracy:.1f}%")
print(f"  False Positive : {fp} ({fpr:.1f}%) — clean file bị flag là PACKED")
print(f"  False Negative : {fn} ({fnr:.1f}%) — packed file bị bỏ sót")
print()

print(f"  {'Category':22}  {'Correct':8}  {'Accuracy':8}")
print(f"  {'-'*22}  {'-'*8}  {'-'*8}")
for cat, v in categories.items():
    acc = v["correct"]/v["total"]*100 if v["total"] else 0
    ok_str = f"{v['correct']}/{v['total']}"
    print(f"  {cat:22}  {ok_str:8}  {acc:.0f}%")

print()
print("=" * 80)
if accuracy == 100:
    print("  \x1b[92m[+] 100% accuracy – dataset can duoc mo rong them\x1b[0m")
elif accuracy >= 90:
    print(f"  \x1b[93m[!] {accuracy:.1f}% accuracy – tot, co mot so edge case that bai\x1b[0m")
else:
    print(f"  \x1b[91m[-] {accuracy:.1f}% accuracy – can cai thien\x1b[0m")

fails = [r for r in results if not r[5]]
if fails:
    print(f"\n  Cases that bai ({len(fails)}):")
    for f in fails:
        print(f"    {f[0]:30} expected={f[2]:12} got={f[3]}")

print()
print("  Giai thich:")
print("  - False Positive: detector nham clean file la malware → anh huong user experience")
print("  - False Negative: detector bo sot malware → anh huong security")
print("  - Edge cases giup calibrate scoring threshold chinh xac hon")
print("=" * 80)