"""
expand_dataset.py - Tao them test cases cho detector
Chay tren Windows: python expand_dataset.py
"""

import os, sys, random, zlib, struct, subprocess
from pathlib import Path

BASE    = Path(r"D:\NT230\s9")
TC      = BASE / "testcases"
BIN     = BASE / "bin"
PACKER  = str(BIN / "packer.exe")
STUB    = str(BIN / "stub.exe")
UPX     = "upx"

TC.mkdir(exist_ok=True)

def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=30)
        return r.returncode == 0
    except:
        return False

def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)
    print(f"  [+] {Path(path).name}  ({len(data):,} bytes)")

# ?? GROUP 1: UPX pack real software ?????????????????
print("\n[*] Group 1: UPX pack real software...")

candidates = [
    (r"C:\Users\{}\AppData\Local\Programs\Python\Python311\python.exe".format(
        os.environ.get("USERNAME","")), "upx_python.exe"),
    (r"C:\Program Files\Git\bin\git.exe",    "upx_git.exe"),
    (r"C:\Program Files\7-Zip\7z.exe",       "upx_7zip.exe"),
    (r"C:\Windows\System32\curl.exe",        "upx_curl.exe"),
]

for src, dst in candidates:
    out = str(TC / dst)
    if os.path.exists(src):
        ok = run([UPX, "--best", "--force", src, "-o", out])
        if ok:
            print(f"  [+] {dst}")
        else:
            print(f"  [-] {dst} (UPX failed - GUARD_CF?)")
    else:
        print(f"  [skip] {src} not found")

# ?? GROUP 2: Legit high entropy (zip embedded in exe) ??
print("\n[*] Group 2: Legitimate high-entropy files...")

# Tao PE-like file chua compressed data hop le
# Day KHONG phai malware - chi la file co entropy cao tu nhien
mz_header = (
    b"MZ" + b"\x90\x00" +          # MZ signature + e_cblp
    b"\x03\x00" +                   # e_cp
    b"\x00\x00" +                   # e_crlc
    b"\x04\x00" +                   # e_cparhdr
    b"\x00" * 52 +                  # padding
    b"\x40\x00\x00\x00"             # e_lfanew = 0x40
)
# Noi dung compressed hop le (khong phai payload malware)
legit_content = b"This is legitimate compressed content " * 5000
compressed    = zlib.compress(legit_content, level=9)

out = str(TC / "legit_highentropy.exe")
write_file(out, mz_header + compressed)

# ?? GROUP 3: Notepad + random overlay ???????????????
print("\n[*] Group 3: Clean PE + random overlay...")

with open(r"C:\Windows\notepad.exe", "rb") as f:
    notepad = f.read()
overlay = bytes([random.randint(0,255) for _ in range(10240)])
out = str(TC / "notepad_overlay.exe")
write_file(out, notepad + overlay)

# ?? GROUP 4: Minimal imports (legitimate) ???????????
print("\n[*] Group 4: Minimal imports benign exe...")

# Build file C don gian chi co it import
src_code = r"""
#include <windows.h>
int WINAPI WinMain(HINSTANCE h,HINSTANCE p,LPSTR c,int s){
    MessageBoxA(NULL,"S09 Test","Minimal PE",MB_OK);
    return 0;
}
"""
src_path = str(BASE / "src" / "_minimal_test.c")
out_path = str(TC / "minimal_imports.exe")

with open(src_path, "w") as f:
    f.write(src_code)

ok = run(["cl", src_path,
          f"/Fe:{out_path}",
          "/nologo",
          "/link", "/SUBSYSTEM:WINDOWS", "/ENTRY:WinMain",
          "kernel32.lib", "user32.lib"])
if ok:
    print(f"  [+] minimal_imports.exe")
else:
    print(f"  [-] Build failed (run from Developer Command Prompt)")

# ?? GROUP 5: MYPK pack them file moi ????????????????
print("\n[*] Group 5: MYPK pack additional files...")

additional = [
    (str(BIN / "obfuscation_demo.exe"), "mypk_obfuscation.exe"),
    (str(BIN / "pe_manipulate.exe"),    "mypk_pe_manip.exe"),
]
for src, dst in additional:
    out = str(TC / dst)
    if os.path.exists(src):
        ok = run([PACKER, src, STUB, out, "S09Key"])
        if ok:
            print(f"  [+] {dst}")
        else:
            print(f"  [-] {dst}")

# ?? Summary ?????????????????????????????????????????
print("\n" + "="*50)
print("  Test cases hien co:")
files = sorted(TC.glob("*.exe")) + sorted(TC.glob("*.bin"))
for f in files:
    size = f.stat().st_size
    print(f"  {f.name:35}  {size:>10,} bytes")
print(f"\n  Tong: {len(files)} files")
print("="*50)
print("\n  Chay test matrix:")
print("  python src\\test_matrix_extended.py")
