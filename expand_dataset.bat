@echo off
chcp 65001 >nul
echo ================================================
echo   Expand Test Dataset – Edge Cases
echo ================================================

set TC=D:\NT230\s9\testcases
set BIN=D:\NT230\s9\bin

:: ?? GROUP 1: Real software packed by UPX ?????????
:: Tim cac file exe co san khong co GUARD_CF
echo [*] Group 1: Real software (UPX packed)...

:: Python exe – khong co GUARD_CF
if exist "C:\Users\%USERNAME%\AppData\Local\Programs\Python\Python311\python.exe" (
    upx --best --force "C:\Users\%USERNAME%\AppData\Local\Programs\Python\Python311\python.exe" ^
        -o "%TC%\upx_python.exe" >nul 2>&1
    echo [+] upx_python.exe
)

:: Git exe
if exist "C:\Program Files\Git\bin\git.exe" (
    upx --best --force "C:\Program Files\Git\bin\git.exe" ^
        -o "%TC%\upx_git.exe" >nul 2>&1
    echo [+] upx_git.exe
)

:: 7-zip
if exist "C:\Program Files\7-Zip\7z.exe" (
    upx --best --force "C:\Program Files\7-Zip\7z.exe" ^
        -o "%TC%\upx_7zip.exe" >nul 2>&1
    echo [+] upx_7zip.exe
)

:: ?? GROUP 2: Legitimately high-entropy ???????????
echo [*] Group 2: High entropy benign files...

:: Tao file gia lap compressed content
python -c "
import os, struct, zlib

# File gia lap: chua compressed data hop le (khong phai malware)
# Day la file exe don gian chua mot block zlib compressed
data = zlib.compress(b'Hello World ' * 10000, level=9)
mz = b'MZ' + b'\x00' * 58 + b'PE\x00\x00'
with open(r'D:\NT230\s9\testcases\legit_compressed.bin', 'wb') as f:
    f.write(mz + data)
print('[+] legit_compressed.bin')
"

:: ?? GROUP 3: Obfuscated but benign ???????????????
echo [*] Group 3: Obfuscated benign (our own tools)...

:: Pack chinh obfuscation_demo voi custom packer
:: ? detector phai nhan ra day la PACKED du la benign
%BIN%\packer.exe %BIN%\obfuscation_demo.exe ^
    %BIN%\stub.exe ^
    %TC%\mypk_obfuscation.exe S09Key >nul
echo [+] mypk_obfuscation.exe

:: ?? GROUP 4: Partially modified PE ???????????????
echo [*] Group 4: Partially modified PE...

:: PE file binh thuong nhung co overlay data (khong phai packer)
python -c "
import random
with open(r'C:\Windows\notepad.exe', 'rb') as f:
    data = f.read()
# Them 10KB random data vao cuoi (overlay)
overlay = bytes([random.randint(0,255) for _ in range(10240)])
with open(r'D:\NT230\s9\testcases\notepad_overlay.exe', 'wb') as f:
    f.write(data + overlay)
print('[+] notepad_overlay.exe (clean + random overlay)')
"

:: ?? GROUP 5: Stripped PE ?????????????????????????
echo [*] Group 5: Minimal imports PE...

:: Build file C don gian chi co 2 import
echo #include ^<windows.h^> > %TEMP%\minimal.c
echo int main(){MessageBoxA(0,"test","t",0);return 0;} >> %TEMP%\minimal.c
cl %TEMP%\minimal.c /Fe:%TC%\minimal_imports.exe /nologo /link /SUBSYSTEM:CONSOLE >nul 2>&1
echo [+] minimal_imports.exe (legitimate but few imports)

echo.
echo ================================================
echo   Dataset mo rong:
dir %TC% /b | find ".exe"
dir %TC% /b | find ".bin"
echo ================================================
echo   Chay test matrix mo rong:
echo   python src\test_matrix_extended.py
