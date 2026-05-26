@echo off
chcp 65001 >nul
echo ================================================
echo   S09 - Setup Test Cases
echo ================================================

:: Tao thu muc
mkdir D:\NT230\s9\testcases 2>nul

:: ── CLEAN FILES (expected: CLEAN) ──────────────
echo [*] Copying clean files...
copy C:\Windows\notepad.exe          D:\NT230\s9\testcases\clean_notepad.exe   >nul
copy C:\Windows\System32\calc.exe    D:\NT230\s9\testcases\clean_calc.exe      >nul
copy C:\Windows\System32\mspaint.exe D:\NT230\s9\testcases\clean_mspaint.exe   >nul
copy C:\Windows\System32\write.exe   D:\NT230\s9\testcases\clean_write.exe     >nul
echo [+] 4 clean files copied

:: ── UPX PACKED (expected: PACKED) ──────────────
where upx >nul 2>&1
if errorlevel 1 (
    echo [!] UPX chua cai. Cai qua winget...
    winget install upx --silent
)

echo [*] Packing with UPX...
upx --best C:\Windows\notepad.exe          -o D:\NT230\s9\testcases\upx_notepad.exe   >nul 2>&1
upx --best C:\Windows\System32\calc.exe    -o D:\NT230\s9\testcases\upx_calc.exe      >nul 2>&1
upx --best C:\Windows\System32\mspaint.exe -o D:\NT230\s9\testcases\upx_mspaint.exe   >nul 2>&1
echo [+] 3 UPX packed files created

:: ── CUSTOM PACKED (expected: PACKED) ───────────
echo [*] Packing with custom packer...
D:\NT230\s9\bin\packer.exe C:\Windows\notepad.exe ^
    D:\NT230\s9\bin\stub.exe ^
    D:\NT230\s9\testcases\mypk_notepad.exe S09Key >nul
D:\NT230\s9\bin\packer.exe C:\Windows\System32\calc.exe ^
    D:\NT230\s9\bin\stub.exe ^
    D:\NT230\s9\testcases\mypk_calc.exe S09Key >nul
echo [+] 2 custom packed files created

:: ── PE MANIPULATED (expected: SUSPICIOUS) ──────
echo [*] Creating PE manipulated files...
D:\NT230\s9\bin\pe_manipulate.exe ^
    C:\Windows\notepad.exe ^
    D:\NT230\s9\testcases\manip_notepad.exe >nul
D:\NT230\s9\bin\pe_manipulate.exe ^
    C:\Windows\System32\calc.exe ^
    D:\NT230\s9\testcases\manip_calc.exe >nul
echo [+] 2 PE manipulated files created

echo.
echo ================================================
echo   Test cases san sang:
echo   D:\NT230\s9\testcases\
echo ================================================
dir D:\NT230\s9\testcases\ /b