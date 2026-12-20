@echo off
rem Run ONCE, elevated, in the installed Windows under QEMU/KVM (prepare_windows_tools.sh types this file's name into an elevated
rem prompt).  It makes every later logon look for sot-run.cmd on a CD and run it, turns hibernation off so that every boot is a cold
rem one, and keeps Defender away from the two test programs.  Then it shuts Windows down.
mkdir C:\sot 2>nul
copy /y "%~dp0sot-boot.cmd" C:\sot\sot-boot.cmd >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v sot /t REG_SZ /d "cmd /c C:\sot\sot-boot.cmd" /f
powercfg /h off
rem al-khaser is built against the Visual C++ runtime, which a fresh Windows does not have
if exist "%~dp0vc_redist.x64.exe" "%~dp0vc_redist.x64.exe" /install /quiet /norestart
powershell -NoProfile -Command "Add-MpPreference -ExclusionPath 'C:\sot','D:\','E:\','F:\'; Add-MpPreference -ExclusionProcess 'pafish64.exe','al-khaser_x64.exe'" 
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff" /f
echo setup done %DATE% %TIME% > C:\sot\setup-done.txt
shutdown /s /t 5
