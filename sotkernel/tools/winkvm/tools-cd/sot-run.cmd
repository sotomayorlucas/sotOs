@echo off
rem What the guest does on its own when the tools CD is in: run pafish and al-khaser, keep what they print in C:\sot, and shut down.
rem The results are read from the disk image afterwards (winkvm/read_results.sh): this Windows has no COM1 to send them out of.
set O=C:\sot
mkdir %O% 2>nul
cd /d %O%
del /q %O%\hi_* %O%\*.txt %O%\*.log 2>nul
echo run started %DATE% %TIME% > %O%\run-state.txt
copy /y "%~dp0pafish64.exe" %O%\ >nul
copy /y "%~dp0al-khaser_x64.exe" %O%\ >nul
pafish64.exe < nul > %O%\pafish.txt 2>&1
echo pafish done %TIME% >> %O%\run-state.txt
al-khaser_x64.exe --check GEN_SANDBOX --check VBOX --check VMWARE --check VPC --check QEMU --check KVM --check XEN --check HYPERV --check TIMING_ATTACKS --sleep 2 < nul > %O%\alkhaser.txt 2>&1
echo al-khaser done %TIME% >> %O%\run-state.txt
(ipconfig /all & ping -n 2 10.77.0.1) > %O%\net.txt 2>&1
echo run finished %DATE% %TIME% >> %O%\run-state.txt
shutdown /s /t 3
