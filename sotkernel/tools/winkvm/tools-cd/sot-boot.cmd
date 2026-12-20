@echo off
rem At every logon (HKLM Run, put there by setup.cmd): if a CD carries sot-run.cmd, run it.
for %%d in (D E F G H) do if exist %%d:\sot-run.cmd ( start "sot" /min cmd /c %%d:\sot-run.cmd & goto :eof )
