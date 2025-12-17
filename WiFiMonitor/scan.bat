@echo off
:loop
cls
echo Scanning... Press Ctrl+C to stop
netsh wlan show networks mode=bssid | findstr /C:"Скрытая сеть" /C:"SSID"
timeout /t 5 /nobreak > nul
goto loop