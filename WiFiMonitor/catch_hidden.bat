@echo off
chcp 65001 >nul
echo Hidden Network Monitor
echo MAC: bc:7f:7b:19:62:e1
echo.

:loop
set "output="
for /f "tokens=*" %%a in ('netsh wlan show networks mode^=bssid 2^>nul') do (
  if "%%a"=="SSID 1:" (
    set "show=1"
    set "output=SSID 1:"
  ) else if defined show (
    if "%%a"=="" (
      set "show="
    ) else (
      set "output=!output!& echo %%a"
    )
  )
)

if defined output (
  echo [%time%] Network ACTIVE
  echo -------------------------
  for /f "tokens=1* delims=&" %%a in ("!output!") do echo %%a
  echo -------------------------
) else (
  echo [%time%] Network offline
)

timeout /t 30 >nul
goto loop