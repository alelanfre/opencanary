@echo off
setlocal
if defined CANARY_STARTUP (set "STARTUP=%CANARY_STARTUP%") else set "STARTUP=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
set "TARGET=%STARTUP%\Pannello honeypot.cmd"
if not exist "%TARGET%" goto crea
del "%TARGET%"
if exist "%TARGET%" goto errore
echo Avvio automatico spento.
goto fine
:crea
>"%TARGET%" echo @echo off
>>"%TARGET%" echo start "Pannello honeypot" /min cmd /c ""%~dp0avvia.cmd""
findstr /c:"avvia.cmd" "%TARGET%" >nul 2>&1
if errorlevel 1 goto errore
echo Avvio automatico acceso: il pannello si aprira' quando accedi a Windows.
goto fine
:errore
echo ERRORE: impossibile creare o cancellare il file di avvio automatico in "%STARTUP%".
:fine
pause
