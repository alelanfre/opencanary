@echo off
title Rilevamento scansioni dell honeypot
python "%~dp0wifi.py" --scansioni %*
pause
