@echo off
title Aggiornamento dell honeypot
python "%~dp0wifi.py" --aggiorna %*
pause
