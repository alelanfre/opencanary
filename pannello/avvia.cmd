@echo off
title Pannello honeypot
python "%~dp0pannello.py"
if errorlevel 1 pause
