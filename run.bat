@echo off
chcp 65001 >nul
py storage_checker.py %*
pause
