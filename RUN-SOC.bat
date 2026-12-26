@echo off
title SOC Command Center
python soc_dashboard.py
if errorlevel 1 (
  echo.
  echo Python pawa jayni. python.org theke Python install kore abar try koro.
  pause
)
