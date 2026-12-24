@echo off
setlocal
title LSA Guard Agent
if /i "%~1"=="--set-token" (
    "%~dp0lsa-guard-agent.exe" --set-token
) else (
    "%~dp0lsa-guard-agent.exe"
)
if errorlevel 1 pause
