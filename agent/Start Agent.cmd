@echo off
setlocal
title LSA Guard Agent
"%~dp0lsa-guard-agent.exe"
if errorlevel 1 pause
