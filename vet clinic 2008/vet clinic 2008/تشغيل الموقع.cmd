@echo off
setlocal
cd /d "%~dp0"
where node.exe >nul 2>&1
if not errorlevel 1 (
  node.exe scripts\start-local.mjs
) else if exist "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe" (
  "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe" scripts\start-local.mjs
) else (
  echo Node.js 24 or later is required.
)
pause
