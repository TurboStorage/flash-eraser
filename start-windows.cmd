@echo off
cd /d "%~dp0"
set "FE_NODE=node"
if exist "%~dp0node\node.exe" set "FE_NODE=%~dp0node\node.exe"
"%FE_NODE%" src\server\server.js --open %*
if errorlevel 1 pause
