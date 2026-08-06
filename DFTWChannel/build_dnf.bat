@echo off
setlocal
cd /d "%~dp0"
dotnet build --nologo -v minimal -p:Platform=x86 .\src\DFTWChannel\DFTWChannel.csproj
if errorlevel 1 exit /b %errorlevel%
.\src\DFTWChannel\bin\x86\Debug\net481\DFTWChannel.exe --game-host 127.0.0.1 --game-port 10011 --extra-game-port 10056 --channel siroco

