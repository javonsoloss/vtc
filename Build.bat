@echo off
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (echo No csc.exe found. & exit /b 1)
if not exist dist mkdir dist
if not exist tools mkdir tools

echo generating icon...
"%CSC%" /nologo /target:exe /r:System.Drawing.dll /out:tools\icon.exe Icon.cs
if errorlevel 1 (echo ICON BUILD FAILED & exit /b 1)
del /q app.ico 2>nul
tools\icon.exe app.ico
if not exist app.ico (echo ICON GENERATION FAILED & exit /b 1)

echo building...
"%CSC%" /nologo /target:winexe /platform:x64 /optimize+ ^
 /win32manifest:app.manifest /win32icon:app.ico ^
 /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
 /r:System.Management.dll /r:System.ServiceProcess.dll ^
 /out:dist\VeniceTraceCleaner.exe Cleaner.cs
if errorlevel 1 (echo BUILD FAILED & exit /b 1)

del /q tools\icon.exe 2>nul
echo.
echo Built dist\VeniceTraceCleaner.exe