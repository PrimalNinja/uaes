@echo off
rem build.bat - builds zaesencode.exe and zaesdecode.exe
rem MinGW:  gcc on the path.   MSVC:  run from a Developer Command Prompt and use build.bat msvc
if "%1"=="msvc" goto msvc
gcc -O2 -o zaesencode.exe zaesencode.c
gcc -O2 -o zaesdecode.exe zaesdecode.c
goto end
:msvc
cl /O2 /nologo zaesencode.c
cl /O2 /nologo zaesdecode.c
:end
