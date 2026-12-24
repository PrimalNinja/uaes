@echo off
rem build.bat - builds uaesencode.exe and uaesdecode.exe
rem MinGW:  gcc on the path.   MSVC:  run from a Developer Command Prompt and use build.bat msvc
if "%1"=="msvc" goto msvc
gcc -O2 -o uaesencode.exe uaesencode.c
gcc -O2 -o uaesdecode.exe uaesdecode.c
goto end
:msvc
cl /O2 /nologo uaesencode.c
cl /O2 /nologo uaesdecode.c
:end
