@echo off
rem Builds the test client on Windows, from a "x64 Native Tools Command Prompt for VS 2022".
rem usage: build.cmd LIBJUICE_DIRECTORY OUTPUT_DIRECTORY
setlocal
if "%~2"=="" (echo usage: build.cmd LIBJUICE_DIRECTORY OUTPUT_DIRECTORY & exit /b 2)
set "HERE=%~dp0"
set "JUICE=%~f1"
set "OUT=%~f2"
if not exist "%OUT%\objects" mkdir "%OUT%\objects"
rem LNK4217: the renamed sendto and recvfrom are declared as imported but are our own
cl /nologo /MT /O2 /c /w /DUSE_NETTLE=0 /DJUICE_STATIC /DRELEASE=1 /DWIN32_LEAN_AND_MEAN /Dsendto=pp_sendto /Drecvfrom=pp_recvfrom /I"%JUICE%\include\juice" /I"%JUICE%\include" /Fo"%OUT%\objects\\" "%JUICE%\src\*.c" || exit /b 1
cl /nologo /MT /O2 /c /W3 /DJUICE_STATIC /I"%JUICE%\include" /I"%HERE%." /Fo"%OUT%\objects\\" "%HERE%ppclient.c" "%HERE%netcut.c" "%HERE%blake2b.c" "%HERE%kcp\ikcp.c" || exit /b 1
link /nologo /OUT:"%OUT%\ppclient.exe" "%OUT%\objects\*.obj" ws2_32.lib bcrypt.lib iphlpapi.lib || exit /b 1
rmdir /s /q "%OUT%\objects"
echo built %OUT%\ppclient.exe
