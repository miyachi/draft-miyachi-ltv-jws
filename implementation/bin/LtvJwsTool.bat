@echo off
setlocal

REM Directory containing this batch file and LtvJwsTool.class
set "BATDIR=%~dp0"
set "LIBDIR=%BATDIR%..\lib"

REM The classpath must be absolute because this tool may be invoked from examples\.
set "CP=%BATDIR%;%LIBDIR%\ossal-ltvjws-1.0.jar;%LIBDIR%\jackson-core-2.21.0.jar;%LIBDIR%\jackson-annotations-2.21.jar;%LIBDIR%\jackson-databind-2.21.0.jar"

java -Dfile.encoding=UTF-8 -cp "%CP%" LtvJwsTool %*
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" echo ERROR %RC%
endlocal & exit /b %RC%
