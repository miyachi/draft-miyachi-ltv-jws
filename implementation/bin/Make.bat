@echo off
setlocal

REM Lib Javaİ’è
set LIBDIR=../lib
set LIB_OPT=-classpath .;%LIBDIR%/ossal-ltvjws-1.0.jar

REM ƒRƒ“ƒpƒCƒ‹
javac -encoding UTF-8 %LIB_OPT% LtvJwsTool.java

@echo off
endlocal
exit /b 0
