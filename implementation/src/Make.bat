@echo off
setlocal

REM LtvJws Javaê›íË
set JAR_NAME=../lib/ossal-ltvjws-1.0.jar
set XSRC_DIR=./org/ossal/LtvJws
set XCLS_DIR=%XSRC_DIR%

REM clear class
del "%CLS_DIR%\*.class" >NUL 2>&1

REM Javaê›íË
set LIBDIR=../lib
set LIB_OPT=-classpath .;%LIBDIR%/jackson-core-2.21.0.jar;%LIBDIR%/jackson-annotations-2.21.jar;%LIBDIR%/jackson-databind-2.21.0.jar
set ENC_OPT=-encoding UTF-8 -Xlint:unchecked
REM set ENC_OPT=-encoding UTF-8 -Xlint:deprecation

REM delete
del %JAR_NAME:/=\%
del %XSRC_DIR:/=\%\*.class

REM complie
javac %LIB_OPT% %ENC_OPT% %XSRC_DIR%/ASN1_OBJ.java
javac %LIB_OPT% %ENC_OPT% %XSRC_DIR%/ITimeStamp.java
javac %LIB_OPT% %ENC_OPT% %XSRC_DIR%/TimeStamp.java
javac %LIB_OPT% %ENC_OPT% %XSRC_DIR%/ILtvJws.java
javac %LIB_OPT% %ENC_OPT% %XSRC_DIR%/LtvJws.java
javac %LIB_OPT% %ENC_OPT% %XSRC_DIR%/PKI.java

REM jar make
jar -cvfm %JAR_NAME% META-INF/MANIFEST.MF %XCLS_DIR%/*.class

@echo off
endlocal
exit /b 0
