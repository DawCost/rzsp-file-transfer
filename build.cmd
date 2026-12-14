@echo off
chcp 65001 >nul
cd /d "%~dp0"
if defined JAVA_HOME set "PATH=%JAVA_HOME%\bin;%PATH%"
where javac >nul 2>nul || goto nojdk
where jar >nul 2>nul || goto nojdk
set "classes=%TEMP%\rzsp-build-%RANDOM%-%RANDOM%"
mkdir "%classes%" || exit /b 1
javac --release 8 -encoding UTF-8 -cp "lib\*" -d "%classes%" src\*.java
if errorlevel 1 goto failed
>"%classes%\MANIFEST.MF" echo Main-Class: Main
>>"%classes%\MANIFEST.MF" echo Class-Path: lib/bcprov-jdk18on-1.80.jar lib/log4j-api-2.25.6.jar lib/log4j-core-2.25.6.jar
>>"%classes%\MANIFEST.MF" echo.
copy /y log4j2.xml "%classes%\log4j2.xml" >nul
if errorlevel 1 goto failed
jar cfm FileTransfer.jar "%classes%\MANIFEST.MF" -C "%classes%" .
if errorlevel 1 goto failed
javadoc -quiet -private -Xdoclint:all,-missing -encoding UTF-8 -charset UTF-8 -docencoding UTF-8 -classpath "lib\*" -d docs src\*.java
if errorlevel 1 goto failed
rmdir /s /q "%classes%"
exit /b 0
:failed
rmdir /s /q "%classes%"
exit /b 1

:nojdk
echo Нужен полный JDK 9 или новее. Укажите его папку в JAVA_HOME или добавьте bin в PATH.
exit /b 1
