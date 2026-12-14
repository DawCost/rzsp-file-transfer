@echo off
chcp 65001 >nul
cd /d "%~dp0"
if defined JAVA_HOME set "PATH=%JAVA_HOME%\bin;%PATH%"
where javac >nul 2>nul || goto nojdk
where jar >nul 2>nul || goto nojdk
set "classes=%TEMP%\rzsp-build-%RANDOM%-%RANDOM%"
mkdir "%classes%" || exit /b 1
javac --release 8 -encoding UTF-8 -cp lib\bcprov-jdk18on-1.80.jar -d "%classes%" src\*.java
if errorlevel 1 goto failed
>"%classes%\MANIFEST.MF" echo Main-Class: Main
>>"%classes%\MANIFEST.MF" echo Class-Path: lib/bcprov-jdk18on-1.80.jar
>>"%classes%\MANIFEST.MF" echo.
jar cfm FileTransfer.jar "%classes%\MANIFEST.MF" -C "%classes%" .
if errorlevel 1 goto failed
rmdir /s /q "%classes%"
exit /b 0
:failed
rmdir /s /q "%classes%"
exit /b 1

:nojdk
echo Нужен полный JDK 9 или новее. Укажите его папку в JAVA_HOME или добавьте bin в PATH.
exit /b 1
