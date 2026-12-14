#!/bin/sh
set -eu
cd "$(dirname "$0")"
classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
javac --release 8 -encoding UTF-8 -cp "lib/*" -d "$classes" src/*.java
printf 'Main-Class: Main\nClass-Path: lib/bcprov-jdk18on-1.80.jar lib/log4j-api-2.25.6.jar lib/log4j-core-2.25.6.jar\n\n' > "$classes/MANIFEST.MF"
cp log4j2.xml "$classes/"
jar cfm FileTransfer.jar "$classes/MANIFEST.MF" -C "$classes" .
javadoc -quiet -private -Xdoclint:all,-missing -encoding UTF-8 -charset UTF-8 -docencoding UTF-8 -classpath "lib/*" -d docs src/*.java
