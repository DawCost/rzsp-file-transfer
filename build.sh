#!/bin/sh
set -eu
cd "$(dirname "$0")"
classes=$(mktemp -d)
trap 'rm -rf "$classes"' EXIT
javac --release 8 -encoding UTF-8 -cp lib/bcprov-jdk18on-1.80.jar -d "$classes" src/*.java
printf 'Main-Class: Main\nClass-Path: lib/bcprov-jdk18on-1.80.jar\n\n' > "$classes/MANIFEST.MF"
jar cfm FileTransfer.jar "$classes/MANIFEST.MF" -C "$classes" .
