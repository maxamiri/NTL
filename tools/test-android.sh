#!/bin/sh
# Runs the Kotlin and Android tests and builds both apps, with the tools in toolchain/ (doc/toolchain.md).
set -e
cd "$(dirname "$0")/../android"
T=$PWD/../toolchain
[ -d "$T/jdk-21" ] && JAVA_HOME=$T/jdk-21 && export JAVA_HOME
mkdir -p "$T/android-keys"
ANDROID_HOME=$T/android-sdk ANDROID_USER_HOME=$T/android-keys \
	exec ./gradlew --offline --no-daemon --parallel --continue "$@" :protocol:check testDebugUnitTest ktlintCheck \
	:BatteryApp:assembleDebug :WiredApp:assembleDebug
