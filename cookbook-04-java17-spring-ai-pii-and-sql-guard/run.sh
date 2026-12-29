#!/usr/bin/env bash
set -euo pipefail

COOKBOOK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR_JAVA_SRC="${COOKBOOK_DIR}/../vendor/java17/src/main/java"
BUILD_CLASSES_DIR="${COOKBOOK_DIR}/build/classes"

if [[ -x "/opt/homebrew/opt/openjdk@17/bin/javac" && -x "/opt/homebrew/opt/openjdk@17/bin/java" ]]; then
    JAVAC="/opt/homebrew/opt/openjdk@17/bin/javac"
    JAVA="/opt/homebrew/opt/openjdk@17/bin/java"
elif [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/javac" && -x "${JAVA_HOME}/bin/java" ]]; then
    JAVAC="${JAVA_HOME}/bin/javac"
    JAVA="${JAVA_HOME}/bin/java"
else
    JAVAC="$(command -v javac)"
    JAVA="$(command -v java)"
fi

if [[ ! -d "${VENDOR_JAVA_SRC}/cn/nexusclaw/guard" ]]; then
    echo "ERROR: Vendored Java 17 SDK sources not found at ${VENDOR_JAVA_SRC}" >&2
    exit 1
fi

echo "[cookbook-04] Using javac: $("${JAVAC}" -version 2>&1)"
rm -rf "${COOKBOOK_DIR}/build"
mkdir -p "${BUILD_CLASSES_DIR}"

JAVA_SOURCES=()
while IFS= read -r f; do
    JAVA_SOURCES+=("$f")
done < <(find "${VENDOR_JAVA_SRC}" -name "*.java" | sort)
JAVA_SOURCES+=("${COOKBOOK_DIR}/src/SpringAiEnterpriseCookbookDemo.java")

"${JAVAC}" --release 17 -encoding UTF-8 -Xlint:all -Werror \
    -d "${BUILD_CLASSES_DIR}" \
    "${JAVA_SOURCES[@]}"

"${JAVA}" -ea \
    -cp "${BUILD_CLASSES_DIR}" \
    SpringAiEnterpriseCookbookDemo
