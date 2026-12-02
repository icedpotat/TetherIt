#!/bin/sh
set -e
cd "$(dirname "$0")"
clang -O2 -fobjc-arc -Wall -o tetherit tetherit.m -framework Foundation -framework IOKit -framework IOUSBHost
echo "built ./tetherit"
