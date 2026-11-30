#!/bin/sh
# APINJ_ON_NUMBER target: appends the reported GitHub Mobile number to $APINJ_NUMBER_FILE.
echo "$1" >> "$APINJ_NUMBER_FILE"
