@echo off
title ML-Based NIDS - Unblock & Launch
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File '%~dp0Setup_MLBasedNIDS.exe' 2>$null"
start "" "%~dp0Setup_MLBasedNIDS.exe"
