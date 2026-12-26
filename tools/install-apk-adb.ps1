param(
    [string]$ApkPath = "android\app\build\outputs\apk\debug\app-debug.apk",
    [string]$AdbPath = ""
)

$adb = $AdbPath
if (-not $adb -or -not (Test-Path $adb)) {
    $adb = (Get-Command adb -ErrorAction SilentlyContinue).Source
}
if (-not $adb) {
    $stdSdk = Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"
    if (Test-Path $stdSdk) { $adb = $stdSdk }
}
if (-not $adb) {
    Write-Error "未找到 adb。请将 adb 加入 PATH，或通过 -AdbPath 指定 adb.exe 路径。"
    exit 1
}
if (-not (Test-Path $ApkPath)) {
    Write-Error "未找到 APK: $ApkPath（请先从 GitHub Releases / Actions 下载或本地编译）"
    exit 1
}

Write-Host "使用 ADB: $adb"
& $adb devices
& $adb install -r $ApkPath
if ($LASTEXITCODE -eq 0) {
    Write-Host "加入电池优化白名单..."
    & $adb shell dumpsys deviceidle whitelist +com.fiberhome.cpecenter
    & $adb shell am start -n com.fiberhome.cpecenter/.ui.MainActivity
    Write-Host "[OK] 安装并启动成功！"
}
