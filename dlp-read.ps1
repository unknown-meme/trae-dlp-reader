<#
.SYNOPSIS
    通过 TRAE 里的 DSH DLP Bridge 扩展，读取本机亿赛通加密文件（拿到明文）。

.DESCRIPTION
    实现在 TRAE 扩展宿主进程（镜像 Trae.exe，受 DLP 授权）里读文件，
    再经 127.0.0.1 回环 HTTP 把字节交给调用方。本脚本只是那个 HTTP 的客户端。

    前提：TRAE 正在运行，且**当前打开的文件夹**包含目标文件（或文件在 %TEMP% 下，
    或该目录已加进设置 dshDlpBridge.extraRoots）。

.EXAMPLE
    .\dlp-read.ps1 -Health
.EXAMPLE
    .\dlp-read.ps1 -Path '.\推荐逻辑文档.md'
.EXAMPLE
    .\dlp-read.ps1 -Path '.\data\人员标签_汇总查询.xlsx' -Stat
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Path,
    [string]$Out,
    [switch]$Health,
    [switch]$Stat
)

$ErrorActionPreference = 'Stop'
$lockFile = Join-Path $env:USERPROFILE '.dsh\dlp-bridge.json'

if (-not (Test-Path -LiteralPath $lockFile)) {
    throw "找不到 $lockFile —— TRAE 里的 DSH DLP Bridge 扩展没有在运行。请打开 TRAE（打开目标文件所在文件夹）后重试。"
}

$lock = Get-Content -LiteralPath $lockFile -Raw -Encoding UTF8 | ConvertFrom-Json
$base = "http://127.0.0.1:$($lock.port)"
$headers = @{ 'x-dsh-token' = $lock.token }

# 锁文件可能是过期的（TRAE 被强杀时来不及清理），先探端口
$tcp = New-Object Net.Sockets.TcpClient
try {
    $tcp.Connect('127.0.0.1', [int]$lock.port)
    $tcp.Close()
} catch {
    throw "锁文件指向 127.0.0.1:$($lock.port)，但连接被拒绝 —— TRAE 已关闭，或扩展没跑起来。打开 TRAE 后重试（必要时 Developer: Reload Window）。"
}

function Invoke-Bridge {
    param([string]$Endpoint, [hashtable]$Payload)
    $json = $Payload | ConvertTo-Json -Compress
    try {
        return Invoke-RestMethod -Uri "$base/$Endpoint" -Method Post -Headers $headers `
            -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json))
    } catch {
        $resp = $_.Exception.Response
        if ($resp -and [int]$resp.StatusCode -eq 403) {
            throw "403：该路径不在 TRAE 当前打开的工作区内。请在 TRAE 里打开目标文件所在文件夹，或把目录加进设置 dshDlpBridge.extraRoots。当前允许：$($lock.roots -join ' ; ')"
        }
        throw
    }
}

if ($Health) {
    Invoke-RestMethod -Uri "$base/health" -Method Get | ConvertTo-Json -Depth 6
    return
}

if (-not $Path) { throw '需要 -Path <文件路径>，或改用 -Health。' }

$full = (Resolve-Path -LiteralPath $Path).ProviderPath

if ($Stat) {
    Invoke-Bridge -Endpoint 'stat' -Payload @{ path = $full } | ConvertTo-Json -Depth 4
    return
}

if (-not $Out) {
    $name = [IO.Path]::GetFileNameWithoutExtension($full)
    $Out = Join-Path (Join-Path $env:TEMP 'dlpout') ($name + '.txt')
}

$r = Invoke-Bridge -Endpoint 'extract' -Payload @{ path = $full; out = $Out }
$r | ConvertTo-Json -Depth 4
if ($r.cipher) {
    Write-Warning '读出来仍是密文：当前 TRAE 宿主进程不在解密白名单里，明文没拿到。'
}
