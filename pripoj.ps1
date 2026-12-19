# Pripravi novy pocitac (nebo Windows VPS), aby na nej Claude z jineho pocitace
# obnovil Damiaana. Mates jen spusti jeden radek a rekne Claudovi adresu.
#
# Spusteni (PowerShell jako spravce):
#   irm https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main/pripoj.ps1 | iex
#
# Co udela: zapne vzdaleny pristup (OpenSSH server) jen pro klice z pristup.pub
# (verejne klice pocitacu, ze kterych Claude obnovu ridi), vypne prihlasovani
# heslem, vypne uspavani a vypise adresu. Heslo k obnove se zadava az pri obnove,
# v okne, ktere Claude otevre - tenhle skript ho nepotrebuje.
#
# Mates 1. 12. 2026: "logicky budu obnovovat Damiaana z nejakeho stroje na jiny".

$ErrorActionPreference = "Stop"
$Zaklad = "https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host "Potrebuji prava spravce, otviram nove okno (potvrd dotaz Windows)..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-Command",
        "irm $Zaklad/pripoj.ps1 | iex")
    return
}

Write-Host "Pripravuji tento pocitac pro obnovu Damiaana..." -ForegroundColor Cyan

# --- 1. OpenSSH server ---------------------------------------------------------------
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    Write-Host "  zapinam vzdaleny pristup (muze trvat par minut)"
    $cap = Get-WindowsCapability -Online | Where-Object { $_.Name -like "OpenSSH.Server*" } | Select-Object -First 1
    if (-not $cap) { throw "Tenhle Windows neumi vzdaleny pristup (OpenSSH server). Rekni to Claudovi." }
    Add-WindowsCapability -Online -Name $cap.Name | Out-Null
}
Set-Service sshd -StartupType Automatic
Start-Service sshd   # prvni start vytvori C:\ProgramData\ssh\sshd_config

# --- 2. Klice, ktere smi ridit obnovu --------------------------------------------------
$text = Invoke-RestMethod -UseBasicParsing -Uri "$Zaklad/pristup.pub"
$klice = @("$text" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^ssh-(ed25519|rsa) ' })
if (-not $klice) { throw "Nepodarilo se stahnout klice pro pristup." }
$sshDir = Join-Path $env:ProgramData "ssh"
$ak = Join-Path $sshDir "administrators_authorized_keys"
$stavajici = @(if (Test-Path $ak) { Get-Content $ak | ForEach-Object { $_.Trim() } | Where-Object { $_ } })
$vse = @($stavajici) + @($klice | Where-Object { $stavajici -notcontains $_ })
[IO.File]::WriteAllLines($ak, [string[]]$vse)
# OpenSSH soubor s cizimi pravy tise ignoruje: jen Administrators a SYSTEM.
icacls $ak /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null

# --- 3. Jen klicem, ne heslem ----------------------------------------------------------
$conf = Join-Path $sshDir "sshd_config"
$radky = @(Get-Content $conf)
if (-not ($radky | Where-Object { $_ -match '^\s*PasswordAuthentication\s+no' })) {
    # Prvni vyskyt volby vyhrava, proto na zacatek souboru.
    [IO.File]::WriteAllLines($conf, [string[]](@("PasswordAuthentication no") + $radky))
}
Restart-Service sshd

# --- 4. Brana firewallu a nespani ----------------------------------------------------
$pravidlo = Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
if ($pravidlo) {
    Set-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -Enabled True -Profile Any
} else {
    New-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -DisplayName "OpenSSH Server (sshd)" -Enabled True `
        -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -Profile Any | Out-Null
}
powercfg /change standby-timeout-ac 0 | Out-Null
powercfg /change hibernate-timeout-ac 0 | Out-Null

# --- 5. Adresa pro Clauda --------------------------------------------------------------
$adresy = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | ForEach-Object { $_.IPAddress })
$uzivatel = $env:USERNAME
# Obnova primo na stroji (obnov.ps1) vola tenhle skript na konci, aby Claude
# mohl stroj dodelat z notebooku a monitor sel odpojit (Mates 2. 12. 2026:
# "nejpravdepodobnejsi cesta je pc zapojene doma jako server").
$poObnove = $env:DAMIAAN_PRIPOJ_PO_OBNOVE -eq "1"
Write-Host ""
if ($poObnove) {
    Write-Host "Posledni krok: napis Claudovi na notebooku tuhle vetu (staci jedna):" -ForegroundColor Green
} else {
    Write-Host "Hotovo. Ted napis Claudovi na pocitaci, odkud obnovujes:" -ForegroundColor Green
}
Write-Host ""
foreach ($ip in $adresy) {
    if ($poObnove) {
        Write-Host ("   Damiaan je obnoveny na {0}@{1}, dodelej ho" -f $uzivatel, $ip) -ForegroundColor Yellow
    } else {
        Write-Host ("   Dell je pryc, obnov Damiaana na {0}@{1}" -f $uzivatel, $ip) -ForegroundColor Yellow
    }
}
Write-Host ""
if ($poObnove) {
    Write-Host "Pak muzes monitor a klavesnici odpojit. Pocitac nech zapnuty a pripojeny k siti."
} else {
    Write-Host "(Kdyz je to server v cloudu, pouzij adresu, kterou ti ukazal poskytovatel.)"
}
