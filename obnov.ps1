# Obnova Damiaana na libovolnem Windows pocitaci. Potrebuje JEN heslo k obnove.
#
# Spusteni odkudkoli (PowerShell jako spravce):
#   irm https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main/obnov.ps1 | iex
#
# Mates 1. 12. 2026: "musi to jit kdykoli a odkudkoli s jednim heslem; nesmi to
# byt podmineno opetovnym zadavanim klicu". Proto skript nepotrebuje GitHub ucet
# ani zadny klic od sluzeb: zalohu stahne verejne, heslo odemkne klic k zaloze
# a v ni je vsechno (nastaveni, prihlaseni, pamet, kod). Damiaan pak bezi se
# stejnymi klici jako na starem stroji.
#
# Volby (promenne prostredi, protoze "irm | iex" neumi parametry):
#   $env:DAMIAAN_OBNOVA_BEZ_SLUZEB = '1'   jen rozlozit data, nic nespoustet (zkouska)
#   $env:DAMIAAN_OBNOVA_NEVYRAZOVAT = '1'  nezapisovat stary stroj jako vyrazeny (zkouska)
#   $env:DAMIAAN_OBNOVA_CIL = 'C:\Damiaan' kam rozlozit runtime
#
# Postup a co dal: docs/zaloha-a-obnova.md v repu Damiaan.

$ErrorActionPreference = "Stop"
$Zaklad = "https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main"
$RuntimeRoot = if ($env:DAMIAAN_OBNOVA_CIL) { $env:DAMIAAN_OBNOVA_CIL } else { "C:\Damiaan" }
$RepoRoot = Join-Path $env:USERPROFILE "Vibecoding\Damiaan"
$BezSluzeb = $env:DAMIAAN_OBNOVA_BEZ_SLUZEB -eq "1"
$Nevyrazovat = $env:DAMIAAN_OBNOVA_NEVYRAZOVAT -eq "1"

function Write-Krok([string]$Text) { Write-Host ""; Write-Host "==> $Text" -ForegroundColor Cyan }
function Update-Path {
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
}
function Assert-Ok([string]$What) { if ($LASTEXITCODE -ne 0) { throw "$What selhalo (kod $LASTEXITCODE)" } }

# --- 0. Spravcovska prava (sluzby, ProgramData) -----------------------------------
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host "Potrebuji prava spravce, otviram nove okno (potvrd dotaz Windows)..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-Command",
        "irm $Zaklad/obnov.ps1 | iex")
    return
}

Write-Host "Obnova Damiaana. Budes potrebovat jen svoje heslo k obnove." -ForegroundColor Green
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    # Windows Server 2022 a starsi ho nemaji; bez nej nejdou doinstalovat nastroje.
    throw "Na tomhle Windows chybi winget (instalator programu). Rekni to Claudovi, doinstaluje ho."
}

# --- 1. Nastroje -----------------------------------------------------------------
# Zkouska v cistem Windows 2. 12. 2026: cerstvy winget jeste nemel nacteny seznam
# programu a zdroj Microsoft Store mu padal, takze VSECHNY instalace tise selhaly
# a obnova skoncila az na "py neexistuje". Proto: obnovit seznam, brat jen zdroj
# winget, kazdy program overit a Python mit i bez wingetu (primo z python.org).
Write-Krok "Instaluji nastroje (muze trvat nekolik minut)"
# Windows PowerShell 5.1 s "Stop" bere kazdy radek na stderr programu jako
# chybu a skonci; u wingetu, py a gitu chceme jen jejich navratovy kod.
function Invoke-Tise([scriptblock]$Prikaz) {
    $ErrorActionPreference = "Continue"
    & $Prikaz 2>&1 | Out-Null
}
Invoke-Tise { winget source update --name winget }
function Test-Balicek([string]$Id) {
    $ErrorActionPreference = "Continue"
    winget list --id $Id -e --source winget --accept-source-agreements 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}
function Install-Balicek([string]$Id) {
    $ErrorActionPreference = "Continue"
    for ($pokus = 1; $pokus -le 3; $pokus++) {
        if (Test-Balicek $Id) { return $true }
        Write-Host "  $Id"
        winget install --id $Id -e --source winget --scope machine --silent --accept-package-agreements --accept-source-agreements 2>$null | Out-Null
        if (Test-Balicek $Id) { return $true }
        winget install --id $Id -e --source winget --silent --accept-package-agreements --accept-source-agreements 2>$null | Out-Null
        if (Test-Balicek $Id) { return $true }
        Write-Host "  $Id nesel, opravuji instalator a zkousim znovu" -ForegroundColor Yellow
        winget source reset --force 2>$null | Out-Null
        winget source update --name winget 2>$null | Out-Null
        Start-Sleep -Seconds 10
    }
    return $false
}
$chybi = @()
foreach ($id in @("Python.Python.3.12", "Git.Git", "NSSM.NSSM", "Microsoft.PowerShell",
        "Cloudflare.cloudflared", "OpenJS.NodeJS.LTS")) {
    if (-not (Install-Balicek $id)) { $chybi += $id }
}
Update-Path

function Find-Python {
    $ErrorActionPreference = "Continue"
    foreach ($kde in @("C:\Program Files\Python312\python.exe",
            (Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"))) {
        if (Test-Path $kde) { return $kde }
    }
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $kde = (py -3.12 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -eq 0 -and $kde) { return $kde.Trim() }
    }
    return $null
}
$python = Find-Python
if (-not $python) {
    Write-Host "  Python z wingetu neni, stahuji ho primo z python.org" -ForegroundColor Yellow
    $pyInstaller = Join-Path $env:TEMP "python-3.12.10-amd64.exe"
    Invoke-WebRequest -UseBasicParsing -Uri "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe" -OutFile $pyInstaller
    Start-Process -Wait -FilePath $pyInstaller -ArgumentList "/quiet", "InstallAllUsers=1", "PrependPath=1", "Include_launcher=1"
    Update-Path
    $python = Find-Python
}
if (-not $python) { throw "Nepodarilo se nainstalovat Python. Rekni to Claudovi." }
$chybi = @($chybi | Where-Object { $_ -ne "Python.Python.3.12" })
if ($chybi) { Write-Host ("  Nenainstalovalo se: {0} (obnova pokracuje, Claude to doinstaluje)" -f ($chybi -join ", ")) -ForegroundColor Yellow }

# --- 2. Python a stazeni zalohy ----------------------------------------------------
Write-Krok "Stahuji zalohu"
$venvPython = Join-Path $RuntimeRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    New-Item -ItemType Directory -Force -Path $RuntimeRoot | Out-Null
    & $python -m venv (Join-Path $RuntimeRoot ".venv"); Assert-Ok "vytvoreni Pythonu"
}
& $venvPython -m pip install --quiet --upgrade pip cryptography; Assert-Ok "instalace sifrovani"
$prace = Join-Path $env:TEMP ("damiaan-obnova-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $prace | Out-Null
$trezorPy = Join-Path $prace "trezor.py"
Invoke-WebRequest -UseBasicParsing -Uri "$Zaklad/trezor.py" -OutFile $trezorPy
$env:DAMIAAN_HOME = $RuntimeRoot
& $venvPython $trezorPy stahni --zaklad $Zaklad --cil $prace | Out-Null; Assert-Ok "stazeni zalohy"

# --- 3. Odemknuti a rozlozeni -------------------------------------------------------
Write-Krok "Odemykam zalohu tvym heslem"
$vystup = & $venvPython $trezorPy obnov --zdroj $prace --cil $RuntimeRoot --profil $env:USERPROFILE
Assert-Ok "odemknuti zalohy"
$obnova = ($vystup -join "`n") | ConvertFrom-Json
Write-Host ("  zaloha z {0}, {1} souboru (stary stroj {2})" -f $obnova.vytvoreno, $obnova.souboru, $obnova.stary_stroj.hostname)

# Klice a nastaveni ze secrets.env do tohoto procesu.
foreach ($line in Get-Content (Join-Path $RuntimeRoot "config\secrets.env") -Encoding UTF8) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
        Set-Item -Path ("Env:" + $Matches[1]) -Value ($Matches[2].Trim().Trim('"').Trim("'"))
    }
}
[Environment]::SetEnvironmentVariable("DAMIAAN_HOME", $RuntimeRoot, "Machine")

# --- 4. Kod: klon soukromeho repa klicem ze zalohy, jinak kopie ze zalohy -----------
Write-Krok "Pripravuji kod"
$kodZeZalohy = Join-Path $RuntimeRoot "obnova-kod"
if (-not (Test-Path (Join-Path $RepoRoot ".git"))) {
    New-Item -ItemType Directory -Force -Path (Split-Path $RepoRoot) | Out-Null
    $deployKey = Join-Path $env:USERPROFILE ".ssh\damiaan_deploy"
    $known = Join-Path $env:USERPROFILE ".ssh\github_known_hosts"
    $env:GIT_SSH_COMMAND = "ssh -i `"$($deployKey -replace '\\','/')`" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=`"$($known -replace '\\','/')`""
    Invoke-Tise { git clone --quiet git@github.com:Matkalcz/Damiaan.git $RepoRoot }
    $klon = $LASTEXITCODE -eq 0
    Remove-Item Env:GIT_SSH_COMMAND
    if ($klon) {
        git -C $RepoRoot config core.sshCommand ("ssh -i " + ($deployKey -replace '\\','/') + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" + ($known -replace '\\','/'))
        Write-Host "  repo naklonovano"
    } elseif (Test-Path $kodZeZalohy) {
        Copy-Item -Recurse -Force $kodZeZalohy $RepoRoot
        Write-Host "  repo nejde naklonovat, pouzivam kod ze zalohy" -ForegroundColor Yellow
    }
}

# --- 5. Knihovny a nastroje ve stejnych verzich -------------------------------------
Write-Krok "Instaluji knihovny (stejne verze jako na starem stroji)"
$req = Join-Path $RepoRoot "orchestrator\requirements.txt"
if (-not (Test-Path $req)) { $req = Join-Path $kodZeZalohy "orchestrator\requirements.txt" }
& $venvPython -m pip install --quiet -r $req -c (Join-Path $RuntimeRoot "obnova-balicky.txt")
if ($LASTEXITCODE -ne 0) {
    Write-Host "  presne verze nesly, zkousim bez nich" -ForegroundColor Yellow
    & $venvPython -m pip install --quiet -r $req; Assert-Ok "instalace knihoven"
}
foreach ($pkg in @($obnova.npm_globalni)) {
    if (-not $pkg) { continue }
    Invoke-Tise { npm install -g $pkg --silent }
    if ($LASTEXITCODE -eq 0) { Write-Host "  $pkg" } else { Write-Host "  $pkg se nepodarilo nainstalovat" -ForegroundColor Yellow }
}

# --- 6. Videa z kartoteky (maji vlastni zalohu) ---------------------------------------
$videaPy = Join-Path $RuntimeRoot "orchestrator\zaloha_videi.py"
if (Test-Path $videaPy) {
    Write-Krok "Obnovuji videa z kartoteky"
    & $venvPython $videaPy obnov --cil $RuntimeRoot
    if ($LASTEXITCODE -ne 0) { Write-Host "  videa se nepodarilo obnovit, pokracuji" -ForegroundColor Yellow }
}

# --- 7. Vyrazeni stareho stroje ------------------------------------------------------
if (-not $Nevyrazovat) {
    Write-Krok "Vyrazuji stary stroj (az se pripoji k internetu, sam se vypne a smaze)"
    $env:DAMIAAN_MACHINE_GUID = ""
    & $venvPython (Join-Path $RuntimeRoot "orchestrator\trezor.py") vyrad --guid $obnova.stary_stroj.machine_guid --hostname $obnova.stary_stroj.hostname --duvod "nahrazen novym strojem" | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "  nepodarilo se, rekni to Claudovi" -ForegroundColor Yellow }
}

# --- 8. Sluzby -----------------------------------------------------------------------
if ($BezSluzeb) {
    Write-Krok "Hotovo bez spusteni sluzeb (zkouska). Data jsou v $RuntimeRoot."
} else {
    Write-Krok "Spoustim Damiaana"
    $installer = Join-Path $RuntimeRoot "ops\Install-DamiaanV3.ps1"
    if (-not (Test-Path $installer)) { $installer = Join-Path $RepoRoot "ops\Install-DamiaanV3.ps1" }
    & $installer -RuntimeRoot $RuntimeRoot -RepoRoot $RepoRoot
    $token = "C:\ProgramData\cloudflared\token"
    $cf = (Get-Command cloudflared.exe -ErrorAction SilentlyContinue).Source
    if ((Test-Path $token) -and $cf -and -not (Get-Service Cloudflared -ErrorAction SilentlyContinue)) {
        & $cf service install ((Get-Content $token -Raw).Trim()) | Out-Null
    }
}
Remove-Item -Recurse -Force $prace -ErrorAction SilentlyContinue

# --- 9. Server bez monitoru: nespat a pustit Clauda z notebooku ---------------------
# Mates 2. 12. 2026: Damiaan pobezi nejspis na PC doma jako serveru. Uspany stroj
# = mrtvy Damiaan; a bez vzdaleneho pristupu by Mates musel nechat monitor
# zapojeny, aby Claude dodelal Chrome, Tailscale, Beeper...
powercfg /change standby-timeout-ac 0 | Out-Null
powercfg /change hibernate-timeout-ac 0 | Out-Null
Write-Host ""
Write-Host "Damiaan je obnoveny. Aplikace v telefonu a Telegram pobezi jako driv." -ForegroundColor Green
Write-Krok "Zapinam pristup pro Clauda z notebooku"
try {
    $env:DAMIAAN_PRIPOJ_PO_OBNOVE = "1"
    Invoke-RestMethod -UseBasicParsing -Uri "$Zaklad/pripoj.ps1" | Invoke-Expression
} catch {
    Write-Host ("  Vzdaleny pristup nesel zapnout ({0})." -f $_.Exception.Message) -ForegroundColor Yellow
    Write-Host "  Damiaan bezi i tak. Rekni Claudovi, dodela to s tebou."
} finally {
    Remove-Item Env:DAMIAAN_PRIPOJ_PO_OBNOVE -ErrorAction SilentlyContinue
}
