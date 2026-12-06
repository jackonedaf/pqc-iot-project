# Pre-demo check for the laptop (Windows). Starts what can be started and reports what cannot.
# Usage (from the repository root):  powershell -ExecutionPolicy Bypass -File scripts\demo_check.ps1
# ASCII only on purpose: Windows PowerShell 5.1 misreads UTF-8 scripts without a BOM.

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$docker = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
if (Test-Path $docker) { $env:Path += ";$docker" }
$hotspot = "192.168.137.1"
$problems = 0

function Report($ok, $what, $hint) {
    if ($ok) { Write-Host "[ OK ]  $what" -ForegroundColor Green }
    else { Write-Host "[BLAD]  $what" -ForegroundColor Red; if ($hint) { Write-Host "        -> $hint" }; $script:problems++ }
}

# 1. Hotspot (broker listens on its address, so it must be up before Docker starts the broker)
$hs = Get-NetIPAddress -IPAddress $hotspot -ErrorAction SilentlyContinue
Report ($null -ne $hs) "Hotspot mobilny aktywny ($hotspot)" "Ustawienia > Siec i Internet > Hotspot mobilny: wlacz (pasmo 2,4 GHz lub dowolne)"

# 2. Internet (ESP32 and Pi take their clock from pool.ntp.org through the hotspot)
$net = Test-Connection -ComputerName 1.1.1.1 -Count 1 -Quiet -ErrorAction SilentlyContinue
$dns = $null -ne (Resolve-DnsName pool.ntp.org -ErrorAction SilentlyContinue)
Report ($net -and $dns) "Internet na laptopie (synchronizacja czasu ESP32 i Pi)" "Polacz laptop z internetem (eduroam / telefon). Bez czasu brama odrzuci powitania."

# 3. Docker engine
docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "        uruchamiam Docker Desktop..."
    Start-Process "$env:LOCALAPPDATA\Programs\DockerDesktop\frontend\Docker Desktop.exe"
    $deadline = (Get-Date).AddSeconds(180)
    do { Start-Sleep -Seconds 5; docker info 2>$null | Out-Null } until ($LASTEXITCODE -eq 0 -or (Get-Date) -gt $deadline)
}
Report ($LASTEXITCODE -eq 0) "Docker Desktop dziala" "Uruchom Docker Desktop recznie i powtorz skrypt"

# 4. Lab stack without the simulated sensor (the ESP32 / Pi use the same sensor-01 identity)
if ($hs -and $LASTEXITCODE -eq 0) {
    docker compose stop sensor 2>$null | Out-Null
    docker compose up -d mosquitto gateway homeassistant 2>$null | Out-Null
    $deadline = (Get-Date).AddSeconds(120)
    do {
        Start-Sleep -Seconds 3
        $status = docker compose ps --format "{{.Service}}={{.Status}}" 2>$null
        $healthy = ($status | Select-String "mosquitto=.*healthy\)").Count -and ($status | Select-String "gateway=.*healthy\)").Count
    } until ($healthy -or (Get-Date) -gt $deadline)
    Report $healthy "Broker i brama dzialaja (healthy)" "docker compose logs mosquitto gateway"
    $port = Test-NetConnection -ComputerName $hotspot -Port 8883 -WarningAction SilentlyContinue
    Report $port.TcpTestSucceeded "Broker nasluchuje na ${hotspot}:8883" "Sprawdz MQTT_BIND=$hotspot w .env; hotspot musi dzialac przed startem brokera: docker compose up -d --force-recreate mosquitto"
    $sensor = ($status | Select-String "^sensor=Up").Count -gt 0
    Report (-not $sensor) "Symulowany czujnik zatrzymany" "docker compose stop sensor"
}

# 5. Home Assistant reachable and connected to the broker
try { $ha = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 http://localhost:8123).StatusCode -eq 200 } catch { $ha = $false }
Report $ha "Home Assistant: http://localhost:8123" "docker compose up -d homeassistant"
# HA keeps one long connection: look for its login since the broker started, and for TLS errors
# in the last two minutes (HA retries every ~10 s when it still has an old CA certificate).
$haLogin = docker compose logs mosquitto --no-log-prefix 2>$null | Select-String "u'homeassistant'"
$tlsErrors = docker compose logs mosquitto --since 2m --no-log-prefix 2>$null | Select-String "alert decrypt error|certificate unknown|unknown ca"
Report ($haLogin.Count -gt 0 -and $tlsErrors.Count -eq 0) "Home Assistant polaczony z brokerem" "W HA: Ustawienia > Urzadzenia i uslugi > MQTT > Skonfiguruj ponownie > wgraj runtime\public\ca.crt (haslo bez zmian)"

# 6. ESP32 on USB
$com = Get-CimInstance Win32_SerialPort -ErrorAction SilentlyContinue | Where-Object { $_.Description -match "CP210" }
Report ($null -ne $com) ("ESP32 podlaczony (" + ($com.DeviceID -join ",") + ")") "Podlacz ESP32 kablem USB z transmisja danych"

# 7. Raspberry Pi (optional): found on the hotspot by its MAC prefix 2C:CF:67
if ($hs) {
    $pings = 2..254 | ForEach-Object { [System.Net.NetworkInformation.Ping]::new().SendPingAsync("192.168.137.$_", 500) }
    [System.Threading.Tasks.Task]::WaitAll($pings)
    $pi = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -like "2C-CF-67-*" -and $_.IPAddress -like "192.168.137.*" } | Select-Object -First 1
    if ($pi) {
        $piCheck = ssh -o BatchMode=yes -o ConnectTimeout=5 "raspberry@$($pi.IPAddress)" "timedatectl show -p NTPSynchronized --value; getent hosts mosquitto" 2>$null
        Report ($piCheck -match "yes" -and $piCheck -match [regex]::Escape($hotspot)) "Raspberry Pi $($pi.IPAddress): czas zsynchronizowany, nazwa mosquitto -> $hotspot" "ssh raspberry@$($pi.IPAddress); sprawdz timedatectl i /etc/hosts"
    } else {
        Write-Host "[ -- ]  Raspberry Pi nie znalezione w hotspocie (opcjonalne)" -ForegroundColor Yellow
    }
}

Write-Host ""
if ($problems -eq 0) {
    Write-Host "Wszystko gotowe. Pokaz ESP32:  python firmware\demo_console.py --port COM6" -ForegroundColor Green
    Write-Host "Logi bramy:                   docker compose logs -f gateway"
    Write-Host "Atak replay / tamper:         docker compose --profile tools run --rm --no-deps attacks python -m pqc_iot.attacks --mode replay"
} else {
    Write-Host "Problemy: $problems. Popraw je i uruchom skrypt ponownie." -ForegroundColor Red
}
