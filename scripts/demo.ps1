# AuthKit demo for Windows PowerShell: starts the issuer (demo profile), the demo API and the
# demo web app, runs the walkthrough, then keeps them running until you press Enter.
# Build first: .\mvnw.cmd -B package -DskipTests
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$issuerJar = "issuer-app\target\authkit-issuer.jar"
$apiJar = "demo-api\target\authkit-demo-api.jar"
$rpJar = "demo-rp\target\authkit-demo-rp.jar"
$walkJar = Get-ChildItem "walkthrough\target\authkit-walkthrough-*-all.jar" -ErrorAction SilentlyContinue | Select-Object -First 1
foreach ($jar in @($issuerJar, $apiJar, $rpJar)) {
    if (-not (Test-Path $jar) -or -not $walkJar) {
        Write-Error "Missing build output. Run: .\mvnw.cmd -B package -DskipTests"
    }
}

New-Item -ItemType Directory -Force -Path "target\demo-logs" | Out-Null

function Wait-For($url, $name) {
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 0 -ErrorAction Stop | Out-Null; return }
        catch { if ($_.Exception.Response) { return } }
        Start-Sleep -Seconds 1
    }
    throw "$name did not start; see target\demo-logs\"
}

$procs = @()
try {
    Write-Host "Starting the AuthKit issuer on http://localhost:9000 (demo profile)..."
    $procs += Start-Process java -ArgumentList "-jar", $issuerJar, "--spring.profiles.active=demo" -PassThru -NoNewWindow `
        -RedirectStandardOutput "target\demo-logs\issuer.log" -RedirectStandardError "target\demo-logs\issuer.err.log"
    Wait-For "http://localhost:9000/.well-known/openid-configuration" "The issuer"

    Write-Host "Starting the demo API (127.0.0.1:8082) and the demo web app (127.0.0.1:8081)..."
    $procs += Start-Process java -ArgumentList "-jar", $apiJar -PassThru -NoNewWindow `
        -RedirectStandardOutput "target\demo-logs\demo-api.log" -RedirectStandardError "target\demo-logs\demo-api.err.log"
    $procs += Start-Process java -ArgumentList "-jar", $rpJar -PassThru -NoNewWindow `
        -RedirectStandardOutput "target\demo-logs\demo-rp.log" -RedirectStandardError "target\demo-logs\demo-rp.err.log"
    Wait-For "http://127.0.0.1:8082/api/health" "The demo API"
    Wait-For "http://127.0.0.1:8081/" "The demo web app"

    java -jar $walkJar.FullName http://localhost:9000 http://127.0.0.1:8082

    Write-Host ""
    Write-Host "Everything is still running. Try it in a browser:"
    Write-Host "  Demo web app   http://127.0.0.1:8081   (alice / tangerine kite under the bridge)"
    Write-Host "  AuthKit admin  http://localhost:9000/admin   (ada / lantern harbor seven quiet owls,"
    Write-Host "                 then the code from: java -cp $($walkJar.FullName) io.ariovistas.authkit.walkthrough.DemoCode ada)"
    Read-Host "Press Enter to stop"
}
finally {
    foreach ($p in $procs) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
}
