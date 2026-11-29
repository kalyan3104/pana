param(
    [int]$Seconds = 0
)

$ErrorActionPreference = "Stop"
Write-Host "Building panad and pana-cli..."
cargo build -p pana-node -p pana-cli

$base = Join-Path $PWD ".pana-data\local-3node"
New-Item -ItemType Directory -Force -Path $base | Out-Null

$n1 = Start-Process -PassThru -FilePath "cargo" -ArgumentList "run -p pana-node -- run --network regtest --data-dir `"$base\n1`" --p2p-bind 127.0.0.1:29333 --rpc-bind 127.0.0.1:29332 --api-bind 127.0.0.1:29380"
Start-Sleep -Seconds 2
$n2 = Start-Process -PassThru -FilePath "cargo" -ArgumentList "run -p pana-node -- run --network regtest --data-dir `"$base\n2`" --p2p-bind 127.0.0.1:29433 --rpc-bind 127.0.0.1:29432 --api-bind 127.0.0.1:29480 --seed-peer 127.0.0.1:29333"
$n3 = Start-Process -PassThru -FilePath "cargo" -ArgumentList "run -p pana-node -- run --network regtest --data-dir `"$base\n3`" --p2p-bind 127.0.0.1:29533 --rpc-bind 127.0.0.1:29532 --api-bind 127.0.0.1:29580 --seed-peer 127.0.0.1:29333 --seed-peer 127.0.0.1:29433"

Write-Host "3-node local network started:"
Write-Host "  Node 1 API: http://127.0.0.1:29380"
Write-Host "  Node 2 API: http://127.0.0.1:29480"
Write-Host "  Node 3 API: http://127.0.0.1:29580"

if ($Seconds -gt 0) {
    Start-Sleep -Seconds $Seconds
    Stop-Process -Id $n1.Id, $n2.Id, $n3.Id -Force -ErrorAction SilentlyContinue
}

