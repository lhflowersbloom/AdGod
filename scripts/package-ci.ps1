$ErrorActionPreference = 'Stop'
$v = (Get-Content package.json -Raw | ConvertFrom-Json).version
$out = New-Item -ItemType Directory -Path 'artifacts'
foreach ($file in @("nsis/AdGod_${v}_x64-setup.exe", "msi/AdGod_${v}_x64_en-US.msi")) {
    $src = Get-Item -LiteralPath "src-tauri/target/release/bundle/$file"
    if ($src.Length -lt 1MB) { throw "Truncated package: $file" }
    Copy-Item -LiteralPath $src.FullName -Destination $out.FullName
}
$sums = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object { "$((Get-FileHash $_).Hash.ToLowerInvariant())  $($_.Name)" }
if ($sums.Count -ne 2) { throw 'Expected two release files' }
$sums | Set-Content "$out/SHA256SUMS.txt" -Encoding ascii
$sums
