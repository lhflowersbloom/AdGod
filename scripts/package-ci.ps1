$ErrorActionPreference = 'Stop'
$v = (Get-Content package.json -Raw | ConvertFrom-Json).version
$out = New-Item -ItemType Directory -Path 'artifacts'
foreach ($file in @("nsis/AdGod_${v}_x64-setup.exe", "msi/AdGod_${v}_x64_en-US.msi")) {
    $src = Get-Item -LiteralPath "src-tauri/target/release/bundle/$file"
    if ($src.Length -lt 1MB) { throw "Truncated package: $file" }
    Copy-Item -LiteralPath $src.FullName -Destination $out.FullName
}
Copy-Item extension/adgod-firefox.xpi $out.FullName
[IO.Compression.ZipFile]::CreateFromDirectory((Resolve-Path extension/dist).Path, "$out/AdGod_${v}_Chrome_Edge.zip")
foreach ($pkg in Get-ChildItem $out -File | Where-Object Extension -in '.zip','.xpi') {
    $root = if ($pkg.Extension -eq '.zip') { 'extension/dist' } else { 'extension/dist-firefox' }
    $z = [IO.Compression.ZipFile]::OpenRead($pkg.FullName)
    try {
        if (!$z.GetEntry('manifest.json') -or $z.Entries.Count -ne @(Get-ChildItem $root -File -Recurse).Count) { throw "Bad archive $pkg" }
        foreach ($entry in $z.Entries) {
            $stream = $entry.Open()
            try {
                if ((Get-FileHash -InputStream $stream).Hash -ne (Get-FileHash -LiteralPath "$root/$($entry.FullName)").Hash) { throw "Bad entry $entry" }
            } finally { $stream.Dispose() }
        }
    } finally { $z.Dispose() }
}
$sums = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object { "$((Get-FileHash $_).Hash.ToLowerInvariant())  $($_.Name)" }
if ($sums.Count -ne 4) { throw 'Expected four release files' }
$sums | Set-Content "$out/SHA256SUMS.txt" -Encoding ascii
$sums
