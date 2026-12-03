# Fetch the VWAD compose apps into data/raw/exploits/vwad/<product>/.
# The docker_image apps (DVWS, Security Shepherd) pull automatically on first run.
param()

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root "data/raw/exploits/vwad"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

$repos = [ordered]@{
    "nodegoat"       = "https://github.com/OWASP/NodeGoat.git"
    "dvws-node"      = "https://github.com/snoopysecurity/dvws-node.git"
    "faultshop"      = "https://github.com/jaiswalakshansh/faultshop.git"
    "railsgoat"      = "https://github.com/OWASP/railsgoat.git"
    "java-vulnlab"   = "https://github.com/CSPF-Founder/JavaVulnerableLab.git"
}

foreach ($name in $repos.Keys) {
    $target = Join-Path $dest $name
    if (Test-Path (Join-Path $target "docker-compose.yml")) {
        Write-Output "  [ok] $name already present"
        continue
    }
    Write-Output "  [clone] $name"
    git clone $repos[$name] $target
}

Write-Output "Done. VWAD compose apps in $dest"
