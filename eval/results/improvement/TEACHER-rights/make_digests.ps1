# Writes DIGESTS.md (digest index of the decision set). Reads only files in this directory.
# Execution policy may block .ps1 files; run as: & ([scriptblock]::Create((Get-Content make_digests.ps1 -Raw))) from this dir.
$d = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$files = @('PROPOSAL.md', 'inventory.json', 'checkpoint-labels.proposed.json', 'labels-v2/checkpoint-labels.proposed.json',
           'resplit.py', 'inventory.py', 'superseded/inventory.py.v2-generator.txt', 'probe_src_collisions.py',
           'out/mlx_rft_v2_no_teacher/MANIFEST.json')
$notes = @{
  'inventory.json' = 'preserved read-only (inventory v2); generator_sha256 = superseded/inventory.py.v2-generator.txt'
  'checkpoint-labels.proposed.json' = 'preserved read-only (sidecar v1, superseded by labels-v2/)'
  'labels-v2/checkpoint-labels.proposed.json' = 'sidecar v2 (proposed only); built from sidecar v1 digests + inventory.py build_labels()'
  'inventory.py' = 'inventory v3 generator; writes only to a fresh --out-dir (default evidence-v2/); NOT run'
  'superseded/inventory.py.v2-generator.txt' = 'exact bytes of the generator that produced inventory.json and sidecar v1'
  'resplit.py' = 'v4; equals out/mlx_rft_v2_no_teacher/MANIFEST.json script_sha256'
  'out/mlx_rft_v2_no_teacher/MANIFEST.json' = 'commit marker of the materialized version'
}
$lines = @('# DIGESTS: decision-set digest index (sha256)', '',
  'Computed after the final PROPOSAL.md edit of this revision. The files listed as preserved are read-only evidence; any regeneration goes to a fresh versioned directory (evidence-vN/) with its own index. This file cannot contain its own digest.', '',
  '| sha256 | file | note |', '|---|---|---|')
foreach ($f in $files) {
  $p = Join-Path $d $f
  $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
  $lines += "| ``$h`` | ``$f`` | $($notes[$f]) |"
}
$m = Get-Content (Join-Path $d 'out/mlx_rft_v2_no_teacher/MANIFEST.json') -Raw | ConvertFrom-Json
$lines += ''
$lines += "MANIFEST outputs_sha256: train.jsonl ``$($m.outputs_sha256.'train.jsonl')``, valid.jsonl ``$($m.outputs_sha256.'valid.jsonl')``."
$lines += "inventory.json generator_sha256: ``$((Get-Content (Join-Path $d 'inventory.json') -Raw | ConvertFrom-Json).generator_sha256)``."
[IO.File]::WriteAllLines((Join-Path $d 'DIGESTS.md'), $lines, (New-Object Text.UTF8Encoding $false))
