<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-cryptography-aesgcm-envelope.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-cryptography-aesgcm-envelope'
)

$ErrorActionPreference = 'Stop'
$SkillId = '158'
$SkillSlug = 'sec-cryptography-aesgcm-envelope'
$RepoUrl = 'https://github.com/vbc-official/sec-cryptography-aesgcm-envelope.git'

$RequiredInputs = @(
    @{ Field = 'Sensitive Fields & Volume'; Detail = 'Data fields to encrypt, average payload size, and read/write throughput.' },
    @{ Field = 'KMS Provider'; Detail = 'AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault Transit.' },
    @{ Field = 'Query & Indexing Needs'; Detail = 'Whether exact-match lookup is needed (requiring a separate HMAC-SHA256 blind index).' },
    @{ Field = 'Rotation Policy'; Detail = 'Key rotation schedule and backward-compatibility requirements for older key versions.' }
)
$Checklist = @(
    'Envelope encryption module using AES-256-GCM + KMS key wrapping with AAD binding.',
    'Versioned ciphertext storage schema supporting zero-downtime key rotation.',
    'Separate HMAC-SHA256 blind-index helper (if exact-match queries are needed).',
    'Unit tests for round-trip encryption, AAD mismatch rejection, and tag-tamper detection.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Envelope Encryption with AES-256-GCM and KMS Key Wrapping'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
