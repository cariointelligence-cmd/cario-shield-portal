# CARIO Shield Auto-Blocker v2 - Idempotent Exchange Online Transport Rule
# Client: CARIO Intelligence Oy (cariointel.com) | Tier: ADVANCED | Generated: 2026-12-28T15:35:51Z
# Safe to re-run repeatedly: updates existing rule if present, otherwise creates it.
# Prerequisite: Install-Module ExchangeOnlineManagement; Connect-ExchangeOnline

$RuleName = "CARIO-Shield-AutoBlock-cariointel.com"
$BlockedDomains = @()
if ($BlockedDomains.Count -eq 0) {
    Write-Host "CARIO Shield: 0 active impersonation domains to enforce right now."
    return
}
$Existing = Get-TransportRule -Identity $RuleName -ErrorAction SilentlyContinue
if ($null -ne $Existing) {
    Set-TransportRule -Identity $RuleName `
        -SenderDomainIs $BlockedDomains `
        -Quarantine $true `
        -SetHeaderName "X-CARIO-Shield-BEC-Alert" `
        -SetHeaderValue "AUTO_BLOCKED_IMPERSONATION" `
        -Comments "Updated by CARIO Shield Auto-Blocker v2"
    Write-Host "Updated existing transport rule $RuleName with $($BlockedDomains.Count) domain(s)."
} else {
    New-TransportRule -Name $RuleName `
        -SenderDomainIs $BlockedDomains `
        -Quarantine $true `
        -SetHeaderName "X-CARIO-Shield-BEC-Alert" `
        -SetHeaderValue "AUTO_BLOCKED_IMPERSONATION" `
        -Priority 0 `
        -Enabled $true `
        -Comments "Created by CARIO Shield Auto-Blocker v2"
    Write-Host "Created transport rule $RuleName with $($BlockedDomains.Count) domain(s)."
}
