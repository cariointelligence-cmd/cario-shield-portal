# =============================================================================
# CARIO Shield — Microsoft 365 Exchange Online Auto-Blocker Script
# Client: CARIO Intelligence Oy (cariointel.com)
# Generated: 2026-12-28T14:27:04Z
# Feed SHA-256: f1e40716c4efa9151a9750a8290d15de344b4a5868aeb810655fa7c73944619c
# =============================================================================
# Prerequisites: Install-Module ExchangeOnlineManagement; Connect-ExchangeOnline

$PrimaryDomain = "cariointel.com"
$BlockedDomains = @("resen.com", "vercel.eu", "vercel.net", "billing-google.com", "resend.net", "strip.com")
$ExecutiveNames = @("Aki Tähti")

# Rule 1: Quarantine / Block flagged lookalike & vendor-impersonation domains
if ($BlockedDomains.Count -gt 0) {
    $RuleName = "CARIO-Shield-AutoBlock-Lookalikes"
    if (Get-TransportRule -Identity $RuleName -ErrorAction SilentlyContinue) {
        Set-TransportRule -Identity $RuleName -SenderDomainIs $BlockedDomains -Quarantine $true -Priority 0
    } else {
        New-TransportRule -Name $RuleName `
            -FromScope NotInOrganization `
            -SenderDomainIs $BlockedDomains `
            -Quarantine $true `
            -Comments "Managed by CARIO Shield Auto-Blocker" `
            -Priority 0
    }
    Write-Host "CARIO Shield: Applied Auto-Blocker to $($BlockedDomains.Count) domain(s)."
} else {
    Write-Host "CARIO Shield: 0 blocked domains currently in feed; transport rule standby."
}

# Rule 2: External Executive-Name BEC Warning Banner (AUTO_ENFORCE_UNAUTH_SPOOF)
$BannerRule = "CARIO-Shield-External-Executive-BEC-Banner"
$BannerHtml = "<div style='background:#7f1d1d;color:#fff;padding:10px 14px;font-family:sans-serif;font-size:13px;border-radius:6px;margin-bottom:10px;'><strong>CARIO SHIELD VAROITUS:</strong> Ulkoinen lähettäjä käyttää johdon nimeä. Varmista kaikki maksu- ja tilinumeropyynnöt takaisinsoitolla (OOB) ennen toimia.</div>"
if (Get-TransportRule -Identity $BannerRule -ErrorAction SilentlyContinue) {
    Set-TransportRule -Identity $BannerRule -HeaderMatchesMessageHeader From -HeaderMatchesPatterns $ExecutiveNames -ApplyHtmlDisclaimerText $BannerHtml
} else {
    New-TransportRule -Name $BannerRule `
        -FromScope NotInOrganization `
        -HeaderMatchesMessageHeader From `
        -HeaderMatchesPatterns $ExecutiveNames `
        -ApplyHtmlDisclaimerLocation Prepend `
        -ApplyHtmlDisclaimerText $BannerHtml `
        -ApplyHtmlDisclaimerFallbackAction Wrap
}
Write-Host "CARIO Shield: External Executive BEC Banner active."
