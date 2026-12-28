$results = @()


$fw = Get-NetFirewallProfile
$fwFailed = ($fw | Where-Object { $_.Enabled -ne $true -or $_.DefaultInboundAction -ne 'Block' }).Count -gt 0
$fwEvidence = ($fw | ForEach-Object { "$($_.Name): Enabled=$($_.Enabled), Inbound=$($_.DefaultInboundAction)" }) -join " | "
$results += [PSCustomObject]@{
    "Risk description" = "Inbound traffic could expose unnecessary ports; mitigation: keep Domain/Private/Public firewall profiles enabled with DefaultInboundAction=Block"
    "Control type (CIS)" = "CIS 4.4"
    "Has the test failed (TRUE OR FALSE)" = if ($fwFailed) { "TRUE" } else { "FALSE" }
    "Risk Resolvment Direction" = "Reduce"
    "Evidence of the output" = $fwEvidence
}

$guest = Get-ADUser -Identity Guest -ErrorAction SilentlyContinue
$guestFailed = if ($guest) { $guest.Enabled } else { $true }
$guestEvidence = if ($guest) { "Guest Enabled=$($guest.Enabled)" } else { "Guest account not found or error" }
$results += [PSCustomObject]@{
    "Risk description" = "Anonymous access via Guest account; mitigation: disable Guest account and monitor privileged accounts"
    "Control type (CIS)" = "CIS 4.7"
    "Has the test failed (TRUE OR FALSE)" = if ($guestFailed) { "TRUE" } else { "FALSE" }
    "Risk Resolvment Direction" = "Reduce"
    "Evidence of the output" = $guestEvidence
}


$pw = Get-ADDefaultDomainPasswordPolicy
$pwFailed = ($pw.MinPasswordLength -lt 12 -or $pw.ComplexityEnabled -ne $true)
$pwEvidence = "MinLength=$($pw.MinPasswordLength), Complexity=$($pw.ComplexityEnabled), History=$($pw.PasswordHistoryCount), MaxAge=$($pw.MaxPasswordAge.Days)d"
$results += [PSCustomObject]@{
    "Risk description" = "Weak domain passwords susceptible to brute force; mitigation: enforce length >= 12, complexity, history, and rotation via GPO"
    "Control type (CIS)" = "CIS 5.2"
    "Has the test failed (TRUE OR FALSE)" = if ($pwFailed) { "TRUE" } else { "FALSE" }
    "Risk Resolvment Direction" = "Reduce"
    "Evidence of the output" = $pwEvidence
}


$wu = Get-Service -Name wuauserv
$wuFailed = ($wu.StartType -ne 'Automatic')
$wuEvidence = "wuauserv Status=$($wu.Status), StartType=$($wu.StartType)"
$results += [PSCustomObject]@{
    "Risk description" = "Missing security patches due to stopped/manual update service; mitigation: set wuauserv to Automatic"
    "Control type (CIS)" = "CIS 7.3"
    "Has the test failed (TRUE OR FALSE)" = if ($wuFailed) { "TRUE" } else { "FALSE" }
    "Risk Resolvment Direction" = "Reduce"
    "Evidence of the output" = $wuEvidence
}


$def = Get-MpComputerStatus -ErrorAction SilentlyContinue
$defFailed = if ($def) { -not ($def.AntivirusEnabled -and $def.RealTimeProtectionEnabled) } else { $true }
$defEvidence = if ($def) { "AntivirusEnabled=$($def.AntivirusEnabled), RealTimeProtectionEnabled=$($def.RealTimeProtectionEnabled)" } else { "Defender status unavailable" }
$results += [PSCustomObject]@{
    "Risk description" = "Malware execution risk; mitigation: keep Microsoft Defender antivirus and real-time protection active"
    "Control type (CIS)" = "CIS 10.1"
    "Has the test failed (TRUE OR FALSE)" = if ($defFailed) { "TRUE" } else { "FALSE" }
    "Risk Resolvment Direction" = "Reduce"
    "Evidence of the output" = $defEvidence
}


$outputPath = ".\hardening_risk_register.csv"
$results | Export-Csv -Path $outputPath -NoTypeInformation -Encoding UTF8
Write-Host "Risk register generated: $outputPath" -ForegroundColor Green