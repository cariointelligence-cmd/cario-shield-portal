/* CARIO Shield v4 — Government-Grade BEC & Impersonation YARA Ruleset (CARIO Intelligence Oy) */

rule CARIO_Shield_BEC_Executive_Wire_Fraud_cariointel_com
{
    meta:
        author = "CARIO Shield Agent"
        description = "Detects multilingual BEC wire/IBAN-change lures impersonating CARIO Intelligence Oy executives"
        mitre_attack = "T1656, T1566.002, T1565"
        severity = "CRITICAL"
    strings:
        $exec_0 = "Aki Tähti" nocase
        $lure_en = "updated bank details" nocase
        $lure_fi = "uusi tilinumero" nocase
        $lure_pl = "nowy numer konta" nocase
        $lure_ro = "schimbare cont bancar" nocase
        $lure_bs = "novi broj" nocase
        $urg_1 = "urgent wire" nocase
        $urg_2 = "kiireellinen maksu" nocase
        $urg_3 = "pilny przelew" nocase
        $iban_re = /[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}/
    condition:
        any of ($exec_*) and (any of ($lure_*) or any of ($urg_*)) and $iban_re
}

rule CARIO_Shield_Active_Lookalike_IOC_cariointel_com
{
    meta:
        author = "CARIO Shield Agent"
        description = "Matches active CARIO Shield Auto-Blocker v2 lookalike domains targeting cariointel.com"
        mitre_attack = "T1583.001, T1566.002"
        severity = "HIGH"
    strings:
        $dom_0 = "billing-cariointel.com" nocase
    condition:
        any of ($dom_*)
}
