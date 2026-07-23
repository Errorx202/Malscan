/*
    Sample YARA Rule Set - Educational Malware Detection Toolkit
    ---------------------------------------------------------------
    These rules detect PATTERNS commonly associated with malicious
    behavior (ransomware notes, obfuscation, suspicious strings).
    They do NOT contain any malicious code themselves - they are
    purely text-matching signatures, same as real AV engines use.
*/

rule Suspicious_Ransom_Note_Strings
{
    meta:
        description = "Detects strings commonly found in ransomware ransom notes"
        severity = "high"
        category = "ransomware"

    strings:
        $s1 = "your files have been encrypted" nocase
        $s2 = "pay the ransom" nocase
        $s3 = "bitcoin" nocase
        $s4 = "decrypt your files" nocase
        $s5 = "all your data" nocase
        $s6 = ".onion" nocase

    condition:
        2 of them
}

rule Suspicious_PowerShell_Obfuscation
{
    meta:
        description = "Detects obfuscated / encoded PowerShell commands often used in fileless malware"
        severity = "high"
        category = "obfuscation"

    strings:
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
        $hidden = "-WindowStyle Hidden" nocase
        $frombase = "FromBase64String" nocase
        $downloadstring = "DownloadString" nocase
        $iex = "IEX(" nocase

    condition:
        3 of them
}

rule Suspicious_Network_CnC_Indicators
{
    meta:
        description = "Detects strings suggesting command-and-control communication"
        severity = "medium"
        category = "network"

    strings:
        $s1 = "http://" nocase
        $s2 = "https://" nocase
        $s3 = "User-Agent" nocase
        $s4 = "cmd.exe /c" nocase
        $s5 = "socket" nocase
        $s6 = "beacon" nocase

    condition:
        4 of them
}

rule Suspicious_Keylogger_Strings
{
    meta:
        description = "Detects API/string patterns associated with keylogging behavior"
        severity = "high"
        category = "spyware"

    strings:
        $api1 = "GetAsyncKeyState"
        $api2 = "SetWindowsHookEx"
        $api3 = "GetForegroundWindow"
        $log1 = "keylog" nocase
        $log2 = "keystroke" nocase

    condition:
        2 of them
}

rule Test_EICAR_Like_String
{
    meta:
        description = "Detects the standard EICAR antivirus test string (harmless, used for testing detection engines)"
        severity = "info"
        category = "test"

    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        $eicar
}
