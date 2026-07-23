/*
  ByteScope demonstration and generic defensive triage rules.
  These are intentionally conservative. Add trusted community or private rules
  to this folder after validating their licenses and quality.
*/

rule EICAR_Official_Test_File
{
    meta:
        description = "Detects the harmless official EICAR anti-malware test marker"
        author = "Faiz Ali"
        severity = "test"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule Suspicious_PowerShell_Encoded_Command
{
    meta:
        description = "Detects common encoded PowerShell command indicators"
        author = "Faiz Ali"
        severity = "medium"
    strings:
        $ps = /powershell(\.exe)?/ nocase
        $enc = /-(enc|encodedcommand)\s+/ nocase
    condition:
        all of them
}

rule Suspicious_Process_Injection_API_Cluster
{
    meta:
        description = "Detects a cluster of common process injection API names"
        author = "Faiz Ali"
        severity = "high"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        2 of them
}
