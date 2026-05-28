rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar at 0
}

rule Suspicious_PowerShell_Download
{
    meta:
        description = "Detects suspicious PowerShell download patterns"

    strings:
        $ps1 = "powershell" nocase
        $ps2 = "Invoke-WebRequest" nocase
        $ps3 = "DownloadFile" nocase
        $ps4 = "Net.WebClient" nocase
        $ps5 = "-enc" nocase
        $ps6 = "FromBase64String" nocase

    condition:
        $ps1 and (2 of ($ps2, $ps3, $ps4, $ps5, $ps6))
}

rule Suspicious_Batch_Commands
{
    meta:
        description = "Detects suspicious batch file patterns"

    strings:
        $reg_add = "reg add" nocase
        $reg_delete = "reg delete" nocase
        $taskkill = "taskkill /f" nocase
        $attrib_hide = "attrib +h +s" nocase
        $del_shadow = "vssadmin delete shadows" nocase

    condition:
        3 of them
}
