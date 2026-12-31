rule Sorry_Worm_DiagScanner_NemesIIS
{
    meta:
        description = ".NET worm that spreads Sorry (.sorry1) via NemesIIS. File or memory"
        author = "Alexgpsec"
        date = "2026-12-30"
        sha256 = "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377"
    strings:
        $a1 = "DiagScanner" ascii wide
        $a2 = "DiagBootstrap" ascii
        $a3 = "RangeScopeSource" ascii
        $a4 = "PrivateVisited" ascii
        $b1 = "nemesis_url" wide
        $b2 = "wdi_host.sys" wide
        $b3 = "wdi_cache.tmp" wide
        $b4 = "DeviceHealth_marker_" wide
        $b5 = "Local\\Eebf4ce401ed5" wide
        $b6 = "nemes_external" wide
        $k1 = "EhWsZaLaw2jJhVA2OGdD1/qJEHRsG0mj2+0FBlr23iQ=" ascii wide
        $u1 = "/(X(A))/" wide
        $u2 = "%23Const%20" wide
        $u3 = "amd64_tsportalwebfeed_31bf3856ad364e35_10.0.17763.1_none_279f66ef4644a87a" wide
    condition:
        (2 of ($a*) and 2 of ($b*)) or (all of ($u*) and 1 of ($b*)) or ($k1 and 1 of ($b*))
}

rule Sorry_Encryptor_FileEncryptor20
{
    meta:
        description = "Sorry .NET encryptor, .sorry1 variant. File or memory"
        author = "Alexgpsec"
        date = "2026-12-30"
        sha256 = "20dc52cb416bc338441d1465c4bd79a8f32150b938fbfb859fda58d3b9154acd"
    strings:
        $n1 = "FileEncryptor20" ascii wide
        $n2 = "WindowsUpgrade" ascii
        $f1 = "AesGcmEncryptStreamChunked" ascii
        $f2 = "encryptedSessionPrivKey" ascii
        $f3 = "OverwriteAndDeleteOriginal" ascii
        $f4 = "NewMachineRsa" ascii
        $s1 = ".sorry1" wide
        $s2 = ".tmpab" wide
        $s3 = ".tmpac" wide
        $s4 = "Global\\WinPng" wide
        $s5 = "User-Agent: Firefox-" wide
        $s6 = "7584478F2ACF7AA64AFFAA5A6D486B83706F1602B2C2617A60287B1FB12E9A284B369A2AD0F4" ascii wide
        $r1 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9FDS8hGaEUcJo0TwuAnR" ascii wide
    condition:
        (3 of ($f*) and 2 of ($s*)) or ($r1 and 2 of ($s*)) or (1 of ($n*) and 3 of ($s*))
}

rule Sorry_MSBuild_Project_DeviceHealth
{
    meta:
        description = "project.xml or task.xml that launches the encryptor with MSBuild"
        author = "Alexgpsec"
        date = "2026-12-30"
    strings:
        $a = "WindowsUpgrade.Upgrade" ascii wide
        $b = "DeviceHealth_marker_" ascii wide
        $c = "CodeTaskFactory" ascii wide
        $d = "RijndaelManaged" ascii wide
        $e = "<Description>Device Health</Description>" ascii wide
        $g = "\\DeviceHealth_" ascii wide
        $h = "project.xml" ascii wide
        $i = "S-1-5-18" ascii wide
    condition:
        filesize < 100KB and (($a and $b and $c and $d) or ($e and $g and $h and $i))
}

rule Sorry_Encrypted_File
{
    meta:
        description = "Header of files encrypted by Sorry (2048-byte RSA session key blob and 256-byte file key blob)"
        author = "Alexgpsec"
        date = "2026-12-30"
    condition:
        uint8(0) == 0xFF and uint32be(1) == 0x800 and uint32be(2053) == 0x100 and
        uint32be(2313) >= 0x10 and uint32be(2313) <= 0x10010 and uint32(filesize - 4) == 0
}
