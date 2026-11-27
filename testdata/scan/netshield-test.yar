// Harmless test rule: matches only a made-up marker string.
rule NetShield_Yara_Test_Marker
{
    strings:
        $m = "NETSHIELD-YARA-TEST-MARKER"
    condition:
        $m
}
