# Independent generator for the Hunan framing vectors using .NET AES-CBC.
$ErrorActionPreference = 'Stop'

function Convert-HexToBytes([string] $Hex) {
    for ($i = 0; $i -lt $Hex.Length; $i += 2) {
        [Convert]::ToByte($Hex.Substring($i, 2), 16)
    }
}

function Protect-Layer([byte[]] $Plain, [byte[]] $Key, [byte[]] $IV) {
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $encryptor = $aes.CreateEncryptor($Key, $IV)
        try {
            $IV + $encryptor.TransformFinalBlock($Plain, 0, $Plain.Length)
        } finally {
            $encryptor.Dispose()
        }
    } finally {
        $aes.Dispose()
    }
}

[byte[]] $key1 = Convert-HexToBytes '766224493b484e6d6e28602822237262'
[byte[]] $key2 = Convert-HexToBytes '574221583c4c7340507848247b72577e'
[byte[]] $iv = Convert-HexToBytes '287b4c77697c6e4d7447787b64694461'
$vectors = Join-Path (Split-Path -Parent $PSScriptRoot) 'tests/vectors'
foreach ($name in 'auth', 'keep_first', 'state') {
    $xml = [IO.File]::ReadAllBytes((Join-Path $vectors "$name.xml"))
    if ($xml -contains 0) { throw "Embedded NUL in $name.xml" }
    # Reserve one NUL terminator and align to a 16-byte boundary with zeroes.
    $padded = New-Object byte[] ([int] (16 * [Math]::Ceiling(($xml.Length + 1) / 16)))
    [Array]::Copy($xml, $padded, $xml.Length)
    [byte[]] $inner = Protect-Layer $padded $key1 $iv
    # The IV-prefixed inner ciphertext is already aligned.
    [byte[]] $outer = Protect-Layer $inner $key2 $iv
    $hex = [BitConverter]::ToString($outer).Replace('-', '').ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $vectors "$name.hex"), $hex, [Text.Encoding]::ASCII)
}
