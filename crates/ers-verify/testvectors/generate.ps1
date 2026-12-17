#Requires -Version 7
<#
Regenerate ers-verify test vectors with pwsh crates/ers-verify/testvectors/generate.ps1.
Compute the tree independently using .NET SHA-256 (SHA-384, SHA-512, SHA3-256, SHA3-384 and
SHA3-512 for the vectors of these algorithms). Group nodes in pairs with a
final triple for odd counts. Sort each group in ascending binary order before
hashing the concatenation (RFC 4998, Section 4.2). Keep the original UTF-8 test
inputs unchanged so existing hashes remain reproducible. Indices start at zero.

Each UTF-8 file contains one vector as key: value lines. Lines starting with # are comments.
  alg:    hash algorithm name (sha256, sha384, sha512, sha3-256, sha3-384, sha3-512)
  doc:    document hash (hex)
  root:   expected root (hex)
  list:   space-separated hashes (hex) in one reduced hash tree list.
          Line order determines list order. A bare list: represents an empty list.
  expect: ok or the expected VerifyError variant. UnknownAlgorithm indicates name lookup failure.
  detail: optional space-separated key=value error fields in declaration order.
  carried: optional; "yes" if the first list holds only the document hash and is carried forward
          unchanged on success (README, section *RFC 4998 hash tree and CC-20*); absent means it is not.

Evidence Records in records/ use doc, expect and detail as above and add these fields:
  record: complete encoding on one line (hex, possibly empty)
  alg:    tree hash algorithm on success
  root:   reconstructed root on success (hex)
  levels: number of reduced hash tree lists on success
  absent: optional space-separated archive time-stamp fields that must be absent
          on success (digestAlgorithm, reducedHashtree).
  carried: as above.

Assemble the records from TLVs independently of Bouncy Castle and of any record-creating code.
The unsigned .NET tokens are for structure and encoding tests only. Signatures that .NET
cannot make (RSASSA-PSS outside SHA-256/384/512 with the salt of the hash, SHA-224) come from
the pinned OpenSSL 3.5.10 (ERS_OPENSSL; section "Pinned OpenSSL" below and README).

tsp/ holds a test PKI (root CA, TSA CA, TSA), CRLs and signed RFC 3161 tokens as .der
files, plus tsp/PROVENANCE.txt; see the section "Test PKI and signed RFC 3161 tokens".
tsp/vectors/ holds the executable vectors, one per rule case of the trust model (README,
section *Rule labels*); their format is documented at the section "Executable vectors".
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# CryptographicOperations.HashData(HashAlgorithmName, byte[]) needs .NET 9 (PowerShell 7.5 or
# later); SHA-3 also needs the platform's support (OpenSSL 1.1.1 or later on Linux).
if ([Environment]::Version.Major -lt 9) {
    throw "generate.ps1 needs .NET 9 or later (PowerShell 7.5 or later); this is .NET $([Environment]::Version)."
}
foreach ($sha3 in @([Security.Cryptography.SHA3_256], [Security.Cryptography.SHA3_384], [Security.Cryptography.SHA3_512])) {
    if (-not $sha3::IsSupported) { throw "generate.ps1 needs $($sha3.Name), which this platform does not support." }
}

# Pinned OpenSSL for the signatures that .NET cannot make: RSASSA-PSS with SHA-1 or SHA-224,
# with another salt length or another MGF1 hash, and PKCS #1 v1.5 with SHA-224; deterministic
# ECDSA (RFC 6979). It is built from the release tarball openssl-3.5.10.tar.gz, whose SHA-256
# is $OPENSSL_SOURCE_SHA256 and whose signature verifies under the OpenSSL release key
# B146 647E 45A7 B339 47AB 226B 2A2C 87D1 6169 2D40 (README, section *Reproducing the test
# vectors*). ERS_OPENSSL names the binary (default: openssl on the PATH). The
# run checks the version and the RFC 6979 self-test below before anything is generated.
$OPENSSL_VERSION = 'OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)'
$OPENSSL_SOURCE_SHA256 = '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03'
$openssl = if ($env:ERS_OPENSSL) { $env:ERS_OPENSSL } else { 'openssl' }

# Run OpenSSL in a new temporary directory holding the files of -Inputs (name -> bytes), which
# the arguments name relative to it. Return the bytes of -Output, or with -Check whether the
# command succeeded. The directory is removed afterwards.
function Invoke-OpenSsl([string[]]$Arguments, [hashtable]$Inputs = @{}, [string]$Output, [switch]$Check) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('ers-openssl-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory $dir
    Push-Location $dir
    try {
        foreach ($name in $Inputs.Keys) { [IO.File]::WriteAllBytes((Join-Path $dir $name), [byte[]]$Inputs[$name]) }
        $out = & $openssl @Arguments 2>&1
        if ($Check) { return $LASTEXITCODE -eq 0 }
        if ($LASTEXITCODE -ne 0) { throw "openssl $($Arguments -join ' ') failed: $out" }
        if ($Output) { Write-Output -NoEnumerate ([IO.File]::ReadAllBytes((Join-Path $dir $Output))) }
    } finally {
        Pop-Location
        Remove-Item -Recurse -Force $dir
    }
}

$opensslVersion = (& $openssl version 2>&1) -join ' '
if ($opensslVersion -ne $OPENSSL_VERSION) {
    throw "generate.ps1 needs $OPENSSL_VERSION (set ERS_OPENSSL); found: $opensslVersion"
}

# RFC 6979 self-test: ECDSA with nonce-type:1 (the deterministic nonce of RFC 6979) must give
# exactly (r, s) of Appendix A.2.5 (P-256) and A.2.6 (P-384) for "sample" and "test" under SHA-1
# to SHA-512. Negative control: without nonce-type:1 (random nonce) the first signature differs.
$RFC6979_KEYS = @{
    # ECPrivateKey (RFC 5915) with the private key x and the namedCurve.
    'P-256' = '30310201010420C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721a00a06082a8648ce3d030107'
    'P-384' = '303e02010104306B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5a00706052b81040022'
}
$RFC6979_SIGNATURES = @(
    @('P-256', 'SHA1', 'sample', '61340C88C3AAEBEB4F6D667F672CA9759A6CCAA9FA8811313039EE4A35471D32', '6D7F147DAC089441BB2E2FE8F7A3FA264B9C475098FDCF6E00D7C996E1B8B7EB'),
    @('P-256', 'SHA224', 'sample', '53B2FFF5D1752B2C689DF257C04C40A587FABABB3F6FC2702F1343AF7CA9AA3F', 'B9AFB64FDC03DC1A131C7D2386D11E349F070AA432A4ACC918BEA988BF75C74C'),
    @('P-256', 'SHA256', 'sample', 'EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716', 'F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8'),
    @('P-256', 'SHA384', 'sample', '0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719', '4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954'),
    @('P-256', 'SHA512', 'sample', '8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00', '2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE'),
    @('P-256', 'SHA1', 'test', '0CBCC86FD6ABD1D99E703E1EC50069EE5C0B4BA4B9AC60E409E8EC5910D81A89', '01B9D7B73DFAA60D5651EC4591A0136F87653E0FD780C3B1BC872FFDEAE479B1'),
    @('P-256', 'SHA224', 'test', 'C37EDB6F0AE79D47C3C27E962FA269BB4F441770357E114EE511F662EC34A692', 'C820053A05791E521FCAAD6042D40AEA1D6B1A540138558F47D0719800E18F2D'),
    @('P-256', 'SHA256', 'test', 'F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367', '019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083'),
    @('P-256', 'SHA384', 'test', '83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6', '8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C'),
    @('P-256', 'SHA512', 'test', '461D93F31B6540894788FD206C07CFA0CC35F46FA3C91816FFF1040AD1581A04', '39AF9F15DE0DB8D97E72719C74820D304CE5226E32DEDAE67519E840D1194E55'),
    @('P-384', 'SHA1', 'sample', 'EC748D839243D6FBEF4FC5C4859A7DFFD7F3ABDDF72014540C16D73309834FA37B9BA002899F6FDA3A4A9386790D4EB2', 'A3BCFA947BEEF4732BF247AC17F71676CB31A847B9FF0CBC9C9ED4C1A5B3FACF26F49CA031D4857570CCB5CA4424A443'),
    @('P-384', 'SHA224', 'sample', '42356E76B55A6D9B4631C865445DBE54E056D3B3431766D0509244793C3F9366450F76EE3DE43F5A125333A6BE060122', '9DA0C81787064021E78DF658F2FBB0B042BF304665DB721F077A4298B095E4834C082C03D83028EFBF93A3C23940CA8D'),
    @('P-384', 'SHA256', 'sample', '21B13D1E013C7FA1392D03C5F99AF8B30C570C6F98D4EA8E354B63A21D3DAA33BDE1E888E63355D92FA2B3C36D8FB2CD', 'F3AA443FB107745BF4BD77CB3891674632068A10CA67E3D45DB2266FA7D1FEEBEFDC63ECCD1AC42EC0CB8668A4FA0AB0'),
    @('P-384', 'SHA384', 'sample', '94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46', '99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8'),
    @('P-384', 'SHA512', 'sample', 'ED0959D5880AB2D869AE7F6C2915C6D60F96507F9CB3E047C0046861DA4A799CFE30F35CC900056D7C99CD7882433709', '512C8CCEEE3890A84058CE1E22DBC2198F42323CE8ACA9135329F03C068E5112DC7CC3EF3446DEFCEB01A45C2667FDD5'),
    @('P-384', 'SHA1', 'test', '4BC35D3A50EF4E30576F58CD96CE6BF638025EE624004A1F7789A8B8E43D0678ACD9D29876DAF46638645F7F404B11C7', 'D5A6326C494ED3FF614703878961C0FDE7B2C278F9A65FD8C4B7186201A2991695BA1C84541327E966FA7B50F7382282'),
    @('P-384', 'SHA224', 'test', 'E8C9D0B6EA72A0E7837FEA1D14A1A9557F29FAA45D3E7EE888FC5BF954B5E62464A9A817C47FF78B8C11066B24080E72', '07041D4A7A0379AC7232FF72E6F77B6DDB8F09B16CCE0EC3286B2BD43FA8C6141C53EA5ABEF0D8231077A04540A96B66'),
    @('P-384', 'SHA256', 'test', '6D6DEFAC9AB64DABAFE36C6BF510352A4CC27001263638E5B16D9BB51D451559F918EEDAF2293BE5B475CC8F0188636B', '2D46F3BECBCC523D5F1A1256BF0C9B024D879BA9E838144C8BA6BAEB4B53B47D51AB373F9845C0514EEFB14024787265'),
    @('P-384', 'SHA384', 'test', '8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB', 'DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5'),
    @('P-384', 'SHA512', 'test', 'A0D5D090C9980FAF3C2CE57B7AE951D31977DD11C775D314AF55F76C676447D06FB6495CD21B4B6E340FC236584FB277', '976984E59B4C77B0E8E4460DCA3D9F20E07B9BB1F63BEEFAF576F6B2E8B224634A2092CD3792E0159AD9CEE37659C736')
)
function Get-EcdsaSignature([string]$Curve, [string]$Hash, [string]$Message, [switch]$Deterministic) {
    $arguments = @('pkeyutl', '-sign', '-keyform', 'DER', '-inkey', 'key.der', '-rawin', '-digest', $Hash.ToLowerInvariant(),
        '-in', 'message', '-out', 'signature')
    if ($Deterministic) { $arguments += @('-pkeyopt', 'nonce-type:1') }
    $der = Invoke-OpenSsl $arguments -Output 'signature' -Inputs @{
        'key.der' = [Convert]::FromHexString($RFC6979_KEYS[$Curve]); 'message' = [Text.Encoding]::ASCII.GetBytes($Message) }
    # Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
    $value = [System.Formats.Asn1.AsnReader]::new($der, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
    $r = $value.ReadInteger(); $s = $value.ReadInteger(); $value.ThrowIfNotEmpty()
    @($r, $s)
}
foreach ($case in $RFC6979_SIGNATURES) {
    $curve, $hash, $message, $r, $s = $case
    $got = Get-EcdsaSignature $curve $hash $message -Deterministic
    $want = @([Numerics.BigInteger]::Parse("0$r", 'AllowHexSpecifier'), [Numerics.BigInteger]::Parse("0$s", 'AllowHexSpecifier'))
    if ($got[0] -ne $want[0] -or $got[1] -ne $want[1]) { throw "RFC 6979 self-test failed: $curve $hash '$message'" }
}
$curve, $hash, $message, $r, $s = $RFC6979_SIGNATURES[0]
$random = Get-EcdsaSignature $curve $hash $message
if ($random[0] -eq [Numerics.BigInteger]::Parse("0$r", 'AllowHexSpecifier')) {
    throw 'RFC 6979 negative control failed: a random nonce gave the deterministic signature'
}

# -Alg is a .NET hash algorithm name (SHA1, SHA256, SHA384, SHA512, SHA3-256, SHA3-384, SHA3-512).
function Get-HashHex([byte[]]$Bytes, [string]$Alg = 'SHA256') {
    $name = [Security.Cryptography.HashAlgorithmName]::new($Alg)
    [Convert]::ToHexString([Security.Cryptography.CryptographicOperations]::HashData($name, $Bytes)).ToLowerInvariant()
}

function Get-TextHash([string]$Text, [string]$Alg = 'SHA256') {
    Get-HashHex ([Text.Encoding]::UTF8.GetBytes($Text)) $Alg
}

function Get-SortedHash([string[]]$Values, [string]$Alg = 'SHA256') {
    # Ordinal sorting of equal-length lowercase hex strings matches binary ordering.
    $sorted = [string[]]$Values.Clone()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    Get-HashHex ([Convert]::FromHexString(($sorted -join ''))) $Alg
}

function Get-Groups([int]$Count) {
    $i = 0
    while ($i -lt $Count) {
        $rest = $Count - $i
        $size = if ($rest -eq 3) { 3 } else { [Math]::Min(2, $rest) }
        [pscustomobject]@{ Start = $i; Size = $size }
        $i += $size
    }
}

# These literal input bytes are part of the original vectors. Translating them
# would change every derived digest and the encoded Evidence Records.
function New-Tree([int]$Count, [string]$Alg = 'SHA256') {
    $leaves = [string[]](0..($Count - 1) | ForEach-Object { Get-TextHash "dokument-$_" $Alg })
    $levels = [System.Collections.Generic.List[string[]]]::new()
    $current = $leaves
    while ($current.Length -gt 1) {
        $next = [System.Collections.Generic.List[string]]::new()
        foreach ($g in (Get-Groups $current.Length)) {
            $next.Add((Get-SortedHash $current[$g.Start..($g.Start + $g.Size - 1)] $Alg))
        }
        $levels.Add($current)
        $current = $next.ToArray()
    }
    @{ Leaves = $leaves; Levels = $levels; Root = $current[0] }
}

function Get-ReducedTree($Tree, [int]$Index) {
    $lists = [System.Collections.Generic.List[string[]]]::new()
    $idx = $Index
    for ($depth = 0; $depth -lt $Tree.Levels.Count; $depth++) {
        $level = $Tree.Levels[$depth]
        $parent = 0
        foreach ($g in (Get-Groups $level.Length)) {
            if ($idx -lt $g.Start + $g.Size) {
                $values = [System.Collections.Generic.List[string]]::new()
                for ($j = $g.Start; $j -lt $g.Start + $g.Size; $j++) {
                    if ($depth -eq 0 -or $j -ne $idx) { $values.Add($level[$j]) }
                }
                $lists.Add($values.ToArray())
                break
            }
            $parent++
        }
        $idx = $parent
    }
    Write-Output -NoEnumerate $lists
}

function Copy-Lists($Lists) {
    $copy = [System.Collections.Generic.List[string[]]]::new()
    foreach ($l in $Lists) { $copy.Add([string[]]$l.Clone()) }
    Write-Output -NoEnumerate $copy
}

function Switch-FirstBit([string]$Hex) {
    $bytes = [Convert]::FromHexString($Hex)
    $bytes[0] = $bytes[0] -bxor 1
    [Convert]::ToHexString($bytes).ToLowerInvariant()
}

function Write-Vector {
    param(
        [string]$Name,
        [string[]]$Comment,
        [string]$Alg = 'sha256',
        [string]$Doc,
        [string]$Root,
        $Lists,
        [string]$Expect,
        [string]$Detail,
        [switch]$Carried
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $Comment) { $lines.Add("# $c") }
    $lines.Add("alg: $Alg")
    $lines.Add("doc: $Doc")
    $lines.Add("root: $Root")
    foreach ($l in $Lists) { $lines.Add(("list: " + ($l -join ' ')).TrimEnd()) }
    $lines.Add("expect: $Expect")
    if ($Detail) { $lines.Add("detail: $Detail") }
    # The first list holds only the document hash and is carried forward unchanged.
    if ($Carried) { $lines.Add('carried: yes') }
    $path = Join-Path $PSScriptRoot "$Name.txt"
    [IO.File]::WriteAllText($path, (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
}

$none = [System.Collections.Generic.List[string[]]]::new()
$t1 = New-Tree 1
$t2 = New-Tree 2
$t3 = New-Tree 3
$t5 = New-Tree 5
$t7 = New-Tree 7
$t1000 = New-Tree 1000

# Valid vectors

Write-Vector -Name 'ok-1-document' -Expect 'ok' `
    -Comment 'Single document with the document hash as root and an empty reduced hash tree.' `
    -Doc $t1.Leaves[0] -Root $t1.Root -Lists $none

Write-Vector -Name 'ok-2-documents' -Expect 'ok' `
    -Comment 'Proof for document 1 of 2.' `
    -Doc $t2.Leaves[1] -Root $t2.Root -Lists (Get-ReducedTree $t2 1)

Write-Vector -Name 'ok-3-documents-triple' -Expect 'ok' `
    -Comment 'Proof for document 1 in a triple of 3 documents.' `
    -Doc $t3.Leaves[1] -Root $t3.Root -Lists (Get-ReducedTree $t3 1)

Write-Vector -Name 'ok-5-documents-pair' -Expect 'ok' `
    -Comment 'Proof for document 0 in the pair of a 5-document tree.' `
    -Doc $t5.Leaves[0] -Root $t5.Root -Lists (Get-ReducedTree $t5 0)

Write-Vector -Name 'ok-5-documents-triple' -Expect 'ok' `
    -Comment 'Proof for document 4 in the triple of a 5-document tree.' `
    -Doc $t5.Leaves[4] -Root $t5.Root -Lists (Get-ReducedTree $t5 4)

Write-Vector -Name 'ok-1000-documents' -Expect 'ok' `
    -Comment 'Proof for document 500 of 1000.' `
    -Doc $t1000.Leaves[500] -Root $t1000.Root -Lists (Get-ReducedTree $t1000 500)

$reversed = Copy-Lists (Get-ReducedTree $t7 5)
foreach ($l in $reversed) { [Array]::Reverse($l) }
Write-Vector -Name 'ok-reversed-order' -Expect 'ok' `
    -Comment 'Proof for document 5 of 7 with each list reversed.',
             'The verifier sorts the values independently of their stored order.' `
    -Doc $t7.Leaves[5] -Root $t7.Root -Lists $reversed

$sorted = Copy-Lists (Get-ReducedTree $t7 5)
foreach ($l in $sorted) { [Array]::Sort($l, [StringComparer]::Ordinal) }
Write-Vector -Name 'ok-sorted-order' -Expect 'ok' `
    -Comment 'Proof for document 5 of 7 with each list sorted in ascending order.' `
    -Doc $t7.Leaves[5] -Root $t7.Root -Lists $sorted

# Invalid vectors

Write-Vector -Name 'err-unrelated-document-hash' -Expect 'DocumentHashNotFound' `
    -Comment 'Valid proof for document 0 of 5 checked against an unrelated document.' `
    -Doc (Get-TextHash 'nicht im baum') -Root $t5.Root -Lists (Get-ReducedTree $t5 0)

$p5 = Get-ReducedTree $t5 0
Write-Vector -Name 'err-document-hash-only-in-higher-list' -Expect 'DocumentHashNotFound' `
    -Comment 'Use an internal node from the second list as the document hash.',
             'The document hash must occur in the first list.' `
    -Doc $p5[1][0] -Root $t5.Root -Lists $p5

$bitflip = Copy-Lists (Get-ReducedTree $t1000 500)
$bitflip[3][0] = Switch-FirstBit $bitflip[3][0]
Write-Vector -Name 'err-modified-sibling' -Expect 'RootMismatch' `
    -Comment 'Document 500 of 1000 with a flipped bit in a sibling hash in the fourth list.' `
    -Doc $t1000.Leaves[500] -Root $t1000.Root -Lists $bitflip

Write-Vector -Name 'err-wrong-root' -Expect 'RootMismatch' `
    -Comment 'Valid proof for document 4 of 5 with one bit flipped in the root.' `
    -Doc $t5.Leaves[4] -Root (Switch-FirstBit $t5.Root) -Lists (Get-ReducedTree $t5 4)

Write-Vector -Name 'err-1-document-wrong-root' -Expect 'RootMismatch' `
    -Comment 'Empty reduced hash tree with a root different from the document hash.' `
    -Doc $t2.Leaves[0] -Root $t2.Leaves[1] -Lists $none

$missing = Copy-Lists (Get-ReducedTree $t1000 500)
$missing.RemoveAt(2)
Write-Vector -Name 'err-missing-list' -Expect 'RootMismatch' `
    -Comment 'Document 500 of 1000 with the third list missing.' `
    -Doc $t1000.Leaves[500] -Root $t1000.Root -Lists $missing

$empty = Copy-Lists (Get-ReducedTree $t1000 500)
$empty.Insert(2, [string[]]@())
Write-Vector -Name 'err-empty-list' -Expect 'EmptyList' -Detail 'list=2' `
    -Comment 'Document 500 of 1000 with an empty list inserted in the third position.' `
    -Doc $t1000.Leaves[500] -Root $t1000.Root -Lists $empty

Write-Vector -Name 'err-document-hash-too-short' -Expect 'DocumentHashLength' `
    -Detail 'expected=32 actual=31' `
    -Comment 'Document hash of 31 bytes instead of 32.' `
    -Doc $t5.Leaves[0].Substring(0, 62) -Root $t5.Root -Lists (Get-ReducedTree $t5 0)

Write-Vector -Name 'err-root-too-long' -Expect 'RootLength' -Detail 'expected=32 actual=33' `
    -Comment 'Root of 33 bytes instead of 32.' `
    -Doc $t5.Leaves[0] -Root ($t5.Root + '00') -Lists (Get-ReducedTree $t5 0)

$badlen = Copy-Lists (Get-ReducedTree $t5 0)
$badlen[1][0] = $badlen[1][0].Substring(0, 62)
Write-Vector -Name 'err-wrong-sibling-length' -Expect 'HashValueLength' `
    -Detail 'list=1 index=0 expected=32 actual=31' `
    -Comment 'Sibling hash of 31 bytes instead of 32 in the second list.' `
    -Doc $t5.Leaves[0] -Root $t5.Root -Lists $badlen

Write-Vector -Name 'err-unknown-algorithm' -Expect 'UnknownAlgorithm' -Alg 'md5' `
    -Comment 'Valid proof with an unsupported hash algorithm name.' `
    -Doc $t2.Leaves[1] -Root $t2.Root -Lists (Get-ReducedTree $t2 1)

# The other hash tree algorithms of TR-ESOR-ERS 1.3, Table 22: vector name, .NET name.
$TREE_ALGS = [ordered]@{
    'sha384' = 'SHA384'; 'sha512' = 'SHA512'; 'sha3-256' = 'SHA3-256'; 'sha3-384' = 'SHA3-384'; 'sha3-512' = 'SHA3-512'
}
$trees5 = @{}
foreach ($alg in $TREE_ALGS.Keys) {
    $trees5[$alg] = New-Tree 5 $TREE_ALGS[$alg]
    Write-Vector -Name "ok-5-documents-$alg" -Expect 'ok' -Alg $alg `
        -Comment "Proof for document 4 in the triple of a 5-document tree, hashed with $($TREE_ALGS[$alg])." `
        -Doc $trees5[$alg].Leaves[4] -Root $trees5[$alg].Root -Lists (Get-ReducedTree $trees5[$alg] 4)
}
Write-Vector -Name 'err-wrong-root-sha3-512' -Expect 'RootMismatch' -Alg 'sha3-512' `
    -Comment 'As ok-5-documents-sha3-512 with one bit flipped in the root.' `
    -Doc $trees5['sha3-512'].Leaves[4] -Root (Switch-FirstBit $trees5['sha3-512'].Root) -Lists (Get-ReducedTree $trees5['sha3-512'] 4)

# CC-20 (README, section *RFC 4998 hash tree and CC-20*): if the first list contains exactly one
# value equal to the document hash, the verifier carries that value forward unchanged (RFC 6283,
# Section 3.1.1); every subsequent list is hashed as before. This is the shape that Bouncy Castle
# Java's ERSArchiveTimeStampGenerator writes.
# Document 0 of a five-document tree: [h0], [h1], [triple]; the carried root is the tree's root.
function Get-CarriedLists($Tree) {
    $lists = [System.Collections.Generic.List[string[]]]::new()
    $lists.Add([string[]]@($Tree.Leaves[0]))
    $lists.Add([string[]]@($Tree.Leaves[1]))
    $lists.Add([string[]]@($Tree.Levels[1][1]))
    Write-Output -NoEnumerate $lists
}
# The root of the same lists if the single value were hashed (RFC 4998, Section 4.3, read literally).
function Get-HashedFirstRoot($Tree, [string]$Alg = 'SHA256') {
    $first = Get-HashHex ([Convert]::FromHexString($Tree.Leaves[0])) $Alg
    $pair = Get-SortedHash @($first, $Tree.Leaves[1]) $Alg
    Get-SortedHash @($pair, $Tree.Levels[1][1]) $Alg
}
# One argument per list, each an array of hex values.
function New-Lists {
    $lists = [System.Collections.Generic.List[string[]]]::new()
    foreach ($v in $args) { $lists.Add([string[]]$v) }
    Write-Output -NoEnumerate $lists
}
$carried5 = Get-CarriedLists $t5
$h0 = $t5.Leaves[0]

Write-Vector -Name 'ok-first-list-single-value' -Expect 'ok' -Carried `
    -Comment 'Document 0 of 5 with the lists [h0], [h1], [triple]: the first list holds only the document',
             'hash, which is carried forward unchanged, so the root is that of the five-document tree.' `
    -Doc $h0 -Root $t5.Root -Lists $carried5

Write-Vector -Name 'ok-first-list-single-value-2-documents' -Expect 'ok' -Carried `
    -Comment 'Document 1 of 2 with the lists [h1], [h0]: the carried root equals the root of the pair.' `
    -Doc $t2.Leaves[1] -Root $t2.Root -Lists (New-Lists @($t2.Leaves[1]) @($t2.Leaves[0]))

Write-Vector -Name 'err-first-list-single-value-hashed-root' -Expect 'RootMismatch' `
    -Comment 'As ok-first-list-single-value, but the root hashes the single value first (RFC 4998,',
             'Section 4.3, read literally). The verifier computes only the carried root.' `
    -Doc $h0 -Root (Get-HashedFirstRoot $t5) -Lists $carried5

Write-Vector -Name 'ok-first-list-only-document' -Expect 'ok' -Carried `
    -Comment 'A single list holding only the document hash: carried forward, the root is the document hash.' `
    -Doc $h0 -Root $h0 -Lists (New-Lists @($h0))

Write-Vector -Name 'err-first-list-only-document-hashed-root' -Expect 'RootMismatch' `
    -Comment 'A single list holding only the document hash with the root H(h): no alternative computation.' `
    -Doc $h0 -Root (Get-HashHex ([Convert]::FromHexString($h0))) -Lists (New-Lists @($h0))

Write-Vector -Name 'err-first-list-single-value-not-document' -Expect 'DocumentHashNotFound' `
    -Comment 'Document 0 of 5 with a first list holding only h1: the single value is not the document hash.' `
    -Doc $h0 -Root $t5.Root -Lists (New-Lists @($t5.Leaves[1]) @($h0) @($t5.Levels[1][1]))

Write-Vector -Name 'ok-first-list-document-twice' -Expect 'ok' `
    -Comment 'A first list holding the document hash twice has two values and is hashed: root H(h || h).' `
    -Doc $h0 -Root (Get-SortedHash @($h0, $h0)) -Lists (New-Lists @($h0, $h0))

Write-Vector -Name 'ok-first-list-single-value-repeated' -Expect 'ok' -Carried `
    -Comment 'The lists [h], [h]: the first is carried forward, the second then holds h twice: root H(h || h).' `
    -Doc $h0 -Root (Get-SortedHash @($h0, $h0)) -Lists (New-Lists @($h0) @($h0))

$emptyFollowUp = Copy-Lists $carried5
$emptyFollowUp[1] = [string[]]@()
Write-Vector -Name 'err-first-list-single-value-empty-follow-up' -Expect 'EmptyList' -Detail 'list=1' `
    -Comment 'As ok-first-list-single-value with an empty second list.' `
    -Doc $h0 -Root $t5.Root -Lists $emptyFollowUp

$shortFollowUp = Copy-Lists $carried5
$shortFollowUp[1][0] = $shortFollowUp[1][0].Substring(0, 62)
Write-Vector -Name 'err-first-list-single-value-short-follow-up' -Expect 'HashValueLength' `
    -Detail 'list=1 index=0 expected=32 actual=31' `
    -Comment 'As ok-first-list-single-value with a value of 31 bytes instead of 32 in the second list.' `
    -Doc $h0 -Root $t5.Root -Lists $shortFollowUp

$carried512 = Get-CarriedLists $trees5['sha512']
Write-Vector -Name 'ok-first-list-single-value-sha512' -Expect 'ok' -Alg 'sha512' -Carried `
    -Comment 'As ok-first-list-single-value with the five-document tree hashed with SHA512.' `
    -Doc $trees5['sha512'].Leaves[0] -Root $trees5['sha512'].Root -Lists $carried512

Write-Vector -Name 'err-first-list-single-value-hashed-root-sha512' -Expect 'RootMismatch' -Alg 'sha512' `
    -Comment 'As err-first-list-single-value-hashed-root with the five-document tree hashed with SHA512.' `
    -Doc $trees5['sha512'].Leaves[0] -Root (Get-HashedFirstRoot $trees5['sha512'] 'SHA512') -Lists $carried512

Get-ChildItem $PSScriptRoot -Filter *.txt | Sort-Object Name | ForEach-Object { $_.Name }

# Evidence Records (records/)

Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$recordDir = Join-Path $PSScriptRoot 'records'
New-Item -ItemType Directory -Force $recordDir | Out-Null

$OID_SHA256 = '0609608648016503040201'          # 2.16.840.1.101.3.4.2.1
$OID_SHA384 = '0609608648016503040202'          # 2.16.840.1.101.3.4.2.2
$OID_SIGNED_DATA = '06092a864886f70d010702'     # 1.2.840.113549.1.7.2
$OID_DATA = '06092a864886f70d010701'            # 1.2.840.113549.1.7.1
$VERSION_1 = '020101'

function Get-DerLength([int]$Len) {
    if ($Len -lt 0x80) { return '{0:x2}' -f $Len }
    $hex = '{0:x}' -f $Len
    if ($hex.Length % 2) { $hex = "0$hex" }
    ('{0:x2}' -f (0x80 + $hex.Length / 2)) + $hex
}

# Build a TLV from hex parts. -Length overrides the DER length encoding.
function New-Tlv([string]$Tag, [string[]]$Parts, [string]$Length) {
    $content = -join $Parts
    if (-not $Length) { $Length = Get-DerLength ($content.Length / 2) }
    "$Tag$Length$content"
}

# Replace the tag byte for IMPLICIT tagging.
function Set-Tag([string]$Tlv, [string]$Tag) { $Tag + $Tlv.Substring(2) }

# Find the byte offset of a unique subencoding in a hex string.
function Get-Offset([string]$Hex, [string]$Part) {
    $i = $Hex.IndexOf($Part)
    if ($i -lt 0 -or $i % 2 -or $Hex.IndexOf($Part, $i + 1) -ge 0) { throw "Expected exactly one occurrence of: $Part" }
    $i / 2
}

$ALG_SHA256 = New-Tlv '30' $OID_SHA256
$ALG_SHA256_NULL = New-Tlv '30' $OID_SHA256, '0500'
$ALG_SHA384 = New-Tlv '30' $OID_SHA384
$ALG_SHA512 = New-Tlv '30' '0609608648016503040203'      # 2.16.840.1.101.3.4.2.3, no parameters
$ALG_UNKNOWN_HASH_3 = New-Tlv '30' '060488371403'        # 2.999.20.3 (example arc), no parameters

# DER TSTInfo from .NET with messageImprint (HashOid, ImprintHex).
function New-TstInfoHex([string]$ImprintHex, [string]$HashOid = '2.16.840.1.101.3.4.2.1') {
    $pkcs = 'System.Security.Cryptography.Pkcs'
    $info = New-Object "$pkcs.Rfc3161TimestampTokenInfo" -ArgumentList @(
        [Security.Cryptography.Oid]::new('1.2.3.4'),
        [Security.Cryptography.Oid]::new($HashOid),
        [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($ImprintHex)),
        [ReadOnlyMemory[byte]]::new([byte[]](1)),
        [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero),
        $null, $false, $null, $null, $null)
    [Convert]::ToHexString($info.Encode()).ToLowerInvariant()
}

# Unsigned RFC 3161 token from .NET with messageImprint (HashOid, ImprintHex).
function New-TokenHex([string]$ImprintHex, [string]$HashOid = '2.16.840.1.101.3.4.2.1') {
    New-TokenFromTstInfo (New-TstInfoHex $ImprintHex $HashOid)
}

# Unsigned RFC 3161 token from .NET around the given TSTInfo encoding (hex).
# .NET embeds the bytes unchanged, so a TSTInfo may deliberately violate DER.
function New-TokenFromTstInfo([string]$TstInfoHex) {
    $pkcs = 'System.Security.Cryptography.Pkcs'
    $content = New-Object "$pkcs.ContentInfo" -ArgumentList @(
        [Security.Cryptography.Oid]::new('1.2.840.113549.1.9.16.1.4'), [Convert]::FromHexString($TstInfoHex))
    $cms = New-Object "$pkcs.SignedCms" -ArgumentList @($content, $false)
    $signer = New-Object "$pkcs.CmsSigner" -ArgumentList ([Security.Cryptography.Pkcs.SubjectIdentifierType]::NoSignature)
    $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::None
    $cms.ComputeSignature($signer)
    [Convert]::ToHexString($cms.Encode()).ToLowerInvariant()
}

# Encode each hash as an OCTET STRING or use a pre-encoded tlv:<hex> value.
function New-PartialHashtree([string[]]$Values) {
    $encoded = foreach ($v in $Values) {
        if ($v.StartsWith('tlv:')) { $v.Substring(4) } else { New-Tlv '04' $v }
    }
    New-Tlv '30' ([string[]]$encoded)
}

function New-Ats {
    param([string]$Alg = $ALG_SHA256, [switch]$NoAlg, [string]$Attributes, $Lists, [string]$Token)
    $parts = [System.Collections.Generic.List[string]]::new()
    if (-not $NoAlg) { $parts.Add((Set-Tag $Alg 'a0')) }
    if ($Attributes) { $parts.Add((Set-Tag $Attributes 'a1')) }
    if ($null -ne $Lists -and $Lists.Count -gt 0) {
        $partials = foreach ($l in $Lists) { New-PartialHashtree $l }
        $parts.Add((New-Tlv 'a2' ([string[]]$partials)))
    }
    $parts.Add($Token)
    New-Tlv '30' $parts.ToArray()
}

function New-Chain([string[]]$Stamps) { New-Tlv '30' $Stamps }

function New-Record {
    param(
        [string]$Version = $VERSION_1,
        [string[]]$Algs = @($ALG_SHA256),
        [string]$CryptoInfos,
        [string]$EncryptionInfo,
        [string[]]$Chains
    )
    New-Tlv '30' $Version, (New-Tlv '30' $Algs), $CryptoInfos, $EncryptionInfo, (New-Tlv '30' $Chains)
}

function Write-Record {
    param(
        [string]$Name,
        [string[]]$Comment,
        [string]$Doc,
        [string]$Record,
        [string]$Expect,
        [string]$Detail,
        [string]$Alg,
        [string]$Root,
        [string]$Levels,
        [string]$Absent,
        [switch]$Carried
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $Comment) { $lines.Add("# $c") }
    $lines.Add("doc: $Doc")
    $lines.Add("record: $Record".TrimEnd())
    $lines.Add("expect: $Expect")
    if ($Detail) { $lines.Add("detail: $Detail") }
    if ($Alg) { $lines.Add("alg: $Alg") }
    if ($Root) { $lines.Add("root: $Root") }
    if ($Levels) { $lines.Add("levels: $Levels") }
    if ($Absent) { $lines.Add("absent: $Absent") }
    # The first list holds only the document hash and is carried forward unchanged.
    if ($Carried) { $lines.Add('carried: yes') }
    $path = Join-Path $recordDir "$Name.txt"
    [IO.File]::WriteAllText($path, (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
}

# Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
function New-Attribute([string]$OidHex, [string[]]$Values) {
    New-Tlv '30' $OidHex, (New-Tlv '31' $Values)
}
$attrA = New-Attribute '06032a0304' '0500'       # 1.2.3.4
$attrB = New-Attribute '06032a0305' '0500'       # 1.2.3.5, encoding sorts after $attrA

$tok1 = New-TokenHex $t1.Root
$tok5 = New-TokenHex $t5.Root
$tok7 = New-TokenHex $t7.Root
$tok1000 = New-TokenHex $t1000.Root
$lists5 = Get-ReducedTree $t5 4
$ats5 = New-Ats -Lists $lists5 -Token $tok5
$valid5 = New-Record -Chains (New-Chain $ats5)

# Exercise the four implicitly tagged CMS sets independently. Reuse the
# unsigned .NET fixture's encapsulated TSTInfo and signer fields.
$reader = [System.Formats.Asn1.AsnReader]::new(
    [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($tok1)),
    [System.Formats.Asn1.AsnEncodingRules]::DER)
$info = $reader.ReadSequence()
$null = $info.ReadObjectIdentifier()
$explicit = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
$cms = $info.ReadSequence($explicit).ReadSequence()
$null = $cms.ReadInteger()
$digests = [Convert]::ToHexString($cms.ReadEncodedValue().ToArray())
$encap = [Convert]::ToHexString($cms.ReadEncodedValue().ToArray())
$signer = $cms.ReadSetOf().ReadSequence()
$prefix = -join (1..3 | ForEach-Object { [Convert]::ToHexString($signer.ReadEncodedValue().ToArray()) })
$attrs = $signer.ReadSequence($explicit)
$first = [Convert]::ToHexString($attrs.ReadEncodedValue().ToArray())
$second = [Convert]::ToHexString($attrs.ReadEncodedValue().ToArray())
$attrs.ThrowIfNotEmpty()
$suffix = -join (1..2 | ForEach-Object { [Convert]::ToHexString($signer.ReadEncodedValue().ToArray()) })

foreach ($field in 'sorted', 'certificates', 'crls', 'signed-attrs', 'unsigned-attrs') {
    # OtherCertificateFormat [3] and OtherRevocationInfoFormat [1] use
    # the same OID and NULL pairs as the test attributes, without SET wrappers.
    $a = '06032a03040500'
    $b = '06032a03050500'
    $certs = @((New-Tlv 'a3' $a), (New-Tlv 'a3' $b))
    $crls = @((New-Tlv 'a1' $a), (New-Tlv 'a1' $b))
    $signed = @($first, $second)
    $unsigned = @($attrA, $attrB)
    switch ($field) {
        'certificates'   { [Array]::Reverse($certs) }
        'crls'           { [Array]::Reverse($crls) }
        'signed-attrs'   { [Array]::Reverse($signed) }
        'unsigned-attrs' { [Array]::Reverse($unsigned) }
    }
    $signerInfo = New-Tlv '30' $prefix, (New-Tlv 'a0' $signed), $suffix, (New-Tlv 'a1' $unsigned)
    $data = New-Tlv '30' '020105', $digests, $encap, (New-Tlv 'a0' $certs), (New-Tlv 'a1' $crls), (New-Tlv '31' $signerInfo)
    $token = New-Tlv '30' $OID_SIGNED_DATA, (New-Tlv 'a0' $data)
    $record = New-Record -Chains (New-Chain (New-Ats -Token $token.ToLowerInvariant()))
    if ($field -eq 'sorted') {
        Write-Record -Name 'ok-cms-sorted-sets' -Comment 'All four implicit CMS sets are in DER order.' `
            -Doc $t1.Root -Record $record -Expect 'ok' -Alg 'sha256' -Root $t1.Root -Levels '0' -Absent 'reducedHashtree'
    } else {
        Write-Record -Name "err-cms-unsorted-$field" -Comment "Only the implicit CMS set $field is reversed." `
            -Doc $t1.Root -Record $record -Expect 'NonCanonicalDer'
    }
}

# Valid records

Write-Record -Name 'ok-single-document' -Expect 'ok' `
    -Comment 'Single document without reducedHashtree. The document hash is the root.' `
    -Doc $t1.Leaves[0] -Record (New-Record -Chains (New-Chain (New-Ats -Token $tok1))) `
    -Alg 'sha256' -Root $t1.Root -Levels '0' -Absent 'reducedHashtree'

Write-Record -Name 'ok-single-document-algorithm-from-token' -Expect 'ok' `
    -Comment 'Single document without digestAlgorithm. Use the algorithm from messageImprint',
             '(RFC 4998, Section 4.1).' `
    -Doc $t1.Leaves[0] -Record (New-Record -Chains (New-Chain (New-Ats -NoAlg -Token $tok1))) `
    -Alg 'sha256' -Root $t1.Root -Levels '0' -Absent 'digestAlgorithm reducedHashtree'

Write-Record -Name 'ok-5-documents-triple' -Expect 'ok' `
    -Comment 'Proof for document 4 of 5 (a pair and a triple).' `
    -Doc $t5.Leaves[4] -Record $valid5 `
    -Alg 'sha256' -Root $t5.Root -Levels "$($lists5.Count)"

$lists1000 = Get-ReducedTree $t1000 500
Write-Record -Name 'ok-1000-documents' -Expect 'ok' `
    -Comment 'Proof for document 500 of 1000.' `
    -Doc $t1000.Leaves[500] `
    -Record (New-Record -Chains (New-Chain (New-Ats -Lists $lists1000 -Token $tok1000))) `
    -Alg 'sha256' -Root $t1000.Root -Levels "$($lists1000.Count)"

# CC-20 (README, section *RFC 4998 hash tree and CC-20*): the first list holds only the document hash.
Write-Record -Name 'ok-first-list-single-value' -Expect 'ok' -Carried `
    -Comment 'Proof for document 0 of 5 with the lists [h0], [h1], [triple]: the first list is carried',
             'forward unchanged, so the root is that of the five-document tree.' `
    -Doc $h0 -Record (New-Record -Chains (New-Chain (New-Ats -Lists $carried5 -Token $tok5))) `
    -Alg 'sha256' -Root $t5.Root -Levels "$($carried5.Count)"

Write-Record -Name 'ok-unsorted-lists' -Expect 'ok' `
    -Comment 'Document 5 of 7 with each list in descending order.',
             'The verifier sorts each list independently.' `
    -Doc $t7.Leaves[5] `
    -Record (New-Record -Chains (New-Chain (New-Ats -Lists $reversed -Token $tok7))) `
    -Alg 'sha256' -Root $t7.Root -Levels "$($reversed.Count)"

Write-Record -Name 'ok-null-parameters' -Expect 'ok' `
    -Comment 'SHA-256 AlgorithmIdentifier with NULL parameters (accepted under RFC 5754).' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -Algs $ALG_SHA256_NULL -Chains (New-Chain (New-Ats -Alg $ALG_SHA256_NULL -Lists $lists5 -Token $tok5))) `
    -Alg 'sha256' -Root $t5.Root -Levels "$($lists5.Count)"

Write-Record -Name 'ok-attributes-and-crypto-infos' -Expect 'ok' `
    -Comment 'Decode DER-sorted cryptoInfos and attributes without evaluating them.' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -CryptoInfos (New-Tlv 'a0' (New-Attribute '06032a0306' '020101', '020102')) `
        -Chains (New-Chain (New-Ats -Attributes (New-Tlv '31' $attrA, $attrB) -Lists $lists5 -Token $tok5))) `
    -Alg 'sha256' -Root $t5.Root -Levels "$($lists5.Count)"

$t5Sha512 = $trees5['sha512']
$lists5Sha512 = Get-ReducedTree $t5Sha512 4
Write-Record -Name 'ok-sha512' -Expect 'ok' `
    -Comment 'Proof for document 4 of 5 with SHA-512 in digestAlgorithms, digestAlgorithm and messageImprint.' `
    -Doc $t5Sha512.Leaves[4] `
    -Record (New-Record -Algs $ALG_SHA512 -Chains (New-Chain (New-Ats -Alg $ALG_SHA512 -Lists $lists5Sha512 `
                -Token (New-TokenHex $t5Sha512.Root '2.16.840.1.101.3.4.2.3')))) `
    -Alg 'sha512' -Root $t5Sha512.Root -Levels "$($lists5Sha512.Count)"

# Attribute structure (RFC 4998, Sections 3.1 and 4.1, Appendix B; RFC 5652, Section 5.3)
# CryptoInfos ::= SEQUENCE SIZE (1..MAX) OF Attribute
# Attributes ::= SET SIZE (1..MAX) OF Attribute
# The verifier checks the structure only and does not interpret attribute values.

$attrX = New-Attribute '0603883701' '0c0178'       # 2.999.1 (example arc) with UTF8String "x"
Write-Record -Name 'ok-single-attribute' -Expect 'ok' `
    -Comment 'cryptoInfos and attributes each hold one well-formed attribute of an arbitrary OID.' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -CryptoInfos (New-Tlv 'a0' $attrX) `
        -Chains (New-Chain (New-Ats -Attributes (New-Tlv '31' $attrX) -Lists $lists5 -Token $tok5))) `
    -Alg 'sha256' -Root $t5.Root -Levels "$($lists5.Count)"

Write-Record -Name 'err-attributes-empty-crypto-infos' -Expect 'EmptyAttributes' -Detail 'field=cryptoInfos' `
    -Comment 'cryptoInfos [0] is present but empty (a0 00).' `
    -Doc $t5.Leaves[4] -Record (New-Record -CryptoInfos (New-Tlv 'a0' @()) -Chains (New-Chain $ats5))

Write-Record -Name 'err-attributes-empty-set' -Expect 'EmptyAttributes' -Detail 'field=attributes' `
    -Comment 'attributes [1] of the archive time-stamp is present but empty (a1 00).' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -Chains (New-Chain (New-Ats -Attributes (New-Tlv '31' @()) -Lists $lists5 -Token $tok5)))

$notAttr = New-Tlv '0c' ([Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes('no-attribute')).ToLowerInvariant())
$rec = New-Record -CryptoInfos (New-Tlv 'a0' $attrX, $notAttr) -Chains (New-Chain $ats5)
Write-Record -Name 'err-attributes-not-an-attribute' -Expect 'MalformedAttribute' `
    -Detail "field=cryptoInfos index=1 offset=$(Get-Offset $rec $notAttr)" `
    -Comment 'The second element of cryptoInfos is a UTF8String instead of an Attribute.',
             'Report the start of the element.' `
    -Doc $t5.Leaves[4] -Record $rec

$noOid = New-Tlv '30' (New-Tlv '31' '0c0178')
$rec = New-Record -Chains (New-Chain (New-Ats -Attributes (New-Tlv '31' $noOid) -Lists $lists5 -Token $tok5))
Write-Record -Name 'err-attributes-missing-oid' -Expect 'MalformedAttribute' `
    -Detail "field=attributes index=0 offset=$(Get-Offset $rec $noOid)" `
    -Comment 'The only attribute contains attrValues but no attrType OID.',
             'Report the start of the element.' `
    -Doc $t5.Leaves[4] -Record $rec

# Invalid content

Write-Record -Name 'err-version-2' -Expect 'InvalidRecordVersion' -Detail 'version=2' `
    -Comment 'Version 2 instead of 1.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Version '020102' -Chains (New-Chain $ats5))

Write-Record -Name 'err-encryption-info' -Expect 'EncryptionInfoNotSupported' `
    -Comment 'Unsupported encrypted content with encryptionInfo [1].' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -EncryptionInfo (New-Tlv 'a1' '06032a0304', '0500') -Chains (New-Chain $ats5))

Write-Record -Name 'err-unknown-algorithm' -Expect 'UnknownDigestAlgorithm' `
    -Detail 'oid=2.999.20.3' `
    -Comment 'Unknown hash algorithm 2.999.20.3 (example arc) in digestAlgorithms and digestAlgorithm.' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -Algs $ALG_UNKNOWN_HASH_3 -Chains (New-Chain (New-Ats -Alg $ALG_UNKNOWN_HASH_3 -Lists $lists5 -Token $tok5)))

$tokSha1 = New-TokenHex ('00' * 20) '1.3.14.3.2.26'
Write-Record -Name 'err-unknown-token-algorithm' -Expect 'UnknownDigestAlgorithm' `
    -Detail 'oid=1.3.14.3.2.26' `
    -Comment 'Missing digestAlgorithm with SHA-1 in the token messageImprint.' `
    -Doc $t1.Leaves[0] -Record (New-Record -Chains (New-Chain (New-Ats -NoAlg -Token $tokSha1)))

Write-Record -Name 'err-invalid-algorithm-parameters' -Expect 'AlgorithmParameters' `
    -Detail 'oid=2.16.840.1.101.3.4.2.1' `
    -Comment 'SHA-256 with an OID parameter. Only absent or NULL parameters are allowed.' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -Algs (New-Tlv '30' $OID_SHA256, '06032a0304') -Chains (New-Chain $ats5))

Write-Record -Name 'err-algorithm-not-listed' -Expect 'DigestAlgorithmNotListed' `
    -Detail 'oid=2.16.840.1.101.3.4.2.1' `
    -Comment 'Empty digestAlgorithms with SHA-256 in the archive time-stamp.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Algs @() -Chains (New-Chain $ats5))

Write-Record -Name 'err-no-chains' -Expect 'NoArchiveTimeStamp' `
    -Comment 'Empty archiveTimeStampSequence.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains @())

Write-Record -Name 'err-empty-chain' -Expect 'NoArchiveTimeStamp' `
    -Comment 'The only ArchiveTimeStampChain is empty.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain @()))

Write-Record -Name 'err-renewal-in-chain' -Expect 'RenewalNotSupported' `
    -Comment 'One chain containing two archive time-stamps (time-stamp renewal).' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain $ats5, $ats5))

Write-Record -Name 'err-renewal-two-chains' -Expect 'RenewalNotSupported' `
    -Comment 'Two chains (hash tree renewal).' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain $ats5), (New-Chain $ats5))

$dataInfo = New-Tlv '30' $OID_DATA, (New-Tlv 'a0' (New-Tlv '04' '00'))
Write-Record -Name 'err-invalid-time-stamp-token' -Expect 'InvalidTimeStampToken' `
    -Comment 'The timeStamp field contains id-data ContentInfo instead of a time-stamp token.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain (New-Ats -Lists $lists5 -Token $dataInfo)))

Write-Record -Name 'err-document-not-included' -Expect 'DocumentHashNotFound' `
    -Comment 'Valid record for document 4 of 5 checked against an unrelated document.' `
    -Doc (Get-TextHash 'nicht im baum') -Record $valid5

Write-Record -Name 'err-document-hash-too-short' -Expect 'DocumentHashLength' `
    -Detail 'expected=32 actual=31' `
    -Comment 'Valid record with a 31-byte document hash.' `
    -Doc $t5.Leaves[4].Substring(0, 62) -Record $valid5

$short = Copy-Lists $lists5
$short[1][0] = $short[1][0].Substring(0, 62)
Write-Record -Name 'err-wrong-sibling-length' -Expect 'HashValueLength' `
    -Detail 'list=1 index=0 expected=32 actual=31' `
    -Comment 'The sibling hash in the second list has 31 bytes.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain (New-Ats -Lists $short -Token $tok5)))

$emptyList = Copy-Lists $lists5
$emptyList.Insert(1, [string[]]@())
Write-Record -Name 'err-empty-list' -Expect 'EmptyList' -Detail 'list=1' `
    -Comment 'The second PartialHashtree is empty.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain (New-Ats -Lists $emptyList -Token $tok5)))

# Non-canonical or malformed DER
# Each vector changes one part of $valid5. Compute the offset of the first
# byte rejected by Bouncy Castle from the encoding.
# An unsorted SET OF without its own tag yields an unknown offset (0).

if (-not $valid5.StartsWith('3082')) { throw 'Record shorter than expected' }
$validLen = $valid5.Length / 2
# The record starts with 30 82 xx xx (four bytes), followed by the version.

Write-Record -Name 'err-der-empty' -Expect 'TruncatedDer' -Detail 'offset=0' `
    -Comment 'Empty input.' -Doc $t5.Leaves[4] -Record ''

Write-Record -Name 'err-der-missing-last-byte' -Expect 'TruncatedDer' -Detail "offset=$($validLen - 1)" `
    -Comment 'Missing final byte. Report the end of the input.' `
    -Doc $t5.Leaves[4] -Record $valid5.Substring(0, $valid5.Length - 2)

$half = [int]($valid5.Length / 4) * 2
Write-Record -Name 'err-der-truncated-halfway' -Expect 'TruncatedDer' -Detail "offset=$($half / 2)" `
    -Comment 'Only the first half of the encoding. Report the end of the input.' `
    -Doc $t5.Leaves[4] -Record $valid5.Substring(0, $half)

Write-Record -Name 'err-der-trailing-bytes' -Expect 'TrailingData' -Detail "offset=$validLen" `
    -Comment 'A zero byte follows the record.' `
    -Doc $t5.Leaves[4] -Record ($valid5 + '00')

Write-Record -Name 'err-der-non-minimal-length' -Expect 'NonCanonicalDer' -Detail 'offset=5' `
    -Comment 'Long-form version length (02 81 01 01 instead of 02 01 01). Report the length byte.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Version '02810101' -Chains (New-Chain $ats5))

Write-Record -Name 'err-der-indefinite-length' -Expect 'NonCanonicalDer' -Detail 'offset=1' `
    -Comment 'Outer SEQUENCE with indefinite length (BER, 30 80 ... 00 00).' `
    -Doc $t5.Leaves[4] -Record ('3080' + $valid5.Substring(8) + '0000')

Write-Record -Name 'err-der-non-minimal-integer' -Expect 'NonCanonicalDer' -Detail 'offset=6' `
    -Comment 'Version INTEGER with a leading zero byte (02 02 00 01). Report the content offset.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Version '02020001' -Chains (New-Chain $ats5))

$constructed = Copy-Lists $lists5
$v = $constructed[0][0]
$segmented = New-Tlv '24' (New-Tlv '04' $v.Substring(0, 32)), (New-Tlv '04' $v.Substring(32))
$constructed[0][0] = "tlv:$segmented"
$rec = New-Record -Chains (New-Chain (New-Ats -Lists $constructed -Token $tok5))
Write-Record -Name 'err-der-constructed-octet-string' -Expect 'NonCanonicalDer' `
    -Detail "offset=$(Get-Offset $rec $segmented)" `
    -Comment 'Constructed OCTET STRING for a hash in the first list (BER, 24 ...).' `
    -Doc $t5.Leaves[4] -Record $rec

$overrun = Copy-Lists $lists5
$tooLong = '0421' + $overrun[0][0]
$overrun[0][0] = "tlv:$tooLong"
$rec = New-Record -Chains (New-Chain (New-Ats -Lists $overrun -Token $tok5))
Write-Record -Name 'err-der-value-exceeds-list' -Expect 'TruncatedDer' `
    -Detail "offset=$((Get-Offset $rec $tooLong) + 2 + 33)" `
    -Comment 'An OCTET STRING declares 33 bytes but the list ends after 32.',
             'Report the declared end of the OCTET STRING.' `
    -Doc $t5.Leaves[4] -Record $rec

if ($tok5.Substring(0, 4) -ne '3082' -or $tok5.Substring(8, 22) -ne $OID_SIGNED_DATA -or $tok5.Substring(30, 4) -ne 'a082') {
    throw 'Unexpected token header'
}
$signedData = $tok5.Substring(38)
$tokLong = New-Tlv '30' $OID_SIGNED_DATA, (New-Tlv 'a0' $signedData -Length ('83' + ('{0:x6}' -f ($signedData.Length / 2))))
$rec = New-Record -Chains (New-Chain (New-Ats -Lists $lists5 -Token $tokLong))
# Token header 30 82 xx xx, OID (11 bytes), then a0 and the length byte.
Write-Record -Name 'err-der-non-canonical-token' -Expect 'NonCanonicalDer' `
    -Detail "offset=$((Get-Offset $rec $tokLong) + 4 + 11 + 1)" `
    -Comment 'The token uses three length bytes instead of two for [0] content.' `
    -Doc $t5.Leaves[4] -Record $rec

Write-Record -Name 'err-der-unsorted-set' -Expect 'NonCanonicalDer' -Detail 'offset=0' `
    -Comment 'An attribute in cryptoInfos contains a SET OF with values in descending order.' `
    -Doc $t5.Leaves[4] `
    -Record (New-Record -CryptoInfos (New-Tlv 'a0' (New-Attribute '06032a0306' '020102', '020101')) -Chains (New-Chain $ats5))

$rec = New-Record -Chains (New-Chain (New-Ats -Attributes (New-Tlv '31' $attrB, $attrA) -Lists $lists5 -Token $tok5))
Write-Record -Name 'err-der-unsorted-attributes' -Expect 'NonCanonicalDer' `
    -Detail "offset=$(Get-Offset $rec $attrA)" `
    -Comment 'The attributes in attributes [1] (IMPLICIT SET OF) are in descending order.',
             'Report the second attribute, which sorts before the first.' `
    -Doc $t5.Leaves[4] -Record $rec

Write-Record -Name 'err-der-wrong-tag' -Expect 'MalformedDer' -Detail 'offset=4' `
    -Comment 'Version encoded as ENUMERATED (0a 01 01) instead of INTEGER.' `
    -Doc $t5.Leaves[4] -Record (New-Record -Version '0a0101' -Chains (New-Chain $ats5))

# SHA-256 OID with the subidentifier 840 encoded as 80 86 48 instead of 86 48
# (X.690 8.19.2: the leading octet of a subidentifier shall not be 0x80).
$oidLong = '060a60808648016503040201'
$rec = New-Record -Algs (New-Tlv '30' $oidLong) -Chains (New-Chain $ats5)
Write-Record -Name 'err-der-non-minimal-oid' -Expect 'MalformedDer' `
    -Detail "offset=$((Get-Offset $rec $oidLong) + 2)" `
    -Comment 'digestAlgorithms contains the SHA-256 OID with a non-minimal subidentifier (80 86 48).',
             'Report the start of the OID contents.' `
    -Doc $t5.Leaves[4] -Record $rec

$extra = New-Tlv '30' $VERSION_1, (New-Tlv '30' $ALG_SHA256), (New-Tlv '30' (New-Chain $ats5)), '0500'
Write-Record -Name 'err-der-extra-component' -Expect 'MalformedDer' -Detail "offset=$($extra.Length / 2 - 2)" `
    -Comment 'EvidenceRecord with an extra NULL after archiveTimeStampSequence.',
             'Report the start of the extra component.' `
    -Doc $t5.Leaves[4] -Record $extra

# TSTInfo variants. Split the .NET TSTInfo for $t1.Root into its components,
# change exactly one of them and wrap the result in an otherwise unchanged
# .NET token. The unchanged components must reproduce the original token.
$tst1 = New-TstInfoHex $t1.Root
$reader = [System.Formats.Asn1.AsnReader]::new(
    [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($tst1)),
    [System.Formats.Asn1.AsnEncodingRules]::DER)
$tstSeq = $reader.ReadSequence()
$reader.ThrowIfNotEmpty()
$tstParts = [System.Collections.Generic.List[string]]::new()
while ($tstSeq.HasData) { $tstParts.Add([Convert]::ToHexString($tstSeq.ReadEncodedValue().ToArray()).ToLowerInvariant()) }
function Get-AsciiHex([string]$Text) { [Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes($Text)).ToLowerInvariant() }
$genTime = New-Tlv '18' (Get-AsciiHex '20260101000000Z')
# version, policy, messageImprint, serialNumber, genTime; no optional fields
if ($tstParts.Count -ne 5 -or $tstParts[4] -ne $genTime) { throw 'Unexpected TSTInfo layout' }
if ((New-Tlv '30' $tstParts.ToArray()) -ne $tst1) { throw 'TSTInfo components do not reproduce the encoding' }
if ((New-TokenFromTstInfo $tst1) -ne $tok1) { throw 'Token from TSTInfo differs from the original token' }

$parts = $tstParts.ToArray()
$parts[4] = New-Tlv '18' (Get-AsciiHex '20260101000000.0Z')
$tokFraction = New-TokenFromTstInfo (New-Tlv '30' $parts)
Write-Record -Name 'err-der-tstinfo-time-fraction' -Expect 'InvalidTimeStampToken' `
    -Comment 'genTime in TSTInfo is 20260101000000.0Z. DER forbids trailing zeros in the',
             'fraction (X.690 11.7.3); BER allows them. Otherwise the TSTInfo equals that of ok-single-document.' `
    -Doc $t1.Leaves[0] -Record (New-Record -Chains (New-Chain (New-Ats -Token $tokFraction)))

$parts = [System.Collections.Generic.List[string]]::new($tstParts)
$parts.Insert(5, '010100')
$tokOrdering = New-TokenFromTstInfo (New-Tlv '30' $parts.ToArray())
Write-Record -Name 'err-der-tstinfo-default-ordering' -Expect 'InvalidTimeStampToken' `
    -Comment 'TSTInfo encodes ordering BOOLEAN DEFAULT FALSE explicitly as FALSE. DER forbids',
             'encoding a DEFAULT value (X.690 11.5). Otherwise the TSTInfo equals that of ok-single-document.' `
    -Doc $t1.Leaves[0] -Record (New-Record -Chains (New-Chain (New-Ats -Token $tokOrdering)))

Get-ChildItem $recordDir -Filter *.txt | Sort-Object Name | ForEach-Object { "records/$($_.Name)" }

# ---------------------------------------------------------------------------
# Test PKI and signed RFC 3161 tokens (tsp/)
#
# Built with .NET only (CertificateRequest, CertificateRevocationListBuilder,
# Rfc3161TimestampTokenInfo, SignedCms), independently of Bouncy Castle and of any record-creating code.
# Every artefact is a DER file. tsp/PROVENANCE.txt records how each one was made,
# its SHA-256 and the rules (README, section *Rule labels*) and vectors it serves.
#
# Path: x0 = TSA certificate, x1 = TSA CA; the root CA is the trust anchor.
# RSA key generation is random, so the test keys were generated once with RSA.Create
# (.NET 11.0.1, 2026-12-13) and are embedded below as PKCS #8: four RSA-2048 keys (root CA,
# TSA CA, TSA, cross root CA) and one RSA-1024 key (only for P2 vectors such as ind-rsa-1024).
# TEST ONLY - NOT SECRET - DO NOT USE IN PRODUCTION. Never trust these certificates
# outside the tests.
# Everything else is deterministic: fixed names, serial numbers and times, and
# RSA PKCS #1 v1.5 signatures with SHA-256. No step reads the system clock.
# ---------------------------------------------------------------------------


$tspDir = Join-Path $PSScriptRoot 'tsp'
New-Item -ItemType Directory -Force $tspDir | Out-Null
$X509 = 'System.Security.Cryptography.X509Certificates'
$PKCS = 'System.Security.Cryptography.Pkcs'
$HASH_SHA256 = [Security.Cryptography.HashAlgorithmName]::SHA256
$PKCS1 = [Security.Cryptography.RSASignaturePadding]::Pkcs1

# Fixed points in time (UTC). T_REF is the nominal verification_time of the planned
# vectors; "current" CRLs are current at T_REF.
$GEN_TIME = '2026-06-01T12:00:00Z'
$REVOCATION_DATE = '2026-09-01T00:00:00Z'
$T_REF = '2027-01-15T00:00:00Z'
# Example arc 2.999 (X.660): 2.999.10.1 is the TSA policy; 2.999.10.2 is a second
# policy that no token carries (for K7 rules of the form OneOf(2.999.10.2)).
$TSA_POLICY = '2.999.10.1'
$OTHER_POLICY = '2.999.10.2'

# Whole seconds, or with a fraction of up to seven digits (the resolution of .NET).
function Get-Utc([string]$Text) {
    [DateTimeOffset]::ParseExact($Text, [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"),
        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
}

function Import-TestKey([string]$Base64) {
    $key = [Security.Cryptography.RSA]::Create()
    $read = 0
    $key.ImportPkcs8PrivateKey([byte[]][Convert]::FromBase64String(($Base64 -replace '\s', '')), [ref]$read)
    $key
}

$provenance = [System.Collections.Generic.List[string]]::new()
# Bytes of every artefact by file name, for the executable vectors in tsp/vectors/.
$artefacts = @{}

# Write one DER artefact and its provenance entry.
function Write-Artefact([string]$Name, [byte[]]$Bytes, [string[]]$Facts, [string]$Rules, [string]$Vectors) {
    if (-not $Name.EndsWith('.der')) { throw "Binary artefacts must use .der: $Name" }
    [IO.File]::WriteAllBytes((Join-Path $tspDir $Name), $Bytes)
    $script:artefacts[$Name] = $Bytes
    $provenance.Add('')
    $provenance.Add("file: $Name")
    $provenance.Add("sha256: $(Get-HashHex $Bytes)")
    foreach ($f in $Facts) { $provenance.Add($f) }
    $provenance.Add("rules: $Rules")
    $provenance.Add("vectors: $Vectors")
}

# Certificate signed with IssuerKey; a self-signed certificate passes its own name and key.
# Adds subjectKeyIdentifier and, with an issuer certificate, authorityKeyIdentifier first.
function New-TestCertificate {
    param([string]$Subject, $Key, $IssuerName, $IssuerKey, $IssuerCert,
        [string]$NotBefore, [string]$NotAfter, [byte[]]$Serial, [object[]]$Extensions)
    $req = New-Object "$X509.CertificateRequest" -ArgumentList $Subject, $Key, $HASH_SHA256, $PKCS1
    $req.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $req.PublicKey, $false))
    if ($IssuerCert) {
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($IssuerCert, $true, $false))
    }
    foreach ($e in $Extensions) { $req.CertificateExtensions.Add($e) }
    $generator = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($IssuerKey, $PKCS1)
    $req.Create($IssuerName, $generator, (Get-Utc $NotBefore), (Get-Utc $NotAfter), $Serial)
}

function New-KeyUsage([string]$Flags) {
    New-Object "$X509.X509KeyUsageExtension" -ArgumentList ([Security.Cryptography.X509Certificates.X509KeyUsageFlags]$Flags), $true
}

function New-CrlDistributionPoint([string]$Uri) {
    [Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::BuildCrlDistributionPointExtension([string[]]@($Uri), $false)
}

# CRL with explicit thisUpdate and nextUpdate. Each entry is @{ Cert; Date; Reason },
# where Reason $null omits the reasonCode entry extension.
function New-TestCrl($IssuerCert, $IssuerKey, [int]$Number, [string]$ThisUpdate, [string]$NextUpdate, [object[]]$Entries) {
    $builder = New-Object "$X509.CertificateRevocationListBuilder"
    foreach ($e in $Entries) {
        $reason = if ($null -eq $e.Reason) { $null } else { [Security.Cryptography.X509Certificates.X509RevocationReason]$e.Reason }
        $builder.AddEntry($e.Cert, (Get-Utc $e.Date), $reason)
    }
    $issuer = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($IssuerCert, $IssuerKey)
    $builder.Build($issuer, [Numerics.BigInteger]$Number, (Get-Utc $NextUpdate), $HASH_SHA256, $PKCS1, (Get-Utc $ThisUpdate))
}

# Keys of the test PKI (see the section header).
# TEST ONLY - NOT SECRET - DO NOT USE IN PRODUCTION
$testKeys = Get-Content -Raw (Join-Path $PSScriptRoot 'test-keys.json') | ConvertFrom-Json
$KEY_ROOT = $testKeys.'root'
$KEY_CA = $testKeys.'ca'
$KEY_TSA = $testKeys.'tsa'
$KEY_TSA_RSA1024 = $testKeys.'tsa-rsa1024'
$KEY_CROSS_ROOT = $testKeys.'cross-root'

$rootKey = Import-TestKey $KEY_ROOT
$caKey = Import-TestKey $KEY_CA
$tsaKey = Import-TestKey $KEY_TSA

# Certificates. .NET encodes the RDNs in reverse string order: O, then CN.
$ROOT_NAME = 'CN=pqc-ers Test Root CA, O=pqc-ers Test PKI'
$CA_NAME = 'CN=pqc-ers Test TSA CA, O=pqc-ers Test PKI'
$TSA_NAME = 'CN=pqc-ers Test TSA, O=pqc-ers Test PKI'
$OID_KP_TIME_STAMPING = '1.3.6.1.5.5.7.3.8'

$rootCert = New-TestCertificate -Subject $ROOT_NAME -Key $rootKey `
    -IssuerName (New-Object "$X509.X500DistinguishedName" -ArgumentList $ROOT_NAME) -IssuerKey $rootKey `
    -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2046-01-01T00:00:00Z' -Serial ([byte[]](0x10, 0x01)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $false, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'))

$caCert = New-TestCertificate -Subject $CA_NAME -Key $caKey `
    -IssuerName $rootCert.SubjectName -IssuerKey $rootKey -IssuerCert $rootCert `
    -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2036-01-01T00:00:00Z' -Serial ([byte[]](0x10, 0x02)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $true, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'),
        (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/root-ca.crl'))

$ekuOids = New-Object Security.Cryptography.OidCollection
$null = $ekuOids.Add([Security.Cryptography.Oid]::new($OID_KP_TIME_STAMPING))
$tsaCert = New-TestCertificate -Subject $TSA_NAME -Key $tsaKey `
    -IssuerName $caCert.SubjectName -IssuerKey $caKey -IssuerCert $caCert `
    -NotBefore '2026-02-01T00:00:00Z' -NotAfter '2031-02-01T00:00:00Z' -Serial ([byte[]](0x10, 0x03)) `
    -Extensions @(
        (New-KeyUsage 'DigitalSignature'),
        (New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true),
        (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))

Write-Artefact 'cert-root-ca.der' $rootCert.RawData -Facts @(
    'kind: certificate, self-signed, trust anchor (not part of the path)',
    "subject: $ROOT_NAME", 'serialNumber: 1001', 'validity: 2026-01-01T00:00:00Z .. 2046-01-01T00:00:00Z',
    'key: RSA-2048; signature: sha256WithRSAEncryption',
    'extensions: subjectKeyIdentifier; basicConstraints critical cA; keyUsage critical keyCertSign, cRLSign') `
    -Rules 'Z1, Z2, K7 (the TsaPolicyRule is attached to this anchor)' `
    -Vectors 'all; ind-kein-anker (left out of the store), ind-anker-nur-im-record (only in the record)'

Write-Artefact 'cert-tsa-ca.der' $caCert.RawData -Facts @(
    'kind: certificate, x1 (TSA CA), issued by cert-root-ca.der',
    "subject: $CA_NAME", 'serialNumber: 1002', 'validity: 2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z',
    'key: RSA-2048; signature: sha256WithRSAEncryption',
    'extensions: subjectKeyIdentifier; authorityKeyIdentifier; basicConstraints critical cA pathLen 0;',
    '  keyUsage critical keyCertSign, cRLSign; cRLDistributionPoints http://pqc-ers-test.invalid/root-ca.crl') `
    -Rules 'Z1, G3, W1, W5, G5 (index 1)' `
    -Vectors 'all; rev-zwischen-ca'

Write-Artefact 'cert-tsa.der' $tsaCert.RawData -Facts @(
    'kind: certificate, x0 (TSA), issued by cert-tsa-ca.der',
    "subject: $TSA_NAME", 'serialNumber: 1003', 'validity: 2026-02-01T00:00:00Z .. 2031-02-01T00:00:00Z',
    'key: RSA-2048; signature: sha256WithRSAEncryption',
    'extensions: subjectKeyIdentifier; authorityKeyIdentifier; keyUsage critical digitalSignature;',
    '  extKeyUsage critical id-kp-timeStamping only; cRLDistributionPoints http://pqc-ers-test.invalid/tsa-ca.crl') `
    -Rules 'K3, K4, K5, K6, G2, G3, G4, G5, W1-W5 (index 0)' `
    -Vectors ('all; ind-tsa-abgelaufen (verification_time 2031-02-01T00:00:01Z: after notAfter; ' +
        'RFC 5280 validity includes both bounds, so notAfter itself is still valid)')

# Signed RFC 3161 tokens. signingCertificateV2 (RFC 5035) binds the signer certificate:
# ESSCertIDv2 with its SHA-256 (hashAlgorithm omitted, DEFAULT sha256) and issuerSerial.
# IssuerSerial of Cert (RFC 2634, Section 5.4.1); SerialHex replaces the serial number,
# IssuerHex (a DER Name) the issuer.
function Get-IssuerSerial($Cert, [string]$SerialHex, [string]$IssuerHex) {
    if (-not $SerialHex) { $SerialHex = [Convert]::ToHexString($Cert.SerialNumberBytes.ToArray()) }
    if (-not $IssuerHex) { $IssuerHex = [Convert]::ToHexString($Cert.IssuerName.RawData) }
    New-Tlv '30' (New-Tlv '30' (New-Tlv 'a4' $IssuerHex)), (New-Tlv '02' $SerialHex)
}

# SigningCertificateV2 (RFC 5035) with one ESSCertIDv2 for Cert. Hash is SHA256, SHA384 or
# SHA512. hashAlgorithm is omitted for SHA-256 (DEFAULT) unless AlgHex gives it explicitly.
function Get-SigningCertificateV2($Cert, [string]$Hash = 'SHA256', [string]$AlgHex, [string]$SerialHex, [string]$IssuerHex) {
    $certHash = [Convert]::ToHexString(([Security.Cryptography.HashAlgorithm]::Create($Hash)).ComputeHash($Cert.RawData))
    if (-not $AlgHex -and $Hash -ne 'SHA256') {
        $oid = @{ SHA384 = '0609608648016503040202'; SHA512 = '0609608648016503040203' }[$Hash]
        $AlgHex = New-Tlv '30' $oid
    }
    $id = New-Tlv '30' $AlgHex, (New-Tlv '04' $certHash), (Get-IssuerSerial $Cert $SerialHex $IssuerHex)
    New-Tlv '30' (New-Tlv '30' $id)
}

# ESSCertID (RFC 2634, Section 5.4.1): certHash SHA-1 of Cert, issuerSerial.
function Get-EssCertIdV1($Cert) {
    $certHash = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($Cert.RawData))
    New-Tlv '30' (New-Tlv '04' $certHash), (Get-IssuerSerial $Cert)
}

# SigningCertificate (RFC 2634, Section 5.4) with one ESSCertID (SHA-1) for Cert.
function Get-SigningCertificateV1($Cert) {
    New-Tlv '30' (New-Tlv '30' (Get-EssCertIdV1 $Cert))
}

# Split a ContentInfo with SignedData into its content type and the SignedData elements.
function Split-SignedData([byte[]]$Token) {
    $der = [System.Formats.Asn1.AsnEncodingRules]::DER
    $info = [System.Formats.Asn1.AsnReader]::new($Token, $der).ReadSequence()
    $contentType = [Convert]::ToHexString($info.ReadEncodedValue().ToArray()).ToLowerInvariant()
    $explicit0 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
    $signedData = $info.ReadSequence($explicit0).ReadSequence()
    $parts = [System.Collections.Generic.List[string]]::new()
    while ($signedData.HasData) {
        $parts.Add([Convert]::ToHexString($signedData.ReadEncodedValue().ToArray()).ToLowerInvariant())
    }
    @{ ContentType = $contentType; Parts = $parts }
}

function Join-SignedData($Split) {
    [Convert]::FromHexString((New-Tlv '30' $Split.ContentType, (New-Tlv 'a0' (New-Tlv '30' $Split.Parts.ToArray()))))
}

# DER SET OF: sort the encodings (ordinal on lowercase hex equals octet order here).
function New-SortedSet([string]$Tag, [string[]]$Elements) {
    $sorted = [string[]]@($Elements)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    New-Tlv $Tag $sorted
}

# Replace the unsigned certificates [0] field of a token's SignedData (RFC 5652, Section 5.1).
function Set-TokenCertificates([byte[]]$Token, [object[]]$Certs) {
    $split = Split-SignedData $Token
    $index = -1
    for ($i = 0; $i -lt $split.Parts.Count; $i++) { if ($split.Parts[$i].StartsWith('a0')) { $index = $i } }
    if ($index -lt 0) { throw 'Token without certificates' }
    $encoded = foreach ($c in $Certs) { [Convert]::ToHexString($c.RawData).ToLowerInvariant() }
    $split.Parts[$index] = New-SortedSet 'a0' ([string[]]@($encoded))
    Join-SignedData $split
}

# Replace signerInfos, the last element of SignedData, by the given SignerInfos.
function Set-TokenSigners([byte[]]$Token, [string[]]$Signers) {
    $split = Split-SignedData $Token
    $split.Parts[$split.Parts.Count - 1] = New-SortedSet '31' $Signers
    Join-SignedData $split
}

# SignerInfos of a token's SignedData.
function Get-TokenSigners([byte[]]$Token) {
    $split = Split-SignedData $Token
    $set = [System.Formats.Asn1.AsnReader]::new(
        [Convert]::FromHexString($split.Parts[$split.Parts.Count - 1]), [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSetOf()
    $signers = [System.Collections.Generic.List[string]]::new()
    while ($set.HasData) { $signers.Add([Convert]::ToHexString($set.ReadEncodedValue().ToArray()).ToLowerInvariant()) }
    $signers.ToArray()
}

# Token over ImprintHex, signed with SignerKey for SignerCert. The SignedData carries
# SignerCert and ExtraCerts. EssCert selects the certificate named in signingCertificateV2;
# -NoEss omits the attribute; -EssV2Hex replaces its value; -EssV1 adds signingCertificate
# (version 1) for EssCert, -EssV1Hex replaces its value; -SecondDigestOid adds a second SignerInfo with that digest. -ContentTypeOid
# changes eContentType, -Detached omits eContent, -TstInfoVersion changes TSTInfo.version.
# RFC 3370, Section 3.2: rsaEncryption as the signatureAlgorithm of a SignerInfo has NULL
# parameters ("the parameters field MUST be NULL"). SignedCms writes none, so add them, unless
# -KeepSignerAlgorithm keeps the .NET encoding. signatureAlgorithm is not covered by the
# signature. Re-sort signerInfos (DER SET OF).
$RSA_NO_PARAMS = '300b06092a864886f70d010101'
$RSA_NULL_PARAMS = '300d06092a864886f70d0101010500'
$ID_CT_TST_INFO = '1.2.840.113549.1.9.16.1.4'
function Add-SignerAlgorithmNull([byte[]]$Token) {
    $signers = foreach ($signerHex in (Get-TokenSigners $Token)) {
        $signer = [System.Formats.Asn1.AsnReader]::new([Convert]::FromHexString($signerHex),
            [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
        $fields = [System.Collections.Generic.List[string]]::new()
        $replaced = 0
        while ($signer.HasData) {
            $field = [Convert]::ToHexString($signer.ReadEncodedValue().ToArray()).ToLowerInvariant()
            if ($field -eq $RSA_NO_PARAMS) { $field = $RSA_NULL_PARAMS; $replaced++ }
            $fields.Add($field)
        }
        if ($replaced -ne 1) { throw 'SignerInfo without rsaEncryption signatureAlgorithm' }
        New-Tlv '30' $fields.ToArray()
    }
    Set-TokenSigners $Token ([string[]]@($signers))
}

# DER TSTInfo (RFC 3161, Section 2.4.2) with the fixed test policy. -TsaHex gives the tsa
# GeneralName as encoded; -Extensions is an X509ExtensionCollection. .NET writes NULL parameters
# for every hash algorithm of the messageImprint; -ImprintParametersAbsent removes them
# (required for SHA-3, RFC 9688, Section 2).
function New-TstInfo {
    param([string]$ImprintHex, [string]$HashOid = '2.16.840.1.101.3.4.2.1', [string]$GenTime = $GEN_TIME,
        [string]$SerialHex, [string]$NonceHex, [switch]$NoAccuracy, [string]$TsaName, [int]$Version = 1,
        [string]$TsaHex, $Extensions = $null, [switch]$ImprintParametersAbsent)
    $tsaField = $null
    if ($TsaName) {
        $dn = New-Object "$X509.X500DistinguishedName" -ArgumentList $TsaName
        $tsaField = [ReadOnlyMemory[byte]]::new([Convert]::FromHexString((New-Tlv 'a4' ([Convert]::ToHexString($dn.RawData)))))
    }
    if ($TsaHex) { $tsaField = [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($TsaHex)) }
    $accuracy = if ($NoAccuracy) { $null } else { [long]1000000 }
    $info = New-Object "$PKCS.Rfc3161TimestampTokenInfo" -ArgumentList @(
        [Security.Cryptography.Oid]::new($TSA_POLICY),
        [Security.Cryptography.Oid]::new($HashOid),
        [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($ImprintHex)),
        [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($SerialHex)),
        (Get-Utc $GenTime), $accuracy, $false,
        [ReadOnlyMemory[byte]]::new([Convert]::FromHexString($NonceHex)), $tsaField, $Extensions)
    $bytes = $info.Encode()
    if ($ImprintParametersAbsent) {
        $der = [System.Formats.Asn1.AsnEncodingRules]::DER
        $tst = [System.Formats.Asn1.AsnReader]::new($bytes, $der).ReadSequence()
        $fields = [System.Collections.Generic.List[string]]::new()
        while ($tst.HasData) { $fields.Add([Convert]::ToHexString($tst.ReadEncodedValue().ToArray()).ToLowerInvariant()) }
        # messageImprint follows version and policy.
        $imprint = [System.Formats.Asn1.AsnReader]::new([Convert]::FromHexString($fields[2]), $der).ReadSequence()
        $alg = $imprint.ReadSequence()
        $oid = [Convert]::ToHexString($alg.ReadEncodedValue().ToArray()).ToLowerInvariant()
        $alg.ReadNull()
        $alg.ThrowIfNotEmpty()
        $hashed = [Convert]::ToHexString($imprint.ReadEncodedValue().ToArray()).ToLowerInvariant()
        $imprint.ThrowIfNotEmpty()
        $fields[2] = New-Tlv '30' (New-Tlv '30' $oid), $hashed
        $bytes = [Convert]::FromHexString((New-Tlv '30' $fields.ToArray()))
    }
    if ($Version -ne 1) {
        # version INTEGER is the first element after the SEQUENCE header.
        $hex = [Convert]::ToHexString($bytes).ToLowerInvariant()
        $at = $hex.IndexOf('020101')
        if ($at -lt 4 -or $at -gt 8) { throw 'TSTInfo version not found' }
        $hex = $hex.Substring(0, $at) + ('0201{0:x2}' -f $Version) + $hex.Substring($at + 6)
        $bytes = [Convert]::FromHexString($hex)
    }
    $bytes
}

function New-SignedToken {
    param([string]$ImprintHex, [string]$HashOid = '2.16.840.1.101.3.4.2.1', [string]$GenTime = $GEN_TIME,
        [string]$SerialHex, [string]$NonceHex, [switch]$NoAccuracy, [string]$TsaName,
        $SignerCert = $tsaCert, $SignerKey = $tsaKey, [object[]]$ExtraCerts = @($caCert),
        $EssCert = $SignerCert, [switch]$NoEss, [string]$EssV2Hex, [switch]$EssV1, [string]$EssV1Hex, [string]$SecondDigestOid,
        [string]$ContentTypeOid = $ID_CT_TST_INFO, [switch]$Detached, [int]$TstInfoVersion = 1,
        [switch]$KeepSignerAlgorithm, [string]$TsaHex, $TstExtensions = $null, [switch]$SidSki,
        [switch]$ImprintParametersAbsent, [string]$DigestOid = '2.16.840.1.101.3.4.2.1', [string]$SigningTime)
    $tstInfo = New-TstInfo -ImprintHex $ImprintHex -HashOid $HashOid -GenTime $GenTime -SerialHex $SerialHex `
        -NonceHex $NonceHex -NoAccuracy:$NoAccuracy -TsaName $TsaName -Version $TstInfoVersion `
        -TsaHex $TsaHex -Extensions $TstExtensions -ImprintParametersAbsent:$ImprintParametersAbsent
    $content = New-Object "$PKCS.ContentInfo" -ArgumentList @([Security.Cryptography.Oid]::new($ContentTypeOid), $tstInfo)
    $cms = New-Object "$PKCS.SignedCms" -ArgumentList @($content, [bool]$Detached)
    $digests = @($DigestOid)
    if ($SecondDigestOid) { $digests += $SecondDigestOid }
    if (-not $EssV2Hex) { $EssV2Hex = Get-SigningCertificateV2 $EssCert }
    if ($EssV1 -and -not $EssV1Hex) { $EssV1Hex = Get-SigningCertificateV1 $EssCert }
    foreach ($digest in $digests) {
        $sidType = if ($SidSki) { 'SubjectKeyIdentifier' } else { 'IssuerAndSerialNumber' }
        $signer = New-Object "$PKCS.CmsSigner" -ArgumentList @(
            [Security.Cryptography.Pkcs.SubjectIdentifierType]$sidType, $SignerCert, $SignerKey)
        $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new($digest)
        $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
        foreach ($c in $ExtraCerts) { $null = $signer.Certificates.Add($c) }
        if (-not $NoEss) {
            $null = $signer.SignedAttributes.Add((New-Object Security.Cryptography.AsnEncodedData -ArgumentList @(
                '1.2.840.113549.1.9.16.2.47', [byte[]][Convert]::FromHexString($EssV2Hex))))
        }
        if ($EssV1) {
            $null = $signer.SignedAttributes.Add((New-Object Security.Cryptography.AsnEncodedData -ArgumentList @(
                '1.2.840.113549.1.9.16.2.12', [byte[]][Convert]::FromHexString($EssV1Hex))))
        }
        if ($SigningTime) {
            $null = $signer.SignedAttributes.Add([Security.Cryptography.Pkcs.Pkcs9SigningTime]::new((Get-Utc $SigningTime).UtcDateTime))
        }
        $cms.ComputeSignature($signer, $false)
    }
    if ($KeepSignerAlgorithm) { return $cms.Encode() }
    Add-SignerAlgorithmNull $cms.Encode()
}

function Get-TokenFacts([string]$Imprint, [string]$GenTime = $GEN_TIME, [string]$Serial, [string]$Nonce,
    [string]$Accuracy = '1 second', [string]$Tsa = 'absent', [string]$HashAlg = 'SHA-256 (with NULL parameters)',
    [string]$SignerFile = 'cert-tsa.der', [string]$Certificates = 'cert-tsa.der, cert-tsa-ca.der (not the root)',
    [string]$EssFile = $SignerFile, [string]$SignedAttrs, [string[]]$Notes, [string]$SignerDigest = 'SHA-256',
    [string]$SignatureAlgorithm = 'rsaEncryption with NULL parameters') {
    if (-not $SignedAttrs) {
        $SignedAttrs = "contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of $EssFile, issuerSerial)"
    }
    @("kind: RFC 3161 TimeStampToken (CMS SignedData, id-ct-TSTInfo), signed with the key of $SignerFile",
        "messageImprint: $HashAlg $Imprint",
        "genTime: $GenTime", "policy: $TSA_POLICY", "serialNumber: $Serial", "accuracy: $Accuracy",
        'ordering: absent (DEFAULT FALSE)', "nonce: $Nonce", "tsa: $Tsa",
        "certificates: $Certificates",
        "signer: issuerAndSerialNumber of $SignerFile; digestAlgorithm $SignerDigest; signatureAlgorithm $SignatureAlgorithm",
        "signedAttrs: $SignedAttrs") + @(foreach ($n in $Notes) { "note: $n" })
}

$imprint5 = "$($t5.Root) = root of the five-document tree of records/ (UTF-8 'dokument-0' .. 'dokument-4'; document 4: $($t5.Leaves[4]))"
$imprint1 = "$($t1.Root) = root of a single document (UTF-8 'dokument-0'; empty reducedHashtree)"

$tokenMain = New-SignedToken -ImprintHex $t5.Root -SerialHex '0101' -NonceHex '1b0100000000c0de'
Write-Artefact 'token-main.der' $tokenMain `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0101' -Nonce '1b0100000000c0de') `
    -Rules 'B1, K1, K2, K3, K4, K5, K7, G1, G2, G3, G4, G5, W1-W5' `
    -Vectors ('ok-vollstaendig, ok-policy-any, ok-digestalg-null, ok-g4-cessation, ok-g4-grenze-tref, err-imprint (other document), ' +
        'err-policy (anchor rule OneOf(2.999.10.2)), ind-kein-anker, ind-anker-nur-im-record, ' +
        'ok-gentime-equals-tref, ok-tref-equals-tsa-notafter, ' +
        'ind-gentime-nach-tref (verification_time < genTime), ind-tsa-abgelaufen (verification_time 2031-02-01T00:00:01Z), rev-*, ind-keine-aktuelle-crl, ' +
        'ind-nur-archiviert, ind-crl-abgelaufen, ind-crl-zukunft, ind-hold, ind-widerspruch; ' +
        'base token for err-record-version, err-digestalg-*, ind-erneuerung, ind-encryptioninfo')

Write-Artefact 'token-single-document.der' (New-SignedToken -ImprintHex $t1.Root -SerialHex '0102' -NonceHex '1b0100000000c0df') `
    -Facts (Get-TokenFacts -Imprint $imprint1 -Serial '0102' -Nonce '1b0100000000c0df') `
    -Rules 'B1 (root = document hash, no reducedHashtree)' `
    -Vectors 'ok-vollstaendig (single-document variant)'

Write-Artefact 'token-no-accuracy.der' (New-SignedToken -ImprintHex $t5.Root -SerialHex '0103' -NonceHex '1b0100000000c0e0' -NoAccuracy) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0103' -Nonce '1b0100000000c0e0' -Accuracy 'absent') `
    -Rules 'G2 (accuracy unknown, nominal genTime)' `
    -Vectors 'ok-ohne-accuracy'

Write-Artefact 'token-tsa-name.der' (New-SignedToken -ImprintHex $t5.Root -SerialHex '0104' -NonceHex '1b0100000000c0e1' -TsaName $TSA_NAME) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0104' -Nonce '1b0100000000c0e1' -Tsa "directoryName $TSA_NAME (subject of cert-tsa.der)") `
    -Rules 'K6' `
    -Vectors 'ok-tsa-name'

$FOREIGN_TSA_NAME = 'CN=Foreign TSA, O=pqc-ers Test PKI'
Write-Artefact 'token-tsa-name-foreign.der' (New-SignedToken -ImprintHex $t5.Root -SerialHex '0105' -NonceHex '1b0100000000c0e2' -TsaName $FOREIGN_TSA_NAME) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0105' -Nonce '1b0100000000c0e2' -Tsa "directoryName $FOREIGN_TSA_NAME (not a name of cert-tsa.der)") `
    -Rules 'K6 (no exact match: TsaNameNotConfirmed, indeterminate)' `
    -Vectors 'ind-tsa-name'

$EARLY_GEN_TIME = '2026-01-15T12:00:00Z'
Write-Artefact 'token-before-tsa-validity.der' (New-SignedToken -ImprintHex $t5.Root -GenTime $EARLY_GEN_TIME -SerialHex '0106' -NonceHex '1b0100000000c0e3') `
    -Facts (Get-TokenFacts -Imprint $imprint5 -GenTime "$EARLY_GEN_TIME (before notBefore of cert-tsa.der)" -Serial '0106' -Nonce '1b0100000000c0e3') `
    -Rules 'G2' `
    -Vectors 'err-gentime-vor-notbefore'

# CRLs. Alternatives with the same thisUpdate are separate scenarios; each vector uses one.
function Write-Crl {
    param([string]$Name, [ValidateSet('root', 'ca')][string]$Issuer, [int]$Number, [string]$ThisUpdate,
        [string]$NextUpdate, [string]$Revoked, [string]$Date = $REVOCATION_DATE, [string]$Reason,
        [string]$Rules, [string]$Vectors, [string]$Note)
    $issuerCert = if ($Issuer -eq 'root') { $rootCert } else { $caCert }
    $issuerKey = if ($Issuer -eq 'root') { $rootKey } else { $caKey }
    $issuerFile = if ($Issuer -eq 'root') { 'cert-root-ca.der' } else { 'cert-tsa-ca.der' }
    $entries = @()
    $entryFact = 'revokedCertificates: none'
    if ($Revoked) {
        $cert = if ($Revoked -eq 'ca') { $caCert } else { $tsaCert }
        $file = if ($Revoked -eq 'ca') { 'cert-tsa-ca.der (x1)' } else { 'cert-tsa.der (x0)' }
        $reasonValue = if ($Reason) { $Reason } else { $null }
        $entries = @(@{ Cert = $cert; Date = $Date; Reason = $reasonValue })
        $reasonFact = 'no reasonCode entry extension'
        if ($Reason) {
            $value = [int][Security.Cryptography.X509Certificates.X509RevocationReason]$Reason
            $reasonFact = "reasonCode $($Reason.Substring(0, 1).ToLowerInvariant() + $Reason.Substring(1)) ($value)"
        }
        $entryFact = "revokedCertificates: $file, revocationDate $Date, $reasonFact"
    }
    $facts = @("kind: CRL v2, issued by $issuerFile", "crlNumber: $Number",
        "thisUpdate: $ThisUpdate", "nextUpdate: $NextUpdate", $entryFact,
        'extensions: authorityKeyIdentifier, cRLNumber; signature: sha256WithRSAEncryption')
    if ($Note) { $facts += "note: $Note" }
    Write-Artefact $Name (New-TestCrl $issuerCert $issuerKey $Number $ThisUpdate $NextUpdate $entries) `
        -Facts $facts -Rules $Rules -Vectors $Vectors
}

# Issued by the root CA, status of x1.
Write-Crl 'crl-root-at-gentime.der' root 1 '2026-05-25T00:00:00Z' '2026-06-25T00:00:00Z' `
    -Rules 'W5 (current at genTime), W4' -Vectors 'ind-nur-archiviert; archived_at_gen_time in ok vectors'
Write-Crl 'crl-root-current.der' root 2 '2027-01-10T00:00:00Z' '2027-02-10T00:00:00Z' `
    -Rules 'W1 for x1 (current at T_ref)' -Vectors 'all vectors that need a current CRL for x1'
Write-Crl 'crl-root-current-revoked-ca-superseded.der' root 3 '2027-01-10T00:00:00Z' '2027-02-10T00:00:00Z' `
    -Revoked ca -Reason Superseded -Rules 'G5 (CA revocation, index 1), W3' -Vectors 'rev-zwischen-ca'

# Issued by the TSA CA, status of x0.
Write-Crl 'crl-ca-at-gentime.der' ca 1 '2026-05-25T00:00:00Z' '2026-06-08T00:00:00Z' `
    -Rules 'W5 (current at genTime), W4 (older CRL without entry)' `
    -Vectors 'ind-nur-archiviert, rev-neuere-crl-listet; archived_at_gen_time in ok vectors'
Write-Crl 'crl-ca-archived-revoked-tsa-keycompromise.der' ca 2 '2026-10-01T00:00:00Z' '2026-10-15T00:00:00Z' `
    -Revoked tsa -Reason KeyCompromise -Rules 'W4 (archived CRL X, expired at T_ref)' `
    -Vectors 'ind-widerspruch (with crl-ca-current.der as CRL Y)'
Write-Crl 'crl-ca-expired.der' ca 3 '2026-12-20T00:00:00Z' '2027-01-05T00:00:00Z' `
    -Rules 'W1 (nextUpdate < T_ref)' -Vectors 'ind-crl-abgelaufen'
Write-Crl 'crl-ca-nextupdate-at-tref.der' ca 4 '2027-01-05T00:00:00Z' $T_REF `
    -Rules 'W1 (boundary nextUpdate = T_ref, not current)' -Vectors 'ind-crl-abgelaufen (boundary variant)'
Write-Crl 'crl-ca-current.der' ca 5 '2027-01-10T00:00:00Z' '2027-01-20T00:00:00Z' `
    -Rules 'W1 for x0 (current at T_ref), W4 (newer CRL without entry)' `
    -Vectors 'ok-vollstaendig and all vectors that need a current CRL for x0; ind-widerspruch (CRL Y)'

$number = 6
foreach ($r in @(
        @{ Reason = 'Unspecified'; Rules = 'G4 (unspecified)'; Vectors = 'G4 value set (no separate vector in section 8)' },
        @{ Reason = 'KeyCompromise'; Rules = 'G5 (keyCompromise), W4 (newer CRL with entry)'; Vectors = 'rev-keycompromise, rev-neuere-crl-listet' },
        @{ Reason = 'CACompromise'; Rules = 'G5 (reason outside the G4 set)'; Vectors = 'G5 value set (no separate vector in section 8)' },
        @{ Reason = 'AffiliationChanged'; Rules = 'G4 (affiliationChanged)'; Vectors = 'G4 value set (no separate vector in section 8)' },
        @{ Reason = 'Superseded'; Rules = 'G4 (superseded)'; Vectors = 'G4 value set (no separate vector in section 8)' },
        @{ Reason = 'CessationOfOperation'; Rules = 'G4 (cessationOfOperation)'; Vectors = 'ok-g4-cessation' },
        @{ Reason = 'CertificateHold'; Rules = 'W2 (certificateHold is not G5)'; Vectors = 'ind-hold' },
        @{ Reason = $null; Rules = 'G5 (missing reasonCode)'; Vectors = 'rev-ohne-reasoncode' })) {
    $suffix = if ($r.Reason) { ($r.Reason -creplace '(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])', '-').ToLowerInvariant() } else { 'no-reason' }
    Write-Crl "crl-ca-current-revoked-tsa-$suffix.der" ca $number '2027-01-10T00:00:00Z' '2027-01-20T00:00:00Z' `
        -Revoked tsa -Reason $r.Reason -Rules $r.Rules -Vectors $r.Vectors `
        -Note 'genTime < revocationDate < T_ref'
    $number++
}
Write-Crl 'crl-ca-current-revoked-tsa-superseded-at-gentime.der' ca $number '2027-01-10T00:00:00Z' '2027-01-20T00:00:00Z' `
    -Revoked tsa -Date $GEN_TIME -Reason Superseded -Rules 'G5 (revocationDate = genTime)' -Vectors 'rev-bei-gentime'
$number++
Write-Crl 'crl-ca-at-tref-revoked-tsa-cessation-at-tref.der' ca $number $T_REF '2027-01-25T00:00:00Z' `
    -Revoked tsa -Date $T_REF -Reason CessationOfOperation -Rules 'G4 (boundary revocationDate = T_ref)' `
    -Vectors 'ok-g4-grenze-tref' -Note 'thisUpdate = T_ref, so the CRL is current at T_ref'
$number++
Write-Crl 'crl-ca-future.der' ca $number '2027-01-20T00:00:00Z' '2027-01-30T00:00:00Z' `
    -Rules 'W1 (thisUpdate > T_ref)' -Vectors 'ind-crl-zukunft'

# ---------------------------------------------------------------------------
# Variants for the negative and second-path vectors.
# CRLs without nextUpdate and delta CRLs are built byte by byte further below.
# ---------------------------------------------------------------------------

$tsaRsa1024Key = Import-TestKey $KEY_TSA_RSA1024
$crossRootKey = Import-TestKey $KEY_CROSS_ROOT
$OID_KP_SERVER_AUTH = '1.3.6.1.5.5.7.3.1'
$SHA384_OID = '2.16.840.1.101.3.4.2.2'
$ALG_SHA256_RSA = '300d06092a864886f70d01010b0500'   # sha256WithRSAEncryption, NULL
$ALG_SHA1_RSA = '300d06092a864886f70d0101050500'     # sha1WithRSAEncryption, NULL

# Flip the lowest bit of the last byte. For a certificate, CRL or token without
# unsignedAttrs, the last byte belongs to the signature value.
function Switch-LastBit([byte[]]$Bytes) {
    $copy = [byte[]]$Bytes.Clone()
    $copy[$copy.Length - 1] = $copy[$copy.Length - 1] -bxor 1
    Write-Output -NoEnumerate $copy
}

# Flip the lowest bit of the byte that follows the unique occurrence of Pattern (hex).
function Switch-BitAfter([byte[]]$Bytes, [string]$Pattern) {
    $offset = Get-Offset ([Convert]::ToHexString($Bytes).ToLowerInvariant()) $Pattern
    $copy = [byte[]]$Bytes.Clone()
    $i = $offset + $Pattern.Length / 2
    $copy[$i] = $copy[$i] -bxor 1
    Write-Output -NoEnumerate $copy
}

# Replace the unique occurrence of Old (hex) with New of the same length, so that no
# enclosing length changes.
function Edit-UniqueHex([byte[]]$Bytes, [string]$Old, [string]$New) {
    if ($Old.Length -ne $New.Length) { throw 'The replacement must keep the length' }
    $hex = [Convert]::ToHexString($Bytes).ToLowerInvariant()
    $i = 2 * (Get-Offset $hex $Old)
    Write-Output -NoEnumerate ([Convert]::FromHexString($hex.Substring(0, $i) + $New + $hex.Substring($i + $Old.Length)))
}

# Re-sign a certificate with sha1WithRSAEncryption. CertificateRequest rejects SHA-1, so
# the TBSCertificate from .NET gets the SHA-1 AlgorithmIdentifier (same encoded length)
# and .NET RSA signs it with SHA-1.
function ConvertTo-Sha1Certificate($Cert, $IssuerKey) {
    $reader = [System.Formats.Asn1.AsnReader]::new($Cert.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER)
    $tbs = $reader.ReadSequence().ReadEncodedValue().ToArray()
    $tbs = Edit-UniqueHex $tbs $ALG_SHA256_RSA $ALG_SHA1_RSA
    $signature = $IssuerKey.SignData($tbs, [Security.Cryptography.HashAlgorithmName]::SHA1, $PKCS1)
    $hex = New-Tlv '30' ([Convert]::ToHexString($tbs)), $ALG_SHA1_RSA, (New-Tlv '03' ('00' + [Convert]::ToHexString($signature)))
    Write-Output -NoEnumerate ([Convert]::FromHexString($hex))
}

function New-EkuExtension([string[]]$Oids, [bool]$Critical) {
    $collection = New-Object Security.Cryptography.OidCollection
    foreach ($o in $Oids) { $null = $collection.Add([Security.Cryptography.Oid]::new($o)) }
    New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $collection, $Critical
}

# x0 variant issued by the TSA CA; the defaults reproduce the extensions of cert-tsa.der.
function New-TsaVariant {
    param([byte[]]$Serial, $Key = $tsaKey, [string]$KeyUsage = 'DigitalSignature',
        [string[]]$Eku = @($OID_KP_TIME_STAMPING), [bool]$EkuCritical = $true, [switch]$NoEku)
    $extensions = @((New-KeyUsage $KeyUsage))
    if (-not $NoEku) { $extensions += New-EkuExtension $Eku $EkuCritical }
    $extensions += New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'
    New-TestCertificate -Subject $TSA_NAME -Key $Key -IssuerName $caCert.SubjectName -IssuerKey $caKey -IssuerCert $caCert `
        -NotBefore '2026-02-01T00:00:00Z' -NotAfter '2031-02-01T00:00:00Z' -Serial $Serial -Extensions $extensions
}

# x1 variant issued by the root CA with the TSA CA key and name.
function New-CaVariant {
    param([byte[]]$Serial, [string]$NotBefore = '2026-01-01T00:00:00Z', [switch]$NoBasicConstraints,
        [object[]]$Extra = @(), [string]$KeyUsage = 'KeyCertSign, CrlSign', $Cdp = $null)
    $extensions = @()
    if (-not $NoBasicConstraints) {
        $extensions += New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $true, 0, $true
    }
    $extensions += New-KeyUsage $KeyUsage
    if ($Cdp) { $extensions += $Cdp } else { $extensions += New-CrlDistributionPoint 'http://pqc-ers-test.invalid/root-ca.crl' }
    $extensions += $Extra
    New-TestCertificate -Subject $CA_NAME -Key $caKey -IssuerName $rootCert.SubjectName -IssuerKey $rootKey -IssuerCert $rootCert `
        -NotBefore $NotBefore -NotAfter '2036-01-01T00:00:00Z' -Serial $Serial -Extensions $extensions
}

$X0_STANDARD = 'keyUsage critical digitalSignature; extKeyUsage critical id-kp-timeStamping only'
$X1_STANDARD = 'basicConstraints critical cA pathLen 0; keyUsage critical keyCertSign, cRLSign'

function Get-CertFacts([string]$Kind, [string]$Subject, [string]$Serial, [string]$Validity, [string]$Key, [string]$Extensions) {
    # A variant with its own distribution point describes it in $Extensions; it has no other.
    $cdp = if ($Extensions.Contains('cRLDistributionPoints')) { '' } else { '; cRLDistributionPoints' }
    @("kind: $Kind", "subject: $Subject", "serialNumber: $Serial", "validity: $Validity", "key: $Key",
        "extensions: subjectKeyIdentifier; authorityKeyIdentifier; $Extensions$cdp")
}

# Token serial numbers continue after 0106; the nonce follows the serial number.
$script:nextTokenSerial = 0x0107
# -SameSerial reuses the TSTInfo serial number and nonce of the previous token (for a positive
# control that differs from its case only in the intended change); without it, the next ones.
function Write-VariantToken {
    param([string]$Name, [hashtable]$TokenArgs = @{}, [hashtable]$FactArgs = @{}, [string]$Rules, [string]$Vectors,
        [string]$ImprintHex = $t5.Root, [switch]$SameSerial)
    if (-not $SameSerial) {
        $script:lastTokenSerial = $script:nextTokenSerial
        $script:nextTokenSerial++
    }
    $serial = '{0:x4}' -f $script:lastTokenSerial
    $nonce = '1b0100000000' + ('{0:x4}' -f (0xc0de + $script:lastTokenSerial - 0x0101))
    $bytes = New-SignedToken -ImprintHex $ImprintHex -SerialHex $serial -NonceHex $nonce @TokenArgs
    $script:lastToken = $bytes
    # -FactArgs override the default facts, e.g. the Imprint of a token over another root.
    $facts = @{ Imprint = $imprint5; Serial = $serial; Nonce = $nonce }
    foreach ($key in $FactArgs.Keys) { $facts[$key] = $FactArgs[$key] }
    Write-Artefact $Name $bytes -Facts (Get-TokenFacts @facts) -Rules $Rules -Vectors $Vectors
}

# K4/K5: x0 variants with wrong extensions, each with its own token.
$tsaVariants = @{}
$x0Validity = '2026-02-01T00:00:00Z .. 2031-02-01T00:00:00Z'
foreach ($v in @(
        @{ Name = 'eku-missing'; Serial = 0x11; Args = @{ NoEku = $true }; Ext = 'keyUsage critical digitalSignature; no extKeyUsage';
            Rules = 'K4 (Missing)'; Vectors = 'err-eku-fehlt' },
        @{ Name = 'eku-not-critical'; Serial = 0x12; Args = @{ EkuCritical = $false }; Ext = 'keyUsage critical digitalSignature; extKeyUsage NOT critical, id-kp-timeStamping only';
            Rules = 'K4 (NotCritical)'; Vectors = 'err-eku-unkritisch' },
        @{ Name = 'eku-additional'; Serial = 0x13; Args = @{ Eku = @($OID_KP_TIME_STAMPING, $OID_KP_SERVER_AUTH) }; Ext = 'keyUsage critical digitalSignature; extKeyUsage critical id-kp-timeStamping and id-kp-serverAuth';
            Rules = 'K4 (NotExclusive)'; Vectors = 'err-eku-weitere' },
        @{ Name = 'eku-wrong'; Serial = 0x14; Args = @{ Eku = @($OID_KP_SERVER_AUTH) }; Ext = 'keyUsage critical digitalSignature; extKeyUsage critical id-kp-serverAuth only';
            Rules = 'K4 (Missing: id-kp-timeStamping absent)'; Vectors = 'err-eku-falsch' },
        @{ Name = 'ku-key-encipherment'; Serial = 0x15; Args = @{ KeyUsage = 'KeyEncipherment' }; Ext = 'keyUsage critical keyEncipherment only; extKeyUsage critical id-kp-timeStamping only';
            Rules = 'K5'; Vectors = 'err-ku' })) {
    $tsaArgs = $v.Args
    $cert = New-TsaVariant -Serial ([byte[]](0x10, $v.Serial)) @tsaArgs
    $tsaVariants[$v.Name] = $cert
    $certFile = "cert-tsa-$($v.Name).der"
    Write-Artefact $certFile $cert.RawData `
        -Facts (Get-CertFacts 'certificate, x0 variant, issued by cert-tsa-ca.der' $TSA_NAME ('10{0:x2}' -f $v.Serial) $x0Validity 'RSA-2048 (key of cert-tsa.der); signature: sha256WithRSAEncryption' $v.Ext) `
        -Rules $v.Rules -Vectors $v.Vectors
    Write-VariantToken "token-tsa-$($v.Name).der" -TokenArgs @{ SignerCert = $cert } `
        -FactArgs @{ SignerFile = $certFile; Certificates = "$certFile, cert-tsa-ca.der" } -Rules $v.Rules -Vectors $v.Vectors
}

# K3: signature and signing certificate.
Write-Artefact 'token-signature-invalid.der' (Switch-LastBit $tokenMain) `
    -Facts @('kind: token-main.der with the lowest bit of the last signature byte flipped') `
    -Rules 'K3 (TsaSignatureInvalid)' -Vectors 'err-signatur'

$messageDigestAttr = '06092a864886f70d01090431220420'   # messageDigest, SET, OCTET STRING (32)
Write-Artefact 'token-message-digest-invalid.der' (Switch-BitAfter $tokenMain $messageDigestAttr) `
    -Facts @('kind: token-main.der with the lowest bit of the first messageDigest byte flipped',
        'note: the signature over signedAttrs is therefore invalid too; K2 is checked before K3') `
    -Rules 'K2 (MessageDigestMismatch)' -Vectors 'err-message-digest'

Write-VariantToken 'token-no-signing-certificate.der' -TokenArgs @{ NoEss = $true } `
    -FactArgs @{ SignedAttrs = 'contentType, messageDigest (no signingCertificate or signingCertificateV2)' } `
    -Rules 'K3 (SigningCertificateAttributeMissing)' -Vectors 'err-ohne-signing-cert'

$sameKeyCert = New-TsaVariant -Serial ([byte[]](0x10, 0x16))
Write-Artefact 'cert-tsa-same-key.der' $sameKeyCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant with the key of cert-tsa.der, issued by cert-tsa-ca.der' $TSA_NAME '1016' $x0Validity 'RSA-2048 (key of cert-tsa.der); signature: sha256WithRSAEncryption' $X0_STANDARD) `
    -Rules 'K3 (SigningCertificateMismatch)' -Vectors 'ind-zertifikat-getauscht'
# Same TSTInfo as token-main, so signedAttrs and signature are identical; only the
# certificate and the signer identifier are swapped.
$swapped = New-SignedToken -ImprintHex $t5.Root -SerialHex '0101' -NonceHex '1b0100000000c0de' `
    -SignerCert $sameKeyCert -EssCert $tsaCert
$mainHex = [Convert]::ToHexString($tokenMain)
if ([Convert]::ToHexString($swapped).Substring($swapped.Length * 2 - 512) -ne $mainHex.Substring($mainHex.Length - 512)) {
    throw 'The swapped token must keep the signature of token-main'
}
Write-Artefact 'token-signing-certificate-swapped.der' $swapped `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0101' -Nonce '1b0100000000c0de' -SignerFile 'cert-tsa-same-key.der' `
        -Certificates 'cert-tsa-same-key.der, cert-tsa-ca.der' -EssFile 'cert-tsa.der (not the signer certificate)' `
        -Notes 'TSTInfo, signedAttrs and signature equal those of token-main.der') `
    -Rules 'K3 (SigningCertificateMismatch)' -Vectors 'ind-zertifikat-getauscht'

# K1: two signers.
Write-VariantToken 'token-two-signers.der' -TokenArgs @{ SecondDigestOid = $SHA384_OID } `
    -FactArgs @{ Notes = @('two SignerInfos for cert-tsa.der: digestAlgorithm SHA-256 and SHA-384') } `
    -Rules 'K1 (SignerCount)' -Vectors 'err-zwei-signer'

# P2: algorithms that are supported but not allowed.
$rsa1024Cert = New-TsaVariant -Serial ([byte[]](0x10, 0x17)) -Key $tsaRsa1024Key
Write-Artefact 'cert-tsa-rsa1024.der' $rsa1024Cert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant, issued by cert-tsa-ca.der' $TSA_NAME '1017' $x0Validity 'RSA-1024 (own test key); signature: sha256WithRSAEncryption' $X0_STANDARD) `
    -Rules 'P2 (RSA below 2048 bits)' -Vectors 'ind-rsa-1024'
Write-VariantToken 'token-tsa-rsa1024.der' -TokenArgs @{ SignerCert = $rsa1024Cert; SignerKey = $tsaRsa1024Key } `
    -FactArgs @{ SignerFile = 'cert-tsa-rsa1024.der'; Certificates = 'cert-tsa-rsa1024.der, cert-tsa-ca.der' } `
    -Rules 'P2 (RSA below 2048 bits)' -Vectors 'ind-rsa-1024'

# P1: sha1WithRSAEncryption in the path.
$sha1Bytes = ConvertTo-Sha1Certificate (New-TsaVariant -Serial ([byte[]](0x10, 0x18))) $caKey
$sha1Cert = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate($sha1Bytes)
Write-Artefact 'cert-tsa-sha1.der' $sha1Bytes `
    -Facts (Get-CertFacts 'certificate, x0 variant, issued by cert-tsa-ca.der' $TSA_NAME '1018' $x0Validity 'RSA-2048 (key of cert-tsa.der); signature: sha1WithRSAEncryption' $X0_STANDARD) `
    -Rules 'P1 in the path (sha1WithRSAEncryption, G-28; hint of the diagnostic run)' -Vectors 'ind-sha1-signatur'
Write-VariantToken 'token-tsa-sha1.der' -TokenArgs @{ SignerCert = $sha1Cert } `
    -FactArgs @{ SignerFile = 'cert-tsa-sha1.der'; Certificates = 'cert-tsa-sha1.der, cert-tsa-ca.der' } `
    -Rules 'P1 in the path (sha1WithRSAEncryption, G-28; hint of the diagnostic run)' -Vectors 'ind-sha1-signatur'

# Z1/G3: x1 variants; each token carries x0 and only the variant as x1.
$x1Variants = @(
    @{ Name = 'signature-invalid'; Bytes = (Switch-LastBit $caCert.RawData); Serial = '1002'; Validity = '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z';
        Ext = "$X1_STANDARD (as cert-tsa-ca.der)"; Note = 'cert-tsa-ca.der with the lowest bit of the last signature byte flipped';
        Rules = 'Z1 (path refused: SignatureInvalid, index 1)'; Vectors = 'ind-zwischen-signatur, ind-path-many-candidates, ind-two-anchors-rejected-*' },
    @{ Name = 'not-ca'; Bytes = (New-CaVariant -Serial ([byte[]](0x10, 0x21)) -NoBasicConstraints).RawData; Serial = '1021'; Validity = '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z';
        Ext = 'no basicConstraints; keyUsage critical keyCertSign, cRLSign'; Note = $null;
        Rules = 'Z1 (path refused: NotACaCertificate, index 1)'; Vectors = 'ind-kein-ca' },
    @{ Name = 'unknown-critical-extension'; Serial = '1022'; Validity = '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z';
        Bytes = (New-CaVariant -Serial ([byte[]](0x10, 0x22)) -Extra @((New-Object "$X509.X509Extension" -ArgumentList '2.999.30.1', ([byte[]](0x05, 0x00)), $true))).RawData;
        Ext = "$X1_STANDARD; critical extension 2.999.30.1 (value NULL)"; Note = $null;
        Rules = 'Z1 (path refused: UnsupportedCriticalExtension, index 1)'; Vectors = 'ind-kritische-erweiterung' },
    @{ Name = 'not-yet-valid'; Serial = '1023'; Validity = '2027-02-01T00:00:00Z .. 2036-01-01T00:00:00Z (after T_ref)';
        Bytes = (New-CaVariant -Serial ([byte[]](0x10, 0x23)) -NotBefore '2027-02-01T00:00:00Z').RawData;
        Ext = $X1_STANDARD; Note = $null;
        Rules = 'G3 (path refused: NotYetValid, index 1)'; Vectors = 'ind-ca-noch-nicht-gueltig' })
foreach ($v in $x1Variants) {
    $certFile = "cert-tsa-ca-$($v.Name).der"
    $facts = Get-CertFacts 'certificate, x1 variant with the TSA CA key and name, issued by cert-root-ca.der' $CA_NAME $v.Serial $v.Validity 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' $v.Ext
    if ($v.Note) { $facts += "note: $($v.Note)" }
    Write-Artefact $certFile $v.Bytes -Facts $facts -Rules $v.Rules -Vectors $v.Vectors
    $variant = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate([byte[]]$v.Bytes)
    Write-VariantToken "token-ca-$($v.Name).der" -TokenArgs @{ ExtraCerts = @($variant) } `
        -FactArgs @{ Certificates = "cert-tsa.der, $certFile (instead of cert-tsa-ca.der)" } -Rules $v.Rules -Vectors $v.Vectors
}

# Z3: second path. A cross root issues an expired certificate for the TSA CA key and name.
$CROSS_ROOT_NAME = 'CN=pqc-ers Test Cross Root CA, O=pqc-ers Test PKI'
$crossRootCert = New-TestCertificate -Subject $CROSS_ROOT_NAME -Key $crossRootKey `
    -IssuerName (New-Object "$X509.X500DistinguishedName" -ArgumentList $CROSS_ROOT_NAME) -IssuerKey $crossRootKey `
    -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2046-01-01T00:00:00Z' -Serial ([byte[]](0x20, 0x01)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $false, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'))
# Without cRLDistributionPoints the cross certificate is shorter than cert-tsa-ca.der and
# therefore comes first in the DER-sorted certificates of the token (checked below).
$crossCaCert = New-TestCertificate -Subject $CA_NAME -Key $caKey `
    -IssuerName $crossRootCert.SubjectName -IssuerKey $crossRootKey -IssuerCert $crossRootCert `
    -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2026-12-31T00:00:00Z' -Serial ([byte[]](0x20, 0x02)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $true, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'))
Write-Artefact 'cert-cross-root-ca.der' $crossRootCert.RawData -Facts @(
    'kind: certificate, self-signed, second trust anchor',
    "subject: $CROSS_ROOT_NAME", 'serialNumber: 2001', 'validity: 2026-01-01T00:00:00Z .. 2046-01-01T00:00:00Z',
    'key: RSA-2048 (own test key); signature: sha256WithRSAEncryption',
    'extensions: subjectKeyIdentifier; basicConstraints critical cA; keyUsage critical keyCertSign, cRLSign') `
    -Rules 'Z3 (anchor of the first, invalid path)' -Vectors 'ok-zweiter-pfad (store: cert-cross-root-ca.der, then cert-root-ca.der), ind-two-anchors-rejected-*'
Write-Artefact 'cert-tsa-ca-cross.der' $crossCaCert.RawData `
    -Facts @('kind: certificate, x1 variant (cross certificate) with the TSA CA key and name, issued by cert-cross-root-ca.der',
        "subject: $CA_NAME", 'serialNumber: 2002', 'validity: 2026-01-01T00:00:00Z .. 2026-12-31T00:00:00Z (expired at T_ref)',
        'key: RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption',
        "extensions: subjectKeyIdentifier; authorityKeyIdentifier; $X1_STANDARD; no cRLDistributionPoints") `
    -Rules 'Z3 (path to cert-cross-root-ca.der refused: x1 expired)' -Vectors 'ok-zweiter-pfad, ind-two-anchors-rejected-*'
Write-VariantToken 'token-second-path.der' -TokenArgs @{ ExtraCerts = @($caCert, $crossCaCert) } `
    -FactArgs @{ Certificates = 'cert-tsa.der, cert-tsa-ca.der, cert-tsa-ca-cross.der (DER-sorted SET: the cross certificate precedes cert-tsa-ca.der)' } `
    -Rules 'Z3 (first path via cert-tsa-ca-cross.der is invalid, second via cert-tsa-ca.der is valid)' -Vectors 'ok-zweiter-pfad'
$secondPathHex = [Convert]::ToHexString($script:lastToken)
if ((Get-Offset $secondPathHex ([Convert]::ToHexString($crossCaCert.RawData))) -gt (Get-Offset $secondPathHex ([Convert]::ToHexString($caCert.RawData)))) {
    throw 'The cross certificate must precede cert-tsa-ca.der in token-second-path.der'
}

# P1: unknown algorithms.
Write-VariantToken 'token-unknown-hash.der' -TokenArgs @{ HashOid = '2.999.20.2' } `
    -FactArgs @{ HashAlg = 'unknown OID 2.999.20.2 (with NULL parameters)' } `
    -Rules 'P1 (Unsupported, hashtree = None)' -Vectors 'ind-unbekannter-hash'
# 2.999.20.1.2.3.4.5.6 has the encoded length of rsaEncryption, so no length changes.
$signerAlg = '300d06092a864886f70d010101050004820100'      # rsaEncryption, NULL parameters
$unknownAlg = '300d0609883714010203040506050004820100'
Write-Artefact 'token-unknown-signature-algorithm.der' (Edit-UniqueHex $tokenMain $signerAlg $unknownAlg) `
    -Facts @('kind: token-main.der with SignerInfo.signatureAlgorithm rsaEncryption replaced by the unknown OID 2.999.20.1.2.3.4.5.6 (NULL parameters kept)',
        'note: signature value unchanged') `
    -Rules 'P1 (Unsupported)' -Vectors 'ind-unbekanntes-verfahren'

# W1: CRL with an invalid signature (crl-ca-current.der with one bit flipped).
$crlCurrent = New-TestCrl $caCert $caKey 5 '2027-01-10T00:00:00Z' '2027-01-20T00:00:00Z' @()
Write-Artefact 'crl-ca-current-signature-invalid.der' (Switch-LastBit $crlCurrent) `
    -Facts @('kind: crl-ca-current.der with the lowest bit of the last signature byte flipped') `
    -Rules 'W1 (RevocationDataUnverifiable)' -Vectors 'ind-crl-signatur'

# K1 variants. eContent of the unsigned variants is the TSTInfo of token-main.der.
$mainTstInfo = New-TstInfo -ImprintHex $t5.Root -SerialHex '0101' -NonceHex '1b0100000000c0de'
$mainTstHex = [Convert]::ToHexString($mainTstInfo).ToLowerInvariant()
Write-Artefact 'token-no-signer.der' (Set-TokenSigners $tokenMain @()) `
    -Facts @('kind: token-main.der with an empty signerInfos SET (unsigned field)') `
    -Rules 'K1 (SignerCount)' -Vectors 'err-k1-no-signer'
Write-Artefact 'token-not-signed-data.der' ([Convert]::FromHexString(
        (New-Tlv '30' $OID_DATA, (New-Tlv 'a0' (New-Tlv '04' $mainTstHex))))) `
    -Facts @('kind: ContentInfo id-data with the TSTInfo of token-main.der as OCTET STRING; no signature') `
    -Rules 'K1 (NotSignedData)' -Vectors 'err-k1-not-signed-data'
Write-VariantToken 'token-wrong-econtent-type.der' -TokenArgs @{ ContentTypeOid = '1.2.840.113549.1.7.1' } `
    -FactArgs @{ Notes = @('eContentType id-data instead of id-ct-TSTInfo; contentType attribute id-data') } `
    -Rules 'K1 (WrongEContentType)' -Vectors 'err-k1-wrong-econtent-type'
Write-VariantToken 'token-missing-econtent.der' -TokenArgs @{ Detached = $true } `
    -FactArgs @{ Notes = @('detached signature: eContent absent') } `
    -Rules 'K1 (MissingEContent)' -Vectors 'err-k1-missing-econtent'
Write-VariantToken 'token-tstinfo-version-2.der' -TokenArgs @{ TstInfoVersion = 2 } `
    -FactArgs @{ Notes = @('TSTInfo.version 2') } `
    -Rules 'K1 (InvalidTstInfoVersion)' -Vectors 'err-k1-tstinfo-version'

# x0 not in the token: certificates holds only cert-tsa-ca.der (unsigned field).
Write-Artefact 'token-certificates-ca-only.der' (Set-TokenCertificates $tokenMain @($caCert)) `
    -Facts @('kind: token-main.der with certificates = cert-tsa-ca.der only (unsigned field)') `
    -Rules 'K3 (x0 from extra_certificates; TsaCertificateNotFound without it)' `
    -Vectors 'ok-tsa-certificate-in-extra-certificates, ind-tsa-certificate-not-found'

# K3: signing-certificate attribute variants.
$essV1 = 'signingCertificate (ESSCertID: certHash SHA-1 of cert-tsa.der, issuerSerial)'
$essV2 = 'signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial)'
Write-VariantToken 'token-ess-v1.der' -TokenArgs @{ NoEss = $true; EssV1 = $true } `
    -FactArgs @{ SignedAttrs = "contentType, messageDigest, $essV1" } `
    -Rules 'K3 (ESSCertID only)' -Vectors 'ok-ess-v1-only'
Write-VariantToken 'token-ess-v1-and-v2.der' -TokenArgs @{ EssV1 = $true } `
    -FactArgs @{ SignedAttrs = "contentType, messageDigest, $essV2, $essV1" } `
    -Rules 'K3 (both attributes, evaluated independently)' -Vectors 'ok-ess-v1-and-v2'
foreach ($hash in @('SHA384', 'SHA512')) {
    $bits = $hash.Substring(3)
    Write-VariantToken "token-ess-v2-sha$bits.der" -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert $hash) } `
        -FactArgs @{ SignedAttrs = "contentType, messageDigest, signingCertificateV2 (hashAlgorithm SHA-$bits without parameters, certHash SHA-$bits of cert-tsa.der, issuerSerial)" } `
        -Rules "K3 (ESSCertIDv2 with SHA-$bits)" -Vectors "ok-ess-v2-sha$bits"
}
Write-VariantToken 'token-ess-wrong-issuer-serial.der' -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -SerialHex '7fff') } `
    -FactArgs @{ SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial with serial number 7fff instead of 1003)' } `
    -Rules 'K3 (SigningCertificateMismatch)' -Vectors 'err-ess-wrong-issuer-serial'
$sha256WithInteger = New-Tlv '30' '0609608648016503040201', '020100'
Write-VariantToken 'token-ess-v2-invalid-parameters.der' -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -AlgHex $sha256WithInteger) } `
    -FactArgs @{ SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (hashAlgorithm SHA-256 with parameters INTEGER 0, certHash SHA-256 of cert-tsa.der, issuerSerial)' } `
    -Rules 'K3 / shared AlgorithmIdentifier rule (AlgorithmParameters)' -Vectors 'err-ess-v2-invalid-parameters'

# K2: signer without signedAttrs, assembled from TLVs. The signature (RSASSA-PKCS1-v1_5 with
# SHA-256) is computed over the TSTInfo itself (RFC 5652, Section 5.4).
$plainTst = New-TstInfo -ImprintHex $t5.Root -SerialHex '01ff' -NonceHex '1b0100000000c1ff'
$plainSignature = $tsaKey.SignData([byte[]]$plainTst, $HASH_SHA256, $PKCS1)
$tsaIssuerAndSerial = New-Tlv '30' ([Convert]::ToHexString($tsaCert.IssuerName.RawData)), (New-Tlv '02' ([Convert]::ToHexString($tsaCert.SerialNumberBytes.ToArray())))
$plainSigner = New-Tlv '30' '020101', $tsaIssuerAndSerial, $ALG_SHA256, $RSA_NULL_PARAMS, (New-Tlv '04' ([Convert]::ToHexString($plainSignature)))
$plainEncap = New-Tlv '30' '060b2a864886f70d0109100104', (New-Tlv 'a0' (New-Tlv '04' ([Convert]::ToHexString($plainTst))))
$plainCerts = New-SortedSet 'a0' @([Convert]::ToHexString($tsaCert.RawData).ToLowerInvariant(), [Convert]::ToHexString($caCert.RawData).ToLowerInvariant())
$plainSignedData = New-Tlv '30' '020103', (New-Tlv '31' $ALG_SHA256), $plainEncap, $plainCerts, (New-Tlv '31' $plainSigner)
Write-Artefact 'token-no-signed-attributes.der' ([Convert]::FromHexString((New-Tlv '30' $OID_SIGNED_DATA, (New-Tlv 'a0' $plainSignedData)).ToLowerInvariant())) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '01ff' -Nonce '1b0100000000c1ff' -SignedAttrs 'absent' `
        -Notes @('assembled from TLVs: SignedData version 3, digestAlgorithm SHA-256 without parameters, signature over the DER TSTInfo')) `
    -Rules 'K2 (SignedAttributesMissing; RFC 5652, Section 5.3)' -Vectors 'err-signed-attributes-absent'

# .NET encoding: rsaEncryption without the NULL parameters required by RFC 3370, Section 3.2.
Write-VariantToken 'token-rsa-encryption-without-null.der' -TokenArgs @{ KeepSignerAlgorithm = $true } `
    -FactArgs @{ Notes = @('SignerInfo.signatureAlgorithm rsaEncryption without parameters, as SignedCms writes it') } `
    -Rules 'shared AlgorithmIdentifier rule (NullParametersAbsent, indeterminate)' -Vectors 'ind-rsa-encryption-without-null'

# Z2: the root certificate is embedded in the token (unsigned field),
# but only cert-cross-root-ca.der is a trust anchor.
Write-Artefact 'token-certificates-with-root.der' (Set-TokenCertificates $tokenMain @($tsaCert, $caCert, $rootCert)) `
    -Facts @('kind: token-main.der with certificates = cert-tsa.der, cert-tsa-ca.der, cert-root-ca.der (unsigned field)') `
    -Rules 'Z2 (a certificate in the record is never a trust anchor); G-08 (anchor embedded)' -Vectors 'ind-anchor-only-in-record, ok-anchor-in-token'

# Z3/K7: two valid paths. The cross root also issues a valid certificate for the TSA CA key
# and name; the token holds only x0. Neither the order of the extra certificates nor the
# order in the record may change the result: K7 selects the anchors, their store order the path.
$crossCaValidCert = New-TestCertificate -Subject $CA_NAME -Key $caKey `
    -IssuerName $crossRootCert.SubjectName -IssuerKey $crossRootKey -IssuerCert $crossRootCert `
    -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2036-01-01T00:00:00Z' -Serial ([byte[]](0x20, 0x03)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $true, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'))
Write-Artefact 'cert-tsa-ca-cross-valid.der' $crossCaValidCert.RawData `
    -Facts @('kind: certificate, x1 variant (cross certificate) with the TSA CA key and name, issued by cert-cross-root-ca.der',
        "subject: $CA_NAME", 'serialNumber: 2003', 'validity: 2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z (valid at T_ref)',
        'key: RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption',
        "extensions: subjectKeyIdentifier; authorityKeyIdentifier; $X1_STANDARD; no cRLDistributionPoints") `
    -Rules 'Z3, K7 (second valid path, to cert-cross-root-ca.der)' `
    -Vectors 'ok-two-paths-policy-ca-first, ok-two-paths-policy-cross-first, ok-two-anchors-store-order-ca-first, ok-two-anchors-store-order-cross-first'
Write-Artefact 'crl-cross-root-current.der' (New-TestCrl $crossRootCert $crossRootKey 101 '2027-01-10T00:00:00Z' '2027-02-10T00:00:00Z' @()) `
    -Facts @('kind: CRL v2, issued by cert-cross-root-ca.der', 'crlNumber: 101',
        'thisUpdate: 2027-01-10T00:00:00Z', 'nextUpdate: 2027-02-10T00:00:00Z', 'revokedCertificates: none') `
    -Rules 'W1 for x1 = cert-tsa-ca-cross-valid.der (current at T_ref)' `
    -Vectors 'ok-two-anchors-store-order-ca-first, ok-two-anchors-store-order-cross-first'
Write-Artefact 'token-certificates-tsa-only.der' (Set-TokenCertificates $tokenMain @($tsaCert)) `
    -Facts @('kind: token-main.der with certificates = cert-tsa.der only (unsigned field)') `
    -Rules 'Z3, K7 (the path candidates come from the extra certificates)' `
    -Vectors 'ok-two-paths-*, ok-two-anchors-store-order-*, ind-path-unknown-signature-algorithm'

# L5: a decoy with the issuer and serial number of cert-tsa.der (same subject and key, other
# notAfter). The signer identifier names both; x0 is the candidate whose hash matches the signed
# ESSCertIDv2.
$tsaDuplicateCert = New-TestCertificate -Subject $TSA_NAME -Key $tsaKey `
    -IssuerName $caCert.SubjectName -IssuerKey $caKey -IssuerCert $caCert `
    -NotBefore '2026-02-01T00:00:00Z' -NotAfter '2030-02-01T00:00:00Z' -Serial ([byte[]](0x10, 0x03)) `
    -Extensions @(
        (New-KeyUsage 'DigitalSignature'),
        (New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true),
        (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))
Write-Artefact 'cert-tsa-duplicate-serial.der' $tsaDuplicateCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant with the issuer, serial number, subject and key of cert-tsa.der, issued by cert-tsa-ca.der' `
        $TSA_NAME '1003 (as cert-tsa.der)' '2026-02-01T00:00:00Z .. 2030-02-01T00:00:00Z (differs from cert-tsa.der)' `
        'RSA-2048 (key of cert-tsa.der); signature: sha256WithRSAEncryption' $X0_STANDARD) `
    -Rules 'L5 (decoy: named by the signer identifier, but not by ESSCertIDv2)' `
    -Vectors ('ok-tsa-certificate-decoy-first-in-token, ok-tsa-certificate-decoy-first-in-extra, ok-tsa-certificate-token-before-extra, ind-tsa-certificate-decoy-only, ' +
        'ind-ess-contradiction-* (named by one of the two signing-certificate attributes)')
# The decoy sorts before cert-tsa.der in the DER SET (notAfter 2030 < 2031), checked below.
Write-Artefact 'token-certificates-decoy.der' (Set-TokenCertificates $tokenMain @($tsaDuplicateCert, $tsaCert, $caCert)) `
    -Facts @('kind: token-main.der with certificates = cert-tsa-duplicate-serial.der, cert-tsa.der, cert-tsa-ca.der (unsigned field; DER-sorted, the decoy first)') `
    -Rules 'L5 (a decoy inserted into the unsigned certificates field)' -Vectors 'ok-tsa-certificate-decoy-first-in-token'
$decoyHex = [Convert]::ToHexString($script:artefacts['token-certificates-decoy.der'])
if ((Get-Offset $decoyHex ([Convert]::ToHexString($tsaDuplicateCert.RawData))) -gt (Get-Offset $decoyHex ([Convert]::ToHexString($tsaCert.RawData)))) {
    throw 'The decoy must precede cert-tsa.der in token-certificates-decoy.der'
}

# x0 signed by the TSA CA with RSASSA-PSS in the profile's form; and an x1 variant whose
# signature algorithm OID is unknown (P1, diagnostic run).
# RSASSA-PSS uses a random salt, so a new signature would change on every run. The certificate
# was made once with New-TestCertificate (serial 1019, x0 extensions, validity of cert-tsa.der,
# key of cert-tsa.der) and X509SignatureGenerator.CreateForRSA($caKey, RSASignaturePadding.Pss),
# and is embedded here. Each run checks its PSS signature with the TSA CA key and its fields.
$CERT_TSA_PSS = @'
MIID8DCCAqigAwIBAgICEBkwPQYJKoZIhvcNAQEKMDCgDTALBglghkgBZQMEAgGhGjAYBgkqhkiG9w0BAQgwCwYJYIZIAWUDBAIB
ogMCASAwOTEZMBcGA1UEChMQcHFjLWVycyBUZXN0IFBLSTEcMBoGA1UEAxMTcHFjLWVycyBUZXN0IFRTQSBDQTAeFw0yNjAyMDEw
MDAwMDBaFw0zMTAyMDEwMDAwMDBaMDYxGTAXBgNVBAoTEHBxYy1lcnMgVGVzdCBQS0kxGTAXBgNVBAMTEHBxYy1lcnMgVGVzdCBU
U0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCdcPBTZGSbMj2eUOinaIh7UKYc2Vtdl6dEDEqBmorQ1gs5bDcF18vs
NMIsjrq4I3u0SKlB1CQngTg+TB6MngV+Q1cUDheXKil0QACkvfNaTZuL9N2yn4IK4mjep2w7vU3+96mTMyXGkf7l0aI3bdmEgxQ+
X65rclV36S+RhRCmoJ063tKZYNQN2r1sVYZEtvcym2VgS+PUFfIFMz9RLvsSUyO7g7iw2iUd4m7kb/p94RCD02Dmght2XBbi8tXm
4CnEdTVjWV7PZQj3vWX4yROdajAsL1hRiBEy/pR1QFFgzcGIierUHD4Cqd+wnVBjPBWTI7s/vU5+Jt/6dceANbEJAgMBAAGjgaQw
gaEwHQYDVR0OBBYEFDJI7J8b4HFuTC8SFob1AwW28++2MB8GA1UdIwQYMBaAFEIRVzJSiyQe9JTpZjm4VSjjhQeFMA4GA1UdDwEB
/wQEAwIHgDAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDA3BgNVHR8EMDAuMCygKqAohiZodHRwOi8vcHFjLWVycy10ZXN0LmludmFs
aWQvdHNhLWNhLmNybDA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgGiAwIB
IAOCAQEAEgPE3cPAupAWkCWfETWwHn7D4ZjOS4nGBG/VmR6gPvqns3dnw+RGOprZ4e7zgvr9zUD6sPJHcrcd7vToSXG45EH6hXJc
q7D6h38WmtFx0rfel4cxSRcxC+/pK2AP1ctbOSnckgD2xnCkpsoM5dbggUstjP+VnWKNmBbm05cjEr1mDdYaVyMymU9v1KtQuU76
Af7lZNlyjtbggJmATRUaM0n4L5CLSkhtZoHz7X/HGgNirHrbZIv/Xmqgl/PPB2D7XX8pzwr1cNgO9OplwoQHeUMWyoWP6jkLUDpH
yuKhdaDMzL09swUNVkof7VAGM8WCuJjTq+g9YwsBmOD5rw1X6g==
'@
$tsaPssCert = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate(
    [Convert]::FromBase64String(($CERT_TSA_PSS -replace '\s', '')))
$pssReader = [System.Formats.Asn1.AsnReader]::new($tsaPssCert.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
$pssTbs = $pssReader.ReadEncodedValue().ToArray()
$null = $pssReader.ReadEncodedValue()
$pssUnused = 0
$pssSignature = $pssReader.ReadBitString([ref]$pssUnused)
if (-not $caKey.VerifyData($pssTbs, $pssSignature, $HASH_SHA256, [Security.Cryptography.RSASignaturePadding]::Pss) -or
    $tsaPssCert.Subject -ne $tsaCert.Subject -or $tsaPssCert.Issuer -ne $caCert.Subject -or
    $tsaPssCert.SerialNumber -ne '1019' -or
    [Convert]::ToHexString($tsaPssCert.PublicKey.EncodedKeyValue.RawData) -ne [Convert]::ToHexString($tsaCert.PublicKey.EncodedKeyValue.RawData)) {
    throw 'Embedded cert-tsa-pss.der does not match the TSA CA key or the expected fields'
}
Write-Artefact 'cert-tsa-pss.der' $tsaPssCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant with the key of cert-tsa.der, issued by cert-tsa-ca.der' $TSA_NAME '1019' $x0Validity `
        'RSA-2048 (key of cert-tsa.der); signature: id-RSASSA-PSS (SHA-256, MGF1 SHA-256, salt 32, as .NET writes it); made once and embedded in generate.ps1, because the PSS salt is random' $X0_STANDARD) `
    -Rules 'Z1 (RSASSA-PSS in the profile''s form, hash identifiers without parameters)' -Vectors 'ok-path-rsassa-pss'
Write-VariantToken 'token-tsa-pss.der' -TokenArgs @{ SignerCert = $tsaPssCert } `
    -FactArgs @{ SignerFile = 'cert-tsa-pss.der'; Certificates = 'cert-tsa-pss.der, cert-tsa-ca.der' } `
    -Rules 'Z1 (RSASSA-PSS in the path)' -Vectors 'ok-path-rsassa-pss'

# New variant tokens follow all earlier ones, so that the serial
# numbers of the earlier tokens stay the same.
# K3: signing-certificate-v2 with path restrictions (RFC 5035, Section 3): a further certificate
# identifier (evaluated) and policies (not supported).
# ESSCertIDv2 (RFC 5035, Section 4): certHash under Hash (.NET name) of Cert, hashAlgorithm AlgHex
# (omitted: SHA-256 by DEFAULT), issuerSerial of IssuerSerialOf (default: Cert; $null: omitted).
function Get-EssCertIdV2($Cert, [string]$Hash = 'SHA256', [string]$AlgHex, $IssuerSerialOf = $Cert) {
    $certHash = Get-HashHex $Cert.RawData $Hash
    New-Tlv '30' $AlgHex, (New-Tlv '04' $certHash), $(if ($IssuerSerialOf) { Get-IssuerSerial $IssuerSerialOf })
}
Write-VariantToken 'token-ess-v2-two-cert-ids.der' `
    -TokenArgs @{ EssV2Hex = (New-Tlv '30' (New-Tlv '30' (Get-EssCertIdV2 $tsaCert), (Get-EssCertIdV2 $caCert))) } `
    -FactArgs @{ Notes = @('signingCertificateV2: certs = ESSCertIDv2 of cert-tsa.der, then of cert-tsa-ca.der (SHA-256, issuerSerial); no policies') } `
    -Rules 'K3 (ESS path restriction: further certificate identifier, admits cert-tsa-ca.der)' -Vectors 'ok-ess-v2-path-ca'
Write-VariantToken 'token-ess-v2-policies.der' `
    -TokenArgs @{ EssV2Hex = (New-Tlv '30' (New-Tlv '30' (Get-EssCertIdV2 $tsaCert)), (New-Tlv '30' (New-Tlv '30' '0604551d2000'))) } `
    -FactArgs @{ Notes = @('signingCertificateV2: certs = ESSCertIDv2 of cert-tsa.der (SHA-256, issuerSerial); policies = one PolicyInformation anyPolicy (2.5.29.32.0)') } `
    -Rules 'K3 (ESS path restrictions: policies)' -Vectors 'ind-ess-v2-policies'
# G1-G3 boundaries: genTime at notBefore and at notAfter of cert-tsa.der.
$X0_NOT_BEFORE = '2026-02-01T00:00:00Z'
$X0_NOT_AFTER = '2031-02-01T00:00:00Z'
Write-VariantToken 'token-gentime-at-tsa-notbefore.der' -TokenArgs @{ GenTime = $X0_NOT_BEFORE } `
    -FactArgs @{ GenTime = "$X0_NOT_BEFORE (= notBefore of cert-tsa.der)" } `
    -Rules 'G2 (boundary genTime = notBefore(x0)), G3 (boundary T_ref = notBefore(x0))' `
    -Vectors 'ok-gentime-equals-tsa-notbefore, ok-tref-equals-tsa-notbefore'
Write-VariantToken 'token-gentime-at-tsa-notafter.der' -TokenArgs @{ GenTime = $X0_NOT_AFTER } `
    -FactArgs @{ GenTime = "$X0_NOT_AFTER (= notAfter of cert-tsa.der)" } `
    -Rules 'G1 (boundary genTime = T_ref), G2 (boundary genTime = notAfter(x0)), G3 (boundary T_ref = notAfter(x0))' `
    -Vectors 'ok-gentime-equals-tsa-notafter'
# K-1: K4 violation without an evaluable ESS binding. x0 (cert-tsa-eku-missing.der) is named only
# by the unsigned SignerIdentifier; the ESSCertIDv2 hash algorithm is the unknown OID 2.999.20.2.
$ekuMissing = $tsaVariants['eku-missing']
Write-VariantToken 'token-tsa-eku-missing-ess-unsupported-hash.der' `
    -TokenArgs @{ SignerCert = $ekuMissing; EssV2Hex = (Get-SigningCertificateV2 $ekuMissing -AlgHex (New-Tlv '30' '060488371402')) } `
    -FactArgs @{ SignerFile = 'cert-tsa-eku-missing.der'; Certificates = 'cert-tsa-eku-missing.der, cert-tsa-ca.der';
        SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (hashAlgorithm 2.999.20.2 without parameters, certHash SHA-256 of cert-tsa-eku-missing.der, issuerSerial)' } `
    -Rules 'K3 (no evaluable identifier), K4 (Missing) not bound' -Vectors 'ind-eku-missing-ess-not-evaluable'
# K1: TSTInfo extensions (RFC 3161, Section 2.4.2). ers-verify processes none: a critical one is
# indeterminate, a non-critical one is ignored and listed in the report. Example arc 2.999.30.
function New-TstExtensions([string]$Oid, [bool]$Critical) {
    $collection = New-Object "$X509.X509ExtensionCollection"
    $null = $collection.Add((New-Object "$X509.X509Extension" -ArgumentList $Oid, ([byte[]](0x05, 0x00)), $Critical))
    , $collection
}
Write-VariantToken 'token-tst-extension-critical.der' -TokenArgs @{ TstExtensions = (New-TstExtensions '2.999.30.1' $true) } `
    -FactArgs @{ Notes = @('TSTInfo extensions: 2.999.30.1 critical, extnValue NULL (0500)') } `
    -Rules 'K1 (critical TSTInfo extension not processed: Indeterminate)' -Vectors 'ind-tst-extension-critical'
Write-VariantToken 'token-tst-extension-non-critical.der' -TokenArgs @{ TstExtensions = (New-TstExtensions '2.999.30.2' $false) } `
    -FactArgs @{ Notes = @('TSTInfo extensions: 2.999.30.2 not critical, extnValue NULL (0500)') } `
    -Rules 'K1 (non-critical TSTInfo extension ignored and reported)' -Vectors 'ok-tst-extension-non-critical'
# K1: TSTInfo.tsa is the subject of x0 (O, then CN) with an invalid UTF8String of the same length
# in place of the CN value (a PrintableString). The first RDN matches, so an element-wise name comparison alone would only see unequal
# names (TsaNameNotConfirmed); complete decoding of TSTInfo refuses the token.
$tsaNameHex = [Convert]::ToHexString($tsaCert.SubjectName.RawData).ToLowerInvariant()
$cnText = [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes('pqc-ers Test TSA')).ToLowerInvariant()
$cnValue = New-Tlv '13' $cnText  # .NET encodes the names as PrintableString
$brokenCnValue = '0c10' + $cnText.Substring(0, $cnText.Length - 2) + 'ff'
$null = Get-Offset $tsaNameHex $cnValue
if (-not $tsaNameHex.EndsWith($cnValue)) { throw 'The CN must be the last RDN of the TSA name' }
$brokenTsaName = $tsaNameHex.Substring(0, $tsaNameHex.Length - $cnValue.Length) + $brokenCnValue
Write-VariantToken 'token-tsa-name-undecodable.der' -TokenArgs @{ TsaHex = (New-Tlv 'a4' $brokenTsaName) } `
    -FactArgs @{ Tsa = "directoryName O=pqc-ers Test PKI, then CN with the invalid UTF8String $brokenCnValue (last octet 0xff)" } `
    -Rules 'K1 (decode TSTInfo completely before K6)' -Vectors 'err-tsa-name-undecodable'
Write-Crl 'crl-ca-at-tsa-notbefore.der' ca 101 '2026-01-31T00:00:00Z' '2026-02-07T00:00:00Z' `
    -Rules 'W1 for x0 at T_ref = notBefore(x0)' -Vectors 'ok-tref-equals-tsa-notbefore'
Write-Crl 'crl-root-at-tsa-notbefore.der' root 101 '2026-01-31T00:00:00Z' '2026-02-28T00:00:00Z' `
    -Rules 'W1 for x1 at T_ref = notBefore(x0)' -Vectors 'ok-tref-equals-tsa-notbefore'
Write-Crl 'crl-ca-at-tsa-notafter.der' ca 102 '2031-01-31T00:00:00Z' '2031-02-07T00:00:00Z' `
    -Rules 'W1 for x0 at T_ref = notAfter(x0)' -Vectors 'ok-gentime-equals-tsa-notafter, ok-tref-equals-tsa-notafter'
Write-Crl 'crl-root-at-tsa-notafter.der' root 102 '2031-01-31T00:00:00Z' '2031-02-28T00:00:00Z' `
    -Rules 'W1 for x1 at T_ref = notAfter(x0)' -Vectors 'ok-gentime-equals-tsa-notafter, ok-tref-equals-tsa-notafter'
$caHex = [Convert]::ToHexString($caCert.RawData).ToLowerInvariant()
$sha256WithRsaOid = '06092a864886f70d01010b'
if (([regex]::Matches($caHex, $sha256WithRsaOid)).Count -ne 2) { throw 'cert-tsa-ca.der must name sha256WithRSAEncryption twice' }
Write-Artefact 'cert-tsa-ca-unknown-signature-algorithm.der' ([Convert]::FromHexString($caHex.Replace($sha256WithRsaOid, '0609883714010203040506'))) `
    -Facts @('kind: cert-tsa-ca.der with both signature algorithm OIDs (TBSCertificate.signature, signatureAlgorithm) replaced by 2.999.20.1.2.3.4.5.6',
        'note: same length; the signature value is unchanged') `
    -Rules 'Z1 (algorithm not served: PathNotVerifiable)' -Vectors 'ind-path-unknown-signature-algorithm'

# K2/K3: tokens assembled from TLVs with chosen signed attributes, signed with the key of
# cert-tsa.der (RSASSA-PKCS1-v1_5, SHA-256) over the DER SET OF the attributes (RFC 5652,
# Section 5.4). -TruncateSignature drops the last octet of the signature value; -SignatureHex
# replaces it; -EmptySignature leaves it empty.
$ATTR_CONTENT_TYPE = '06092a864886f70d010903'
$ATTR_MESSAGE_DIGEST = '06092a864886f70d010904'
$ATTR_SIGNING_CERTIFICATE_V2 = '060b2a864886f70d010910022f'
$ATTR_SIGNING_CERTIFICATE = '060b2a864886f70d010910020c'
$OID_CT_TST_INFO = '060b2a864886f70d0109100104'
# -DigestAlgHex and -SignatureAlgHex give SignerInfo.digestAlgorithm (also the only element of
# SignedData.digestAlgorithms) and SignerInfo.signatureAlgorithm; -CaCert the certificate
# embedded besides the signer's.
function Get-AttributeSet([string[]]$SignedAttrs) { New-SortedSet '31' ([string[]]@($SignedAttrs | ForEach-Object { $_.ToLowerInvariant() })) }
function New-AssembledToken {
    param([byte[]]$TstInfo, [string[]]$SignedAttrs, [switch]$TruncateSignature, [string]$SignatureHex, $SignerCert = $tsaCert,
        [string]$DigestAlgHex = $ALG_SHA256, [string]$SignatureAlgHex = $RSA_NULL_PARAMS, $CaCert = $caCert, [switch]$EmptySignature)
    $attrSet = Get-AttributeSet $SignedAttrs
    $signature = [Convert]::ToHexString($tsaKey.SignData([Convert]::FromHexString($attrSet), $HASH_SHA256, $PKCS1)).ToLowerInvariant()
    if ($TruncateSignature) { $signature = $signature.Substring(0, $signature.Length - 2) }
    if ($SignatureHex) { $signature = $SignatureHex }
    if ($EmptySignature) { $signature = '' }
    $issuerAndSerial = New-Tlv '30' ([Convert]::ToHexString($SignerCert.IssuerName.RawData)), (New-Tlv '02' ([Convert]::ToHexString($SignerCert.SerialNumberBytes.ToArray())))
    $signer = New-Tlv '30' '020101', $issuerAndSerial.ToLowerInvariant(), $DigestAlgHex, (Set-Tag $attrSet 'a0'), $SignatureAlgHex, (New-Tlv '04' $signature)
    $encap = New-Tlv '30' $OID_CT_TST_INFO, (New-Tlv 'a0' (New-Tlv '04' ([Convert]::ToHexString($TstInfo).ToLowerInvariant())))
    $certs = New-SortedSet 'a0' @([Convert]::ToHexString($SignerCert.RawData).ToLowerInvariant(), [Convert]::ToHexString($CaCert.RawData).ToLowerInvariant())
    $signedData = New-Tlv '30' '020103', (New-Tlv '31' $DigestAlgHex), $encap, $certs, (New-Tlv '31' $signer)
    [Convert]::FromHexString((New-Tlv '30' $OID_SIGNED_DATA, (New-Tlv 'a0' $signedData)))
}
# -DigestHex replaces the SHA-256 digest of the TSTInfo in messageDigest.
function Get-StandardAttributes([byte[]]$TstInfo, $SignerCert = $tsaCert, [string]$DigestHex) {
    $digest = if ($DigestHex) { $DigestHex } else { Get-HashHex $TstInfo }
    @((New-Attribute $ATTR_CONTENT_TYPE $OID_CT_TST_INFO),
        (New-Attribute $ATTR_MESSAGE_DIGEST (New-Tlv '04' $digest)),
        (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (Get-SigningCertificateV2 $SignerCert)))
}

# K3 (Indeterminate): an x0 whose RSA modulus is even (the modulus of cert-tsa.der with the
# lowest bit cleared; still 2048 bits). The profile accepts the key size, but no RSA key has an
# even modulus: the verifier cannot decode the key, which proves nothing about the signature.
$tsaKeyHex = [Convert]::ToHexString($tsaCert.PublicKey.EncodedKeyValue.RawData).ToLowerInvariant()
if (-not $tsaKeyHex.EndsWith('0203010001')) { throw 'cert-tsa.der must have the public exponent 65537' }
$lastModulusOctet = [Convert]::ToByte($tsaKeyHex.Substring($tsaKeyHex.Length - 12, 2), 16)
if (($lastModulusOctet -band 1) -ne 1) { throw 'The modulus of cert-tsa.der must be odd' }
$evenKeyHex = $tsaKeyHex.Substring(0, $tsaKeyHex.Length - 12) + ('{0:x2}' -f ($lastModulusOctet -bxor 1)) + '0203010001'
$evenKey = [Security.Cryptography.X509Certificates.PublicKey]::new($tsaCert.PublicKey.Oid,
    [Security.Cryptography.AsnEncodedData]::new([byte[]](0x05, 0x00)),
    [Security.Cryptography.AsnEncodedData]::new([Convert]::FromHexString($evenKeyHex)))
$evenRequest = New-Object "$X509.CertificateRequest" -ArgumentList $tsaCert.SubjectName, $evenKey, $HASH_SHA256, $PKCS1
$evenRequest.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $evenKey, $false))
$evenRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($caCert, $true, $false))
$evenRequest.CertificateExtensions.Add((New-KeyUsage 'DigitalSignature'))
$evenRequest.CertificateExtensions.Add((New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true))
$evenRequest.CertificateExtensions.Add((New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))
$tsaEvenCert = $evenRequest.Create($caCert.SubjectName,
    [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($caKey, $PKCS1),
    (Get-Utc '2026-02-01T00:00:00Z'), (Get-Utc '2031-02-01T00:00:00Z'), ([byte[]](0x10, 0x1a)))
Write-Artefact 'cert-tsa-even-modulus.der' $tsaEvenCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME '101a' $x0Validity `
        'RSA, 2048-bit modulus of cert-tsa.der with the lowest bit cleared (even, so not a valid RSA modulus), exponent 65537' $X0_STANDARD) `
    -Rules 'K3 (key not decodable: SignatureNotVerifiable)' -Vectors 'ind-signature-not-verifiable'
# As cert-tsa-even-modulus.der, without extKeyUsage (K4 violated, but the signature is not verifiable).
$evenEkuRequest = New-Object "$X509.CertificateRequest" -ArgumentList $tsaCert.SubjectName, $evenKey, $HASH_SHA256, $PKCS1
$evenEkuRequest.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $evenKey, $false))
$evenEkuRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($caCert, $true, $false))
$evenEkuRequest.CertificateExtensions.Add((New-KeyUsage 'DigitalSignature'))
$evenEkuRequest.CertificateExtensions.Add((New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))
$tsaEvenEkuMissingCert = $evenEkuRequest.Create($caCert.SubjectName,
    [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($caKey, $PKCS1),
    (Get-Utc '2026-02-01T00:00:00Z'), (Get-Utc '2031-02-01T00:00:00Z'), ([byte[]](0x10, 0x1b)))
Write-Artefact 'cert-tsa-even-modulus-eku-missing.der' $tsaEvenEkuMissingCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME '101b' $x0Validity `
        'RSA, the even modulus of cert-tsa-even-modulus.der, exponent 65537' 'keyUsage critical digitalSignature; no extKeyUsage') `
    -Rules 'K3 (SignatureNotVerifiable), K4 (Missing) not bound' -Vectors 'ind-eku-missing-signature-not-verifiable'

# Z1 (x0): authorityKeyIdentifier with keyIdentifier and authorityCertSerialNumber of
# cert-tsa-ca.der and an authorityCertIssuer whose directoryName has an invalid UTF8String in its
# second RDN. Bouncy Castle's path builder discards AKI decoding errors.
$brokenDirectoryName = New-Tlv 'a4' (New-Tlv '30' (New-Tlv '31' (New-Tlv '30' '0603550403', (New-Tlv '0c' '63726c'))),
    (New-Tlv '31' (New-Tlv '30' '060355040b', '0c0463726cff')))
$caSkiHex = ($caCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }).SubjectKeyIdentifier.ToLowerInvariant()
$badAkiHex = New-Tlv '30' (New-Tlv '80' $caSkiHex), (New-Tlv 'a1' $brokenDirectoryName), (New-Tlv '82' '1002')
$tsaBadAkiCert = New-TestCertificate -Subject $TSA_NAME -Key $tsaKey -IssuerName $caCert.SubjectName -IssuerKey $caKey `
    -NotBefore '2026-02-01T00:00:00Z' -NotAfter '2031-02-01T00:00:00Z' -Serial ([byte[]](0x10, 0x2a)) -Extensions @(
        (New-Object "$X509.X509Extension" -ArgumentList '2.5.29.35', ([Convert]::FromHexString($badAkiHex)), $false),
        (New-KeyUsage 'DigitalSignature'),
        (New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true),
        (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))
Write-Artefact 'cert-tsa-bad-aki.der' $tsaBadAkiCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME '102a' $x0Validity `
        'RSA-2048 (key of cert-tsa.der); signature: sha256WithRSAEncryption' `
        "$X0_STANDARD; authorityKeyIdentifier with keyIdentifier and authorityCertSerialNumber 1002 of cert-tsa-ca.der and authorityCertIssuer directoryName CN=crl, then an OU attribute with the invalid UTF8String 0c0463726cff") `
    -Rules 'Z1 (decode the extensions of x0 before path building)' -Vectors 'ind-tsa-bad-aki'

$assembledNote = 'assembled from TLVs: SignedData version 3, digestAlgorithm SHA-256 without parameters, signature over the DER SET OF signedAttrs'
# id-qt-unotice: a valid first notice number followed by NULL instead of INTEGER.
$noticeRef = New-Tlv '30' (New-Tlv '0c' '545341'), (New-Tlv '30' '020101', '0500')
$qualifier = New-Tlv '30' '06082b06010505070202', (New-Tlv '30' $noticeRef)
$badPolicies = New-Tlv '30' (New-Tlv '30' '060488370a01', (New-Tlv '30' $qualifier))
$essIds = New-Tlv '30' (Get-EssCertIdV2 $tsaCert)
# ESSCertID (RFC 2634, Section 5.4.1) of cert-tsa.der, as in Get-SigningCertificateV1.
$essV1Id = New-Tlv '30' (New-Tlv '04' ([Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($tsaCert.RawData)))), (Get-IssuerSerial $tsaCert)
if (-not (Get-SigningCertificateV1 $tsaCert).EndsWith($essV1Id)) { throw 'ESSCertID differs from Get-SigningCertificateV1' }
foreach ($v in @(
        @{ Name = 'token-content-type-repeated.der'; Serial = '020a'
            Attrs = { param($t, $std) @($std[0], $std[0], $std[1], $std[2]) }
            SignedAttrs = 'contentType twice (both id-ct-TSTInfo), messageDigest, signingCertificateV2'
            Rules = 'K2 (SignedAttributeRepeated; RFC 5652, Section 11.1)'; Vectors = 'err-content-type-repeated' },
        @{ Name = 'token-message-digest-repeated.der'; Serial = '020b'
            Attrs = { param($t, $std) @($std[0], $std[1], $std[1], $std[2]) }
            SignedAttrs = 'contentType, messageDigest twice (both the digest of the TSTInfo), signingCertificateV2'
            Rules = 'K2 (SignedAttributeRepeated; RFC 5652, Section 11.2)'; Vectors = 'err-message-digest-repeated' },
        @{ Name = 'token-ess-v1-bad-second-id.der'; Serial = '020c'
            Attrs = { param($t, $std) @($std[0], $std[1], (New-Attribute $ATTR_SIGNING_CERTIFICATE (New-Tlv '30' (New-Tlv '30' $essV1Id, '0500')))) }
            SignedAttrs = 'contentType, messageDigest, signingCertificate (v1) with a valid first ESSCertID followed by NULL instead of ESSCertID'
            Rules = 'K3 (decode all certificate identifiers of signingCertificate)'; Vectors = 'err-ess-v1-bad-second-id' },
        @{ Name = 'token-tsa-bad-aki.der'; Serial = '020d'; SignerCert = $tsaBadAkiCert; SignerFile = 'cert-tsa-bad-aki.der'
            Attrs = { param($t, $std) $std }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa-bad-aki.der, issuerSerial)'
            Rules = 'Z1 (decode the extensions of x0 before path building)'; Vectors = 'ind-tsa-bad-aki' },
        @{ Name = 'token-ess-v2-bad-policy.der'; Serial = '0208'
            Attrs = { param($t, $std) @($std[0], $std[1], (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (New-Tlv '30' $essIds, $badPolicies))) }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 with an invalid second notice number in a policy qualifier'
            Rules = 'K3 (decode all policy qualifiers)'; Vectors = 'err-ess-v2-bad-policy' },
        @{ Name = 'token-ess-v2-bad-second-id.der'; Serial = '0209'
            Attrs = { param($t, $std) @($std[0], $std[1], (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (New-Tlv '30' (New-Tlv '30' (Get-EssCertIdV2 $tsaCert), '0500')))) }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 with a valid first ID followed by NULL instead of ESSCertIDv2'
            Rules = 'K3 (decode all certificate identifiers)'; Vectors = 'err-ess-v2-bad-second-id' },
        @{ Name = 'token-content-type-attribute-mismatch.der'; Serial = '0201'
            Attrs = { param($t, $std) @((New-Attribute $ATTR_CONTENT_TYPE $OID_DATA), $std[1], $std[2]) }
            SignedAttrs = 'contentType id-data (eContentType is id-ct-TSTInfo), messageDigest, signingCertificateV2'
            Rules = 'K3 (ContentTypeAttributeMismatch; RFC 5652, Section 5.6)'; Vectors = 'err-content-type-attribute-mismatch' },
        @{ Name = 'token-message-digest-two-values.der'; Serial = '0202'
            Attrs = { param($t, $std) @($std[0], (New-Attribute $ATTR_MESSAGE_DIGEST (New-SortedSet '31' @((New-Tlv '04' (Get-HashHex $t).ToLowerInvariant()), (New-Tlv '04' ('00' * 32)))).Substring(4)), $std[2]) }
            SignedAttrs = 'contentType, messageDigest with two values (the digest of the TSTInfo and 32 zero octets), signingCertificateV2'
            Rules = 'K2 (SignedAttributeValueCount)'; Vectors = 'err-signed-attribute-value-count' },
        @{ Name = 'token-signing-certificate-repeated.der'; Serial = '0203'
            Attrs = { param($t, $std) @($std[0], $std[1], $std[2], (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (Get-SigningCertificateV2 $tsaCert 'SHA384'))) }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 twice (ESSCertIDv2 with SHA-256, and with SHA-384, both of cert-tsa.der)'
            Rules = 'K3 (SigningCertificateAttributeRepeated)'; Vectors = 'err-signing-certificate-repeated' },
        @{ Name = 'token-signature-truncated.der'; Serial = '0204'; Truncate = $true
            Attrs = { param($t, $std) $std }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial)'
            Rules = 'K3 (signature of 255 octets for a 2048-bit key: TsaSignatureInvalid, RFC 8017, Section 8.2.2)'; Vectors = 'err-signature-length' },
        @{ Name = 'token-signature-out-of-range.der'; Serial = '0205'; SignatureHex = 'ff' * 256
            Attrs = { param($t, $std) $std }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial)'
            Rules = 'K3 (signature representative not below the modulus: TsaSignatureInvalid, RFC 8017, Section 8.2.2, step 2b)'; Vectors = 'err-signature-out-of-range' },
        @{ Name = 'token-tsa-even-modulus.der'; Serial = '0206'; SignerCert = $tsaEvenCert; SignerFile = 'cert-tsa-even-modulus.der'
            Attrs = { param($t, $std) $std }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa-even-modulus.der, issuerSerial)'
            Rules = 'K3 (key of x0 not decodable: SignatureNotVerifiable)'; Vectors = 'ind-signature-not-verifiable' },
        @{ Name = 'token-tsa-even-modulus-eku-missing.der'; Serial = '0207'; SignerCert = $tsaEvenEkuMissingCert; SignerFile = 'cert-tsa-even-modulus-eku-missing.der'
            Attrs = { param($t, $std) $std }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa-even-modulus-eku-missing.der, issuerSerial)'
            Rules = 'K3 (SignatureNotVerifiable), K4 (Missing) not bound'; Vectors = 'ind-eku-missing-signature-not-verifiable' })) {
    $nonce = '1b0100000000c2' + $v.Serial.Substring(2)
    $tst = New-TstInfo -ImprintHex $t5.Root -SerialHex $v.Serial -NonceHex $nonce
    $signerCert = if ($v.ContainsKey('SignerCert')) { $v.SignerCert } else { $tsaCert }
    $attrs = & $v.Attrs $tst (Get-StandardAttributes $tst $signerCert)
    $notes = @($assembledNote)
    $truncate = $v.ContainsKey('Truncate')
    if ($truncate) { $notes += 'signature value: the last octet of the valid signature removed (255 octets)' }
    $signatureHex = if ($v.ContainsKey('SignatureHex')) { $v.SignatureHex } else { '' }
    if ($signatureHex) { $notes += 'signature value: 256 octets 0xff (as integer not below the modulus)' }
    if ($v.ContainsKey('SignerCert')) { $notes += "signer: $($v.SignerFile) (certificates: it and cert-tsa-ca.der); signed with the key of cert-tsa.der" }
    Write-Artefact $v.Name (New-AssembledToken -TstInfo $tst -SignedAttrs $attrs -TruncateSignature:$truncate -SignatureHex $signatureHex -SignerCert $signerCert) `
        -Facts (Get-TokenFacts -Imprint $imprint5 -Serial $v.Serial -Nonce $nonce -SignedAttrs $v.SignedAttrs -Notes $notes) `
        -Rules $v.Rules -Vectors $v.Vectors
}

# B2 (records/): ATS digestAlgorithm SHA-256 without parameters, messageImprint of the
# signed token-main.der SHA-256 with NULL. Both must be accepted as the same algorithm.
$tokenMainHex = [Convert]::ToHexString($tokenMain).ToLowerInvariant()
$null = Get-Offset $tokenMainHex ('300d060960864801650304020105000420' + $t5.Root)
if ($ALG_SHA256 -ne '300b0609608648016503040201') { throw 'ATS digestAlgorithm must have no parameters' }
Write-Record -Name 'ok-digest-algorithm-absent-vs-null' -Expect 'ok' `
    -Comment 'ATS digestAlgorithm is SHA-256 without parameters; messageImprint of the signed',
             'tsp/token-main.der is SHA-256 with NULL parameters. Both denote the same algorithm',
             '(RFC 5754, Section 2; rule B2 in docs/vertrauensmodell.md).' `
    -Doc $t5.Leaves[4] -Record (New-Record -Chains (New-Chain (New-Ats -Lists $lists5 -Token $tokenMainHex))) `
    -Alg 'sha256' -Root $t5.Root -Levels "$($lists5.Count)"
'records/ok-digest-algorithm-absent-vs-null.txt'

# ---------------------------------------------------------------------------
# Executable vectors (tsp/vectors/), one per rule case of the trust model.
# Each vector names its case, the document, the Evidence Record and
# the verification inputs; the .der files it names are read from tsp/.
#   case:              name of the case in the rule table of the trust model
#   rule:              rule of the trust model
#   document:          document bytes (hex)
#   record:            Evidence Record (hex)
#   verification_time: T_ref (UTC)
#   anchor:            trust anchor file and TSA policy rule (policy=<oid>[,<oid>] or policy=any),
#                      in store insertion order
#   extra_certificate, current_crl, archived_crl: input files (repeatable)
#   expect:            ok, Indeterminate or the error variant; TrustAnchor<variant> if the
#                      trust anchor store refuses an anchor (the vector ends there)
#   detail:            error fields as key=value pairs
#   reasons:           indeterminate reasons, "; "-separated, each a name and key=value fields
#   trust_anchor, path: the chosen anchor and path files (x0 first)
#   embedded_crl:      the CRLs in the token's crls field, in encoded order (repeatable)
#   revocation:        revocation result per path certificate, x0 first, "; "-separated
#                      (see README.md); absent when no path is chosen
#   discarded:         CRLs that do not decode, "; "-separated <file>:Undecodable(<error>)
#   ignored_tst_info_extensions: non-critical TSTInfo extensions listed in the report, dotted
#                      OIDs, ", "-separated, in encoded order; absent when there are none
#   tr_esor:           deviations from the TR-ESOR profile that the report names (never a verdict),
#                      "; "-separated, each a name and key=value fields; absent when there are none
#   discarded_certificates: candidate certificates that do not decode, "; "-separated:
#                      embedded <index>:<error>[ <details>] sha256=<hex> in encoded order, then
#                      extra <file>:<error>[ <details>] sha256=<hex> in input order, with the
#                      SHA-256 of the element's encoding; absent when there are none
#   tsa_certificate:   the TSA certificate x0 and the status of its identity: Established <file>,
#                      Candidate <file> (selected, identity not established), NoneSelected (no x0
#                      selected, or the verification ended before), or NoTimestampReport (the
#                      report has no time-stamp); absent when the store refuses an anchor
# ---------------------------------------------------------------------------
$vectorDir = Join-Path $tspDir 'vectors'
$null = New-Item -ItemType Directory -Force $vectorDir
$DOC4 = 'dokument-4'
$CURRENT_CRLS = @('crl-ca-current.der', 'crl-root-current.der')
$REVOCATION_STANDARD = 'Good crl=crl-ca-current.der; Good crl=crl-root-current.der'
# TR-ESOR hints: a subjectKeyIdentifier signer, an unlisted signer digest.
$TR_SKI = 'SignerIdentifierNotIssuerSerial'
$TR_DIGEST_NOT_LISTED = 'SignerDigestAlgorithmNotListed oid='
$TR_ESS_V1 = 'SignedAttributeNotInProfile oid=1.2.840.113549.1.9.16.2.12'
$TR_V2_MISSING = 'SigningCertificateV2Missing'
# The issuer Name of a CRL as hex (tbsCertList.issuer), or $null if the CRL does not decode.
function Get-CrlIssuerHex([byte[]]$Crl) {
    try {
        $list = [System.Formats.Asn1.AsnReader]::new($Crl, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
        $tbs = $list.ReadSequence()
        if ($tbs.PeekTag().TagValue -eq 2 -and $tbs.PeekTag().TagClass -eq 'Universal') { $null = $tbs.ReadInteger() }
        $null = $tbs.ReadEncodedValue()
        [Convert]::ToHexString($tbs.ReadEncodedValue().ToArray())
    } catch { $null }
}
$ANCHOR_ROOT = "cert-root-ca.der policy=$TSA_POLICY"

function Get-Utf8Hex([string]$Text) { [Convert]::ToHexString([Text.Encoding]::UTF8.GetBytes($Text)).ToLowerInvariant() }
function Get-ArtefactHex([string]$Name) {
    if (-not $artefacts.ContainsKey($Name)) { throw "Unknown artefact $Name" }
    [Convert]::ToHexString($artefacts[$Name]).ToLowerInvariant()
}

# The elements of SignedData.certificates of the token of the first archive time-stamp of a record
# (lower-case hex), read under BER; none without the field.
function Get-RecordTokenCertificates([string]$RecordHex) {
    $ber = [System.Formats.Asn1.AsnEncodingRules]::BER
    $children = {
        param([byte[]]$Tlv)
        $reader = [System.Formats.Asn1.AsnReader]::new($Tlv, $ber)
        $inner = [System.Formats.Asn1.AsnReader]::new($reader.PeekContentBytes(), $ber)
        , @(while ($inner.HasData) { , $inner.ReadEncodedValue().ToArray() })
    }
    $record = & $children ([Convert]::FromHexString($RecordHex))
    $chains = & $children $record[$record.Count - 1]
    $stamps = & $children $chains[0]
    $stamp = & $children $stamps[0]
    $info = & $children $stamp[$stamp.Count - 1]
    $signedData = & $children (& $children $info[1])[0]
    $field = @($signedData | Where-Object { $_[0] -eq 0xa0 })
    if (-not $field) { return , @() }
    , @(foreach ($c in (& $children $field[0])) { [Convert]::ToHexString($c).ToLowerInvariant() })
}

# Evidence Record with one archive time-stamp over the five-document tree (document 4).
function New-TspRecord {
    param([string]$Token = 'token-main.der', $Lists = $lists5, [string]$Alg, [string[]]$Algs = @($ALG_SHA256))
    $atsArgs = @{ Lists = $Lists; Token = (Get-ArtefactHex $Token) }
    if ($Alg) { $atsArgs.Alg = $Alg } else { $atsArgs.NoAlg = $true }
    New-Record -Algs $Algs -Chains (New-Chain (New-Ats @atsArgs))
}

# tsa_certificate of every vector whose value is not 'Established cert-tsa.der'.
$TSA_CERTIFICATE = @{
    'err-additional-unknown-digest-algorithm-imprint'            = 'NoneSelected'
    'err-additional-unknown-digest-algorithm-imprint-length'     = 'NoTimestampReport'
    'err-content-type-attribute-mismatch'                        = 'NoTimestampReport'
    'err-content-type-repeated'                                  = 'NoTimestampReport'
    'err-digest-algorithm-mismatch'                              = 'NoTimestampReport'
    'err-digest-algorithm-not-listed'                            = 'NoTimestampReport'
    'err-eku-additional'                                         = 'Established cert-tsa-eku-additional.der'
    'err-eku-missing'                                            = 'Established cert-tsa-eku-missing.der'
    'err-eku-not-critical'                                       = 'Established cert-tsa-eku-not-critical.der'
    'err-eku-wrong'                                              = 'Established cert-tsa-eku-wrong.der'
    'err-encryption-info-content-type-mismatch'                  = 'NoTimestampReport'
    'err-encryption-info-digest-algorithms-bad-second'           = 'NoTimestampReport'
    'err-encryption-info-imprint-not-listed'                     = 'NoTimestampReport'
    'err-encryption-info-malformed-crypto-infos'                 = 'NoTimestampReport'
    'err-encryption-info-no-archive-time-stamp'                  = 'NoTimestampReport'
    'err-encryption-info-second-ess-invalid-parameters'          = 'NoTimestampReport'
    'err-ess-v1-bad-second-id'                                   = 'NoTimestampReport'
    'err-ess-v2-bad-policy'                                      = 'NoTimestampReport'
    'err-ess-v2-bad-second-id'                                   = 'NoTimestampReport'
    'err-ess-v2-invalid-parameters'                              = 'NoTimestampReport'
    'err-ess-v2-path-sha1'                                       = 'NoneSelected'
    'err-ess-wrong-issuer-serial'                                = 'Candidate cert-tsa.der'
    'err-even-modulus-content-type-mismatch'                     = 'NoTimestampReport'
    'err-gentime-ten-fraction-digits'                            = 'NoTimestampReport'
    'err-hashtree-sha3-256-null-parameters'                      = 'NoTimestampReport'
    'err-hashtree-sha512-modified-sibling'                       = 'NoneSelected'
    'err-first-list-single-value-hashed-root'                    = 'NoneSelected'
    'err-imprint'                                                = 'NoneSelected'
    'err-k1-missing-econtent'                                    = 'NoTimestampReport'
    'err-k1-no-signer'                                           = 'NoTimestampReport'
    'err-k1-not-signed-data'                                     = 'NoTimestampReport'
    'err-k1-tstinfo-version'                                     = 'NoTimestampReport'
    'err-k1-wrong-econtent-type'                                 = 'NoTimestampReport'
    'err-key-usage'                                              = 'Established cert-tsa-ku-key-encipherment.der'
    'err-message-digest'                                         = 'NoneSelected'
    'err-message-digest-repeated'                                = 'NoTimestampReport'
    'err-message-digest-signature-not-verified'                  = 'NoneSelected'
    'err-message-imprint-length'                                 = 'NoTimestampReport'
    'err-name-ess-issuer-utf8'                                   = 'Candidate cert-tsa.der'
    'err-no-archive-time-stamp'                                  = 'NoTimestampReport'
    'err-no-signing-certificate'                                 = 'NoTimestampReport'
    'err-record-digest-algorithms-bad-second'                    = 'NoTimestampReport'
    'err-record-version'                                         = 'NoTimestampReport'
    'err-renewal-bad-attributes'                                 = 'NoTimestampReport'
    'err-renewal-digest-algorithms-bad-second'                   = 'NoTimestampReport'
    'err-renewal-encryption-info-digest-algorithms-bad-second'   = 'NoTimestampReport'
    'err-renewal-second-ats-digest-algorithm-mismatch'           = 'NoTimestampReport'
    'err-renewal-second-ats-empty-list'                          = 'NoTimestampReport'
    'err-renewal-second-ats-message-imprint-length'              = 'NoTimestampReport'
    'err-renewal-second-ess-invalid-parameters'                  = 'NoTimestampReport'
    'err-renewal-second-token-tstinfo-version'                   = 'NoTimestampReport'
    'err-sid-unknown-tag'                                        = 'NoTimestampReport'
    'err-signature'                                              = 'Candidate cert-tsa.der'
    'err-signature-length'                                       = 'Candidate cert-tsa.der'
    'err-signature-length-unknown-signer-digest'                 = 'Candidate cert-tsa.der'
    'err-signature-out-of-range'                                 = 'Candidate cert-tsa.der'
    'err-signed-attribute-value-count'                           = 'NoTimestampReport'
    'err-signed-attributes-absent'                               = 'NoTimestampReport'
    'err-signed-data-version-1'                                  = 'NoTimestampReport'
    'err-signed-data-version-1-unknown-certificate-choice'       = 'NoTimestampReport'
    'err-signed-data-version-5'                                  = 'NoTimestampReport'
    'err-signer-version-1-ski'                                   = 'NoTimestampReport'
    'err-signer-version-3-issuer-serial'                         = 'NoTimestampReport'
    'err-signing-certificate-repeated'                           = 'NoTimestampReport'
    'err-token-digest-algorithms-bad-second'                     = 'NoTimestampReport'
    'err-tsa-name-undecodable'                                   = 'NoTimestampReport'
    'err-tst-extension-critical-signature'                       = 'Candidate cert-tsa.der'
    'err-two-signers'                                            = 'NoTimestampReport'
    'err-unknown-imprint-empty-list'                             = 'NoTimestampReport'
    'err-unknown-imprint-invalid-listed-parameters'              = 'NoTimestampReport'
    'err-unknown-imprint-not-listed'                             = 'NoTimestampReport'
    'err-unknown-imprint-signature-invalid'                      = 'Candidate cert-tsa.der'
    'err-unknown-signature-algorithm-content-type-mismatch'      = 'NoTimestampReport'
    'err-unknown-signature-algorithm-content-type-missing'       = 'NoTimestampReport'
    'err-unknown-signature-second-ess-invalid-parameters'        = 'NoTimestampReport'
    'err-unknown-signer-digest-message-digest-missing'           = 'NoTimestampReport'
    'ind-eku-missing-ess-not-evaluable'                          = 'Candidate cert-tsa-eku-missing.der'
    'ind-eku-missing-signature-not-verifiable'                   = 'Candidate cert-tsa-even-modulus-eku-missing.der'
    'ind-hashtree-sha3-256-signer-digest-sha3-256'               = 'Candidate cert-tsa.der'
    'ind-encryption-info'                                        = 'NoTimestampReport'
    'ind-encryption-info-ats-attributes'                         = 'NoTimestampReport'
    'ind-encryption-info-crypto-infos'                           = 'NoTimestampReport'
    'ind-ess-contradiction-v1-matches'                           = 'NoneSelected'
    'ind-ess-contradiction-v1-matches-decoy-extra'               = 'NoneSelected'
    'ind-ess-contradiction-v2-matches'                           = 'NoneSelected'
    'ind-ess-contradiction-v2-matches-decoy-extra'               = 'NoneSelected'
    'ind-ess-unsupported-hash-wrong-issuer-serial'               = 'NoneSelected'
    'ind-ess-wrong-issuer-serial-signature-not-verifiable'       = 'Candidate cert-tsa-even-modulus.der'
    'ind-name-ess-unsupported-hash-issuer-exact'                 = 'Candidate cert-tsa.der'
    'ind-name-ess-unsupported-hash-issuer-utf8'                  = 'NoneSelected'
    'ind-name-issuer-bmp'                                        = 'Established cert-tsa-issuer-bmp.der'
    'ind-name-sid-issuer-utf8'                                   = 'NoneSelected'
    'ind-renewal'                                                = 'NoTimestampReport'
    'ind-renewal-additional-unknown-digest-algorithm'            = 'NoTimestampReport'
    'ind-renewal-crypto-infos'                                   = 'NoTimestampReport'
    'ind-renewal-encryption-info'                                = 'NoTimestampReport'
    'ind-renewal-other-revocation'                               = 'NoTimestampReport'
    'ind-renewal-second-ats-attributes'                          = 'NoTimestampReport'
    'ind-renewal-two-chains'                                     = 'NoTimestampReport'
    'ind-revoked-signature-not-verifiable'                       = 'Candidate cert-tsa-even-modulus.der'
    'ind-rsa-1024'                                               = 'Candidate cert-tsa-rsa1024.der'
    'ind-rsa-encryption-without-null'                            = 'Candidate cert-tsa.der'
    'ind-sha1-signature'                                         = 'Established cert-tsa-sha1.der'
    'ind-signature-length-ess-unsupported-hash'                  = 'Candidate cert-tsa.der'
    'ind-signature-length-unknown-signer-digest-unsupported-ess' = 'Candidate cert-tsa.der'
    'ind-signature-not-verifiable'                               = 'Candidate cert-tsa-even-modulus.der'
    'ind-signing-certificate-swapped'                            = 'NoneSelected'
    'ind-tsa-bad-aki'                                            = 'NoneSelected'
    'ind-tsa-certificate-decoy-only'                             = 'NoneSelected'
    'ind-tsa-certificate-not-found'                              = 'NoneSelected'
    'ind-unknown-signature-algorithm'                            = 'Candidate cert-tsa.der'
    'ind-unsupported-ess-decoy-disallowed-key-first'             = 'Candidate cert-tsa-decoy-disallowed-key.der'
    'ind-unsupported-ess-decoy-disallowed-key-last'              = 'Candidate cert-tsa.der'
    'ind-unsupported-ess-decoy-invalid-validity-first'           = 'Candidate cert-tsa-decoy-invalid-validity.der'
    'ind-unsupported-ess-decoy-invalid-validity-last'            = 'Candidate cert-tsa.der'
    'ind-unsupported-ess-decoy-malformed-key-first'              = 'Candidate cert-tsa-decoy-malformed-key.der'
    'ind-unsupported-ess-decoy-malformed-key-last'               = 'Candidate cert-tsa.der'
    'ind-unsupported-ess-decoy-wrong-key-first'                  = 'Candidate cert-tsa-decoy-wrong-key.der'
    'ind-unsupported-ess-decoy-wrong-key-last'                   = 'Candidate cert-tsa.der'
    'ind-unsupported-ess-malformed-key-usage-first'              = 'Candidate cert-tsa.der'
    'ind-unsupported-ess-malformed-key-usage-last'               = 'Candidate cert-tsa.der'
    'ok-name-issuer-case'                                        = 'Established cert-tsa-issuer-case.der'
    'ok-name-issuer-utf8'                                        = 'Established cert-tsa-issuer-utf8.der'
    'ok-name-x0-display'                                         = 'Established cert-tsa-display.der'
    'ok-path-rsassa-pss'                                         = 'Established cert-tsa-pss.der'
    'err-pss-salt-31-signature-out-of-range'                     = 'Candidate cert-tsa.der'
    'err-sha1-with-rsa-signature-out-of-range'                   = 'Candidate cert-tsa.der'
    'err-sha224-with-rsa-signature-out-of-range'                 = 'Candidate cert-tsa.der'
    'ind-pss-salt-31-signature-out-of-range-ess-unsupported'     = 'Candidate cert-tsa.der'
    'ind-sha1-with-rsa-signature-out-of-range-ess-unsupported'   = 'Candidate cert-tsa.der'
    'ind-sha224-with-rsa-signature-out-of-range-ess-unsupported' = 'Candidate cert-tsa.der'
    'err-pss-salt-223'                                           = 'Candidate cert-tsa.der'
    'err-pss-salt-31-signature-length'                           = 'Candidate cert-tsa.der'
    'err-pss-salt-oversized'                                     = 'Candidate cert-tsa.der'
    'err-pss-sha3-256-digest-mismatch'                           = 'NoTimestampReport'
    'err-sha1-with-rsa-signature-length'                         = 'Candidate cert-tsa.der'
    'err-sha224-with-rsa-signature-length'                       = 'Candidate cert-tsa.der'
    'ind-pss-hash-unknown-salt-223'                              = 'Candidate cert-tsa.der'
    'ind-pss-salt-222'                                           = 'Candidate cert-tsa.der'
    'err-pss-digest-algorithm-mismatch'                          = 'NoTimestampReport'
    'err-pss-duplicate-field'                                    = 'NoTimestampReport'
    'err-pss-mgf1-hash-malformed'                                = 'NoTimestampReport'
    'err-pss-parameters-absent'                                  = 'NoTimestampReport'
    'err-pss-parameters-null'                                    = 'NoTimestampReport'
    'err-pss-salt-negative'                                      = 'NoTimestampReport'
    'err-pss-signature'                                          = 'Candidate cert-tsa.der'
    'err-pss-signature-length'                                   = 'Candidate cert-tsa.der'
    'err-pss-trailer-field-2'                                    = 'NoTimestampReport'
    'err-sha1-with-rsa-digest-mismatch'                          = 'NoTimestampReport'
    'err-sha256-with-rsa-digest-mismatch'                        = 'NoTimestampReport'
    'ind-path-rsassa-pss-salt-20'                                = 'Established cert-tsa-pss-salt-20.der'
    'ind-path-rsassa-pss-sha224'                                 = 'Established cert-tsa-pss-sha224.der'
    'ind-pss-hash-unknown'                                       = 'Candidate cert-tsa.der'
    'ind-pss-key-id-rsassa-pss'                                  = 'Candidate cert-tsa-pss-key.der'
    'ind-pss-key-parameters'                                     = 'Candidate cert-tsa-pss-key-parameters.der'
    'ind-pss-mgf-unknown'                                        = 'Candidate cert-tsa.der'
    'ind-pss-mgf1-sha512'                                        = 'Candidate cert-tsa.der'
    'ind-pss-salt-20'                                            = 'Candidate cert-tsa.der'
    'ind-pss-salt-20-explicit'                                   = 'Candidate cert-tsa.der'
    'ind-pss-sha1'                                               = 'Candidate cert-tsa.der'
    'ind-pss-sha224'                                             = 'Candidate cert-tsa.der'
    'ind-pss-trailer-field-explicit'                             = 'Candidate cert-tsa.der'
    'ind-sha1-with-rsa'                                          = 'Candidate cert-tsa.der'
    'ind-sha224-with-rsa'                                        = 'Candidate cert-tsa.der'
    'ind-signer-digest-sha1'                                     = 'Candidate cert-tsa.der'
    'ind-signer-digest-sha224'                                   = 'Candidate cert-tsa.der'
    'ok-ecdsa-p256-sha256'                                       = 'Established cert-tsa-p256.der'
    'ok-ecdsa-p256-sha384'                                       = 'Established cert-tsa-p256.der'
    'ok-ecdsa-p256-sha512'                                       = 'Established cert-tsa-p256.der'
    'ok-ecdsa-p384-sha256'                                       = 'Established cert-tsa-p384.der'
    'ok-ecdsa-p384-sha384'                                       = 'Established cert-tsa-p384.der'
    'ok-ecdsa-p384-sha512'                                       = 'Established cert-tsa-p384.der'
    'ok-ecdsa-key-compressed'                                    = 'Established cert-tsa-p256-compressed.der'
    'ok-ecdsa-signature-leading-zero'                            = 'Established cert-tsa-p256.der'
    'err-ecdsa-signature-leading-zero-missing'                   = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-not-der'                                = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-trailing-data'                          = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-p1363'                                  = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-modified'                               = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-s-zero'                                 = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-r-equals-n'                             = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-signature-s-equals-n'                             = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-sha224-signature-r-equals-n'                      = 'Candidate cert-tsa-p256.der'
    'ind-ecdsa-signature-r-equals-n-ess-unsupported'             = 'Candidate cert-tsa-p256.der'
    'err-ecdsa-null-parameters'                                  = 'NoTimestampReport'
    'err-ecdsa-digest-mismatch'                                  = 'NoTimestampReport'
    'ind-ecdsa-sha224'                                           = 'Candidate cert-tsa-p256.der'
    'ind-ecdsa-sha1'                                             = 'Candidate cert-tsa-p256.der'
    'ind-ecdsa-p521'                                             = 'Candidate cert-tsa-p521.der'
    'ind-ecdsa-brainpool256'                                     = 'Candidate cert-tsa-bp256.der'
    'ind-ecdsa-key-parameters-absent'                            = 'Candidate cert-tsa-ec-parameters-absent.der'
    'ind-ecdsa-key-implicit-curve'                               = 'Candidate cert-tsa-ec-implicit-curve.der'
    'ind-ecdsa-key-specified-curve'                              = 'Candidate cert-tsa-ec-specified-curve.der'
    'ind-ecdsa-key-not-on-curve'                                 = 'Candidate cert-tsa-ec-not-on-curve.der'
    'ind-ecdsa-key-hybrid'                                       = 'Candidate cert-tsa-ec-hybrid.der'
    'ind-ecdsa-key-compressed-invalid'                           = 'Candidate cert-tsa-ec-compressed-invalid.der'
    'ok-path-ecdsa-p384'                                         = 'Established cert-tsa-p256-ec-ca.der'
    'ok-path-competing-ecdsa-implicit-curve-first'               = 'Established cert-tsa-p256-ec-ca.der'
    'ok-path-competing-ecdsa-specified-curve-second'             = 'Established cert-tsa-p256-ec-ca.der'
    'ind-crl-ecdsa-sha224'                                       = 'Established cert-tsa-p256-ec-ca.der'
    'ok-crl-ecdsa-sha224-replaced'                               = 'Established cert-tsa-p256-ec-ca.der'
    'ind-crl-ecdsa-signature-modified'                           = 'Established cert-tsa-p256-ec-ca.der'
    'ind-path-ecdsa-sha224'                                      = 'Established cert-tsa-p256-ec-ca-sha224.der'
    'ind-path-ecdsa-p521-ca'                                     = 'Established cert-tsa-p256-p521-ca.der'
    'err-pss-hash-unknown-salt-255'                              = 'Candidate cert-tsa.der'
    'err-ecdsa-p521-signature-empty-sequence'                    = 'Candidate cert-tsa-p521.der'
    'err-ecdsa-p521-signature-empty'                             = 'Candidate cert-tsa-p521.der'
    'err-ecdsa-p521-signature-r-zero'                            = 'Candidate cert-tsa-p521.der'
    'err-ecdsa-brainpool256-signature-empty-sequence'            = 'Candidate cert-tsa-bp256.der'
    'err-ecdsa-brainpool256-signature-empty'                     = 'Candidate cert-tsa-bp256.der'
    'err-ecdsa-brainpool256-signature-r-zero'                    = 'Candidate cert-tsa-bp256.der'
    'ind-ecdsa-p521-signature-r-zero-ess-unsupported'            = 'Candidate cert-tsa-p521.der'
    'err-ecdsa-signature-rsa-key'                                = 'Candidate cert-tsa.der'
    'ind-ecdsa-signature-rsa-key-ess-unsupported'                = 'Candidate cert-tsa.der'
    'err-rsa-signature-ec-key'                                   = 'Candidate cert-tsa-p256.der'
    'ind-rsa-signature-ec-key-ess-unsupported'                   = 'Candidate cert-tsa-p256.der'
    'err-pss-signature-ec-key'                                   = 'Candidate cert-tsa-p256.der'
    'err-pss-key-signature-length'                               = 'Candidate cert-tsa-pss-key.der'
    'err-pss-key-signature-out-of-range'                         = 'Candidate cert-tsa-pss-key.der'
    'err-pss-key-ecdsa-signature'                                = 'Candidate cert-tsa-pss-key.der'
    'err-pss-key-parameters-signature-length'                    = 'Candidate cert-tsa-pss-key-parameters.der'
    'err-pss-key-parameters-signature-out-of-range'              = 'Candidate cert-tsa-pss-key-parameters.der'
    'err-pss-key-parameters-ecdsa-signature'                     = 'Candidate cert-tsa-pss-key-parameters.der'
    'err-rsa-key-without-null-signature-length'                  = 'Candidate cert-tsa-rsa-key-without-null.der'
    'err-rsa-key-without-null-signature-out-of-range'            = 'Candidate cert-tsa-rsa-key-without-null.der'
    'err-rsa-key-without-null-ecdsa-signature'                   = 'Candidate cert-tsa-rsa-key-without-null.der'
    'ind-pss-key-signature-out-of-range-ess-unsupported'         = 'Candidate cert-tsa-pss-key.der'
    'ind-pss-key-unused-bits-signature-out-of-range'             = 'Candidate cert-tsa-pss-key-unused-bits.der'
    'ind-pss-key-parameters-unused-bits-signature-out-of-range'  = 'Candidate cert-tsa-pss-key-parameters-unused-bits.der'
    'ind-rsa-key-without-null-unused-bits-signature-out-of-range'= 'Candidate cert-tsa-rsa-key-without-null-unused-bits.der'
}
$tsaCertificateUsed = [System.Collections.Generic.HashSet[string]]::new()
function Get-Sha256Hex([byte[]]$Bytes) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant() }

function Write-TspVector {
    param(
        [string]$Name, [string]$Case, [string]$Rule, [string[]]$Comment,
        [string]$Document = $DOC4, [string]$Record,
        [string]$Time = $T_REF,
        [string[]]$Anchors = @($ANCHOR_ROOT),
        [string[]]$Extra = @(), [string[]]$Current = $CURRENT_CRLS, [string[]]$Archived = @(),
        [string]$Expect, [string]$Detail, [string]$Reasons,
        [string]$TrustAnchor, [string[]]$Path = @(), [string[]]$Embedded = @(), [string]$Revocation = 'default',
        [string[]]$Discarded = @(), [string[]]$IgnoredExtensions = @(),
        [string]$GenTime, [string]$Accuracy, [string[]]$DiscardedExtra = @(), [string[]]$DiscardedEmbedded = @(),
        [string]$HashtreeAlgorithm, [string[]]$TrEsor = @(), [hashtable]$EmbeddedFor = @{}
    )
    # DiscardedEmbedded: '<index> <file>:<error>', the file holding the element's encoding.
    if (-not $Record) { $Record = New-TspRecord }
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $Comment) { $lines.Add("# $c") }
    $lines.Add("case: $Case")
    $lines.Add("rule: $Rule")
    $lines.Add("document: $(Get-Utf8Hex $Document)")
    $lines.Add("record: $Record")
    $lines.Add("verification_time: $Time")
    foreach ($a in $Anchors) { $null = Get-ArtefactHex ($a -split ' ')[0]; $lines.Add("anchor: $a") }
    foreach ($f in $Extra) { $null = Get-ArtefactHex $f; $lines.Add("extra_certificate: $f") }
    foreach ($f in $Current) { $null = Get-ArtefactHex $f; $lines.Add("current_crl: $f") }
    foreach ($f in $Archived) { $null = Get-ArtefactHex $f; $lines.Add("archived_crl: $f") }
    $lines.Add("expect: $Expect")
    if ($Detail) { $lines.Add("detail: $Detail") }
    if ($Reasons) { $lines.Add("reasons: $Reasons") }
    if ($TrustAnchor) { $null = Get-ArtefactHex $TrustAnchor; $lines.Add("trust_anchor: $TrustAnchor") }
    foreach ($f in $Path) { $null = Get-ArtefactHex $f }
    if ($Path) { $lines.Add("path: $($Path -join ', ')") }
    foreach ($f in $Embedded) { $null = Get-ArtefactHex $f; $lines.Add("embedded_crl: $f") }
    # Revocation result per certificate of the chosen path, x0 first (rules W1 to W5, G4, G5).
    # 'default': the standard result for the standard current CRLs; vectors that end before
    # revocation checking have none. 'none': no path is chosen, so there is no result.
    if ($Revocation -eq 'default') {
        $standard = ($Current -join ',') -eq ($CURRENT_CRLS -join ',') -and $Archived.Count -eq 0 -and $Embedded.Count -eq 0
        if ($Expect -notin @('ok', 'Indeterminate', 'CertificateRevoked')) { $Revocation = 'none' }
        elseif ($standard) { $Revocation = $REVOCATION_STANDARD }
        else { throw "Vector $Name needs an explicit -Revocation" }
    }
    if ($Revocation -ne 'none') { $lines.Add("revocation: $Revocation") }
    # Report undecodable CRLs with their decoding errors.
    if ($Discarded) { $lines.Add("discarded: $($Discarded -join '; ')") }
    # Discarded candidate certificates with their decoding errors: embedded ones first
    # ('embedded <index>:<error>', encoded order), then extra ones ('extra <file>:<error>', input order).
    $discardedAll = @($DiscardedEmbedded | ForEach-Object {
            $index, $rest = $_ -split ' ', 2
            $file = ($rest -split ':')[0]
            "embedded $index$($rest.Substring($file.Length)) sha256=$(Get-Sha256Hex $artefacts[$file])"
        }) + @($DiscardedExtra | ForEach-Object {
            $file = ($_ -split ':')[0]
            "extra $_ sha256=$(Get-Sha256Hex $artefacts[$file])"
        })
    if ($discardedAll) { $lines.Add("discarded_certificates: $($discardedAll -join '; ')") }
    # Non-critical TSTInfo extensions that the report names as ignored (K1), in encoded order.
    if ($IgnoredExtensions) { $lines.Add("ignored_tst_info_extensions: $($IgnoredExtensions -join ', ')") }
    # Deviations from the TR-ESOR profile that the report names; never a verdict. -TrEsor gives
    # those of the record and the token in report order. TrustAnchorNotEmbedded follows from the
    # chosen path, whenever there is one (an expected trust anchor or a revocation line): the anchor
    # of the path is not an element of the token's certificates field. The embedded CRL hints follow
    # from the vector: after revocation checking (a revocation line, one result per certificate of
    # the path), each index of the path without a usable embedded CRL, or with usable ones that all
    # miss some reasons.
    # -EmbeddedFor maps each embedded CRL to the index of the path it is for ('<index>', or
    # '<index> some' if it does not cover every reason for that certificate; 'none' only for an
    # undecodable CRL). The CRL's issuer must be the subject of that certificate's issuer.
    if ($Embedded -or $EmbeddedFor.Count) {
        $mapped = @($EmbeddedFor.Keys | Sort-Object); $given = @($Embedded | Sort-Object)
        if (($mapped -join ',') -ne ($given -join ',')) { throw "Vector ${Name}: -EmbeddedFor must map exactly the embedded CRLs" }
    }
    $chain = if ($Path) { @($Path) } else { @('cert-tsa.der', 'cert-tsa-ca.der') }
    $anchorFile = if ($TrustAnchor) { $TrustAnchor } else { 'cert-root-ca.der' }
    if (($TrustAnchor -or $Revocation -ne 'none') -and
        (Get-RecordTokenCertificates $Record) -notcontains (Get-ArtefactHex $anchorFile)) {
        $TrEsor = @($TrEsor) + @('TrustAnchorNotEmbedded')
    }
    if ($Revocation -ne 'none') {
        $issuers = @($chain | Select-Object -Skip 1) + @($anchorFile)
        $pathLength = @($Revocation -split '; ').Count
        if ($pathLength -ne $chain.Count) { throw "Vector ${Name}: $pathLength revocation results for a path of $($chain.Count)" }
        $all = @{}; $some = @{}
        foreach ($f in $Embedded) {
            $index, $coverage = @($EmbeddedFor[$f] -split ' ')
            $crlIssuer = Get-CrlIssuerHex ([Convert]::FromHexString((Get-ArtefactHex $f)))
            if ($index -eq 'none') {
                if ($crlIssuer) { throw "Vector ${Name}: $f decodes, so it is for a certificate of the path" }
                continue
            }
            $i = [int]$index
            if ($i -lt 0 -or $i -ge $chain.Count) { throw "Vector ${Name}: $f is for index $i outside the path" }
            $subject = [Convert]::ToHexString([Security.Cryptography.X509Certificates.X509Certificate2]::new(
                    [Convert]::FromHexString((Get-ArtefactHex $issuers[$i]))).SubjectName.RawData)
            if ($crlIssuer -ne $subject) { throw "Vector ${Name}: the issuer of $f is not the subject of $($issuers[$i])" }
            if ($coverage -eq 'some') { $some[$i] = $true } elseif (-not $coverage) { $all[$i] = $true } else { throw "Vector ${Name}: bad coverage $coverage" }
        }
        $TrEsor = @($TrEsor) + @(foreach ($i in 0..($chain.Count - 1)) {
                if ($all[$i]) { continue }
                if ($some[$i]) { "EmbeddedRevocationReasonsNotCovered index=$i" } else { "EmbeddedRevocationDataMissing index=$i" }
            })
    }
    if ($TrEsor) { $lines.Add("tr_esor: $($TrEsor -join '; ')") }
    # Exact genTime (with its fraction, trailing zeros removed) and accuracy (a Rust Duration
    # in Debug form, or 'unknown') that the time-stamp report names.
    if ($GenTime) { $lines.Add("gen_time: $GenTime") }
    if ($Accuracy) { $lines.Add("accuracy: $Accuracy") }
    # The algorithm (ers-verify name) of the hash tree that the report names as evaluated.
    if ($HashtreeAlgorithm) { $lines.Add("hashtree_algorithm: $HashtreeAlgorithm") }
    # The TSA certificate x0 and the status of its identity; none if the store refuses an anchor.
    $tsaCertificate = if ($TSA_CERTIFICATE.ContainsKey($Name)) { $TSA_CERTIFICATE[$Name] } else { 'Established cert-tsa.der' }
    $null = $tsaCertificateUsed.Add($Name)
    $x0Parts = @($tsaCertificate -split ' ')
    if ($x0Parts.Count -gt 1) { $null = Get-ArtefactHex $x0Parts[1] }
    if ($Expect -notlike 'TrustAnchor*') { $lines.Add("tsa_certificate: $tsaCertificate") }
    [IO.File]::WriteAllText((Join-Path $vectorDir "$Name.txt"), (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
    "tsp/vectors/$Name.txt"
}

# ---------------------------------------------------------------------------
# CRLs that CertificateRevocationListBuilder cannot build, encoded byte by byte
# (RFC 5280, Section 5.1) and signed with the issuer's key: without nextUpdate, delta CRL,
# issuingDistributionPoint, unknown critical (entry) extensions, removeFromCRL, SHA-1.
# ---------------------------------------------------------------------------

function ConvertTo-UtcTimeHex([string]$Text) {
    $ascii = (Get-Utc $Text).ToString('yyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture) + 'Z'
    New-Tlv '17' ([Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes($ascii)).ToLowerInvariant())
}

function New-ExtensionHex([string]$OidHex, [string]$ValueHex, [switch]$Critical) {
    $parts = @($OidHex)
    if ($Critical) { $parts += '0101ff' }
    $parts += New-Tlv '04' $ValueHex
    New-Tlv '30' ([string[]]$parts)
}

function Get-SubjectKeyIdHex($Cert) {
    $ski = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.14' }
    if (-not $ski) { throw 'Issuer without subjectKeyIdentifier' }
    $ski.SubjectKeyIdentifier.ToLowerInvariant()
}

# Entries are @{ SerialHex; Date; Extensions (hex of each Extension) }. IssuerHex (a DER Name)
# replaces the issuer name taken from IssuerCert; the key identifier stays that of IssuerCert.
function New-RawCrl {
    param($IssuerCert, $IssuerKey, [int]$Number, [string]$ThisUpdate, [string]$NextUpdate,
        [object[]]$Entries = @(), [string[]]$Extensions = @(), [ValidateSet('SHA256', 'SHA1')][string]$Hash = 'SHA256',
        [string]$CrlNumberValue, [string]$IssuerHex)
    $alg = if ($Hash -eq 'SHA1') { '300d06092a864886f70d0101050500' } else { '300d06092a864886f70d01010b0500' }
    if (-not $IssuerHex) { $IssuerHex = [Convert]::ToHexString($IssuerCert.SubjectName.RawData).ToLowerInvariant() }
    $parts = @('020101', $alg, $IssuerHex, (ConvertTo-UtcTimeHex $ThisUpdate))
    if ($NextUpdate) { $parts += ConvertTo-UtcTimeHex $NextUpdate }
    if ($Entries.Count -gt 0) {
        $encoded = foreach ($e in $Entries) {
            $entry = @((New-Tlv '02' $e.SerialHex), (ConvertTo-UtcTimeHex $e.Date))
            if ($e.Extensions) { $entry += New-Tlv '30' ([string[]]$e.Extensions) }
            New-Tlv '30' ([string[]]$entry)
        }
        $parts += New-Tlv '30' ([string[]]$encoded)
    }
    $aki = New-ExtensionHex '0603551d23' (New-Tlv '30' (New-Tlv '80' (Get-SubjectKeyIdHex $IssuerCert)))
    if (-not $CrlNumberValue) { $CrlNumberValue = New-Tlv '02' ('{0:x2}' -f $Number) }
    $crlNumber = New-ExtensionHex '0603551d14' $CrlNumberValue
    $parts += New-Tlv 'a0' (New-Tlv '30' ([string[]](@($aki, $crlNumber) + $Extensions)))
    $tbs = New-Tlv '30' ([string[]]$parts)
    $signature = $IssuerKey.SignData([Convert]::FromHexString($tbs), [Security.Cryptography.HashAlgorithmName]::new($Hash),
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    [Convert]::FromHexString((New-Tlv '30' $tbs, $alg, (New-Tlv '03' ('00' + [Convert]::ToHexString($signature).ToLowerInvariant()))))
}

$EXT_UNKNOWN_CRITICAL = New-ExtensionHex '060488371e01' '0500' -Critical        # 2.999.30.1, critical
$X0_SERIAL = $tsaCert.SerialNumber.ToLowerInvariant()
function New-IdpHex([string]$Uri, [string[]]$Flags = @()) {
    $parts = @()
    if ($Uri) {
        $uriHex = [Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes($Uri)).ToLowerInvariant()
        $parts += New-Tlv 'a0' (New-Tlv 'a0' (New-Tlv '86' $uriHex))
    }
    New-ExtensionHex '0603551d1c' (New-Tlv '30' ([string[]]($parts + $Flags))) -Critical
}
$crlCurrent = @{ IssuerCert = $caCert; IssuerKey = $caKey; ThisUpdate = '2027-01-10T00:00:00Z'; NextUpdate = '2027-01-20T00:00:00Z' }
$rawCrlFacts = 'encoded byte by byte (CertificateRevocationListBuilder cannot build it); extensions: authorityKeyIdentifier, cRLNumber'
foreach ($c in @(
        @{ Name = 'crl-ca-no-next-update.der'; Number = 40; Args = @{ NextUpdate = '' }; Fact = 'thisUpdate 2027-01-10T00:00:00Z, no nextUpdate'
            Rules = 'W1 (no nextUpdate: not current)'; Vectors = 'ind-crl-ohne-nextupdate' },
        @{ Name = 'crl-ca-delta.der'; Number = 41; Args = @{ Extensions = @((New-ExtensionHex '0603551d1b' '020105' -Critical)) }
            Fact = 'delta CRL: deltaCRLIndicator (critical) with BaseCRLNumber 5 (crl-ca-current.der)'
            Rules = 'W1 (delta CRL: not used)'; Vectors = 'ind-nur-delta' },
        @{ Name = 'crl-ca-idp-tsa-ca.der'; Number = 42; Args = @{ Extensions = @((New-IdpHex 'http://pqc-ers-test.invalid/tsa-ca.crl' @('8101ff'))) }
            Fact = 'issuingDistributionPoint (critical): fullName URI http://pqc-ers-test.invalid/tsa-ca.crl (the CDP of x0), onlyContainsUserCerts'
            Rules = 'W1 (issuingDistributionPoint covers x0)'; Vectors = 'ok-crl-idp-matching-point' },
        @{ Name = 'crl-ca-idp-other-point.der'; Number = 43; Args = @{ Extensions = @((New-IdpHex 'http://pqc-ers-test.invalid/other.crl')) }
            Fact = 'issuingDistributionPoint (critical): fullName URI http://pqc-ers-test.invalid/other.crl (not the CDP of x0)'
            Rules = 'W1 (issuingDistributionPoint excludes x0)'; Vectors = 'ind-crl-idp-other-point' },
        @{ Name = 'crl-ca-idp-ca-certs-only.der'; Number = 44; Args = @{ Extensions = @((New-IdpHex '' @('8201ff'))) }
            Fact = 'issuingDistributionPoint (critical): onlyContainsCACerts, no distribution point name'
            Rules = 'W1 (onlyContainsCACerts excludes x0)'; Vectors = 'ind-crl-idp-ca-certs-only' },
        @{ Name = 'crl-ca-idp-indirect.der'; Number = 45; Args = @{ Extensions = @((New-IdpHex '' @('8401ff'))) }
            Fact = 'issuingDistributionPoint (critical): indirectCRL, no distribution point name'
            Rules = 'W1 (indirect CRL: not used)'; Vectors = 'ind-crl-idp-indirect' },
        @{ Name = 'crl-ca-unknown-critical-extension.der'; Number = 46; Args = @{ Extensions = @($EXT_UNKNOWN_CRITICAL) }
            Fact = 'CRL extension 2.999.30.1 (critical, unknown)'
            Rules = 'W1 (unknown critical CRL extension)'; Vectors = 'ind-crl-unknown-critical-extension' },
        @{ Name = 'crl-ca-entry-unknown-critical-extension.der'; Number = 47
            Args = @{ Entries = @(@{ SerialHex = '7fff'; Date = $REVOCATION_DATE; Extensions = @($EXT_UNKNOWN_CRITICAL) }) }
            Fact = "revokedCertificates: serial 7fff (not x0), revocationDate $REVOCATION_DATE, entry extension 2.999.30.1 (critical, unknown)"
            Rules = 'W1 (unknown critical CRL entry extension)'; Vectors = 'ind-crl-entry-unknown-critical-extension' },
        @{ Name = 'crl-ca-remove-from-crl.der'; Number = 48
            Args = @{ Entries = @(@{ SerialHex = $X0_SERIAL; Date = $REVOCATION_DATE; Extensions = @((New-ExtensionHex '0603551d15' '0a0108')) }) }
            Fact = "revokedCertificates: cert-tsa.der (x0), revocationDate $REVOCATION_DATE, reasonCode removeFromCRL (8)"
            Rules = 'W1 (removeFromCRL in a complete CRL)'; Vectors = 'ind-crl-remove-from-crl' },
        @{ Name = 'crl-ca-sha1.der'; Number = 49; Args = @{ Hash = 'SHA1' }; Fact = 'signature: sha1WithRSAEncryption (not supported in ERS-1B: P1, G-28)'
            Rules = 'W1 (CRL signature not verified under the profile)'; Vectors = 'ind-crl-sha1-signature' },
        @{ Name = 'crl-ca-before-issuer-validity.der'; Number = 50; Args = @{ ThisUpdate = '2025-12-01T00:00:00Z'; NextUpdate = '2027-02-01T00:00:00Z' }
            Fact = 'thisUpdate 2025-12-01T00:00:00Z (before notBefore of cert-tsa-ca.der), nextUpdate 2027-02-01T00:00:00Z'
            Rules = 'W1 (issued outside the validity of the issuer)'; Vectors = 'ind-crl-issued-before-issuer-validity' },
        @{ Name = 'crl-ca-current-older.der'; Number = 51; Args = @{ ThisUpdate = '2027-01-08T00:00:00Z'; NextUpdate = '2027-01-22T00:00:00Z' }
            Fact = 'thisUpdate 2027-01-08T00:00:00Z, nextUpdate 2027-01-22T00:00:00Z (current at T_ref, older than crl-ca-current.der)'
            Rules = 'W1 (the newest current CRL is used)'; Vectors = 'ok-current-crl-newest' })) {
    $crlArgs = $crlCurrent.Clone()
    foreach ($k in $c.Args.Keys) { $crlArgs[$k] = $c.Args[$k] }
    $facts = @('kind: CRL v2, issued by cert-tsa-ca.der', "crlNumber: $($c.Number)", $c.Fact)
    if (-not $c.Fact.Contains('thisUpdate')) { $facts += 'thisUpdate: 2027-01-10T00:00:00Z, nextUpdate: 2027-01-20T00:00:00Z' }
    if (-not $c.Fact.Contains('revokedCertificates')) { $facts += 'revokedCertificates: none' }
    Write-Artefact $c.Name (New-RawCrl -Number $c.Number @crlArgs) -Facts ($facts + @("note: $rawCrlFacts")) `
        -Rules $c.Rules -Vectors $c.Vectors
}

# Further CRLs of the TSA CA and the root, and x1 variants with another
# keyUsage or a cRLDistributionPoints with reasons.
$GEN_TIME_INVALIDITY = New-Tlv '18' ([Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes('20260901000000Z')).ToLowerInvariant())
$keyCompromise = New-ExtensionHex '0603551d15' '0a0101'
$cessation = New-ExtensionHex '0603551d15' '0a0105'
$rdnCrl = New-Tlv '30' '0603550403', (New-Tlv '0c' '63726c')
foreach ($c in @(
        @{ Name = 'crl-ca-idp-only-some-reasons.der'; Number = 52; Args = @{ Extensions = @((New-IdpHex '' @('83020640'))) }
            Fact = 'issuingDistributionPoint (critical): onlySomeReasons keyCompromise, no distribution point name'
            Rules = 'W1 (CRL partitioned by reasons: not supported)'; Vectors = 'ind-crl-idp-only-some-reasons' },
        @{ Name = 'crl-ca-idp-relative-name.der'; Number = 53
            Args = @{ Extensions = @((New-ExtensionHex '0603551d1c' (New-Tlv '30' (New-Tlv 'a0' (New-Tlv 'a1' $rdnCrl))) -Critical)) }
            Fact = 'issuingDistributionPoint (critical): nameRelativeToCRLIssuer CN=crl'
            Rules = 'W1 (relative distribution point name: not supported)'; Vectors = 'ind-crl-idp-relative-name' },
        @{ Name = 'crl-ca-entry-critical-invalidity-date.der'; Number = 54
            Args = @{ Entries = @(@{ SerialHex = '7ffd'; Date = $REVOCATION_DATE; Extensions = @((New-ExtensionHex '0603551d18' $GEN_TIME_INVALIDITY -Critical)) }) }
            Fact = "revokedCertificates: serial 7ffd (not x0), revocationDate $REVOCATION_DATE, invalidityDate 2026-09-01T00:00:00Z (critical)"
            Rules = 'W1 (critical invalidityDate is not processed)'; Vectors = 'ind-crl-entry-critical-invalidity-date' },
        @{ Name = 'crl-ca-remove-from-crl-other-serial.der'; Number = 55
            Args = @{ Entries = @(@{ SerialHex = '7ffe'; Date = $REVOCATION_DATE; Extensions = @((New-ExtensionHex '0603551d15' '0a0108')) }) }
            Fact = "revokedCertificates: serial 7ffe (not x0), revocationDate $REVOCATION_DATE, reasonCode removeFromCRL (8)"
            Rules = 'W1 (removeFromCRL makes a complete CRL unusable)'; Vectors = 'ind-crl-remove-from-crl-other-serial' },
        @{ Name = 'crl-ca-future-revocation-date.der'; Number = 56
            Args = @{ Entries = @(@{ SerialHex = $X0_SERIAL; Date = '2027-02-01T00:00:00Z'; Extensions = @($keyCompromise) }) }
            Fact = 'revokedCertificates: cert-tsa.der (x0), revocationDate 2027-02-01T00:00:00Z (after thisUpdate and T_ref), keyCompromise'
            Rules = 'W1 (revocation dated after T_ref: unclear)'; Vectors = 'ind-crl-future-revocation-date' },
        @{ Name = 'crl-ca-current-statement-key-compromise.der'; Number = 57
            Args = @{ Entries = @(@{ SerialHex = $X0_SERIAL; Date = $REVOCATION_DATE; Extensions = @($keyCompromise) }) }
            Fact = "revokedCertificates: cert-tsa.der (x0), revocationDate $REVOCATION_DATE, keyCompromise; same thisUpdate and cRLNumber as crl-ca-current-statement-cessation.der"
            Rules = 'W1 (equally recent CRLs with different statements)'; Vectors = 'ind-crl-different-statements*' },
        @{ Name = 'crl-ca-current-statement-cessation.der'; Number = 57
            Args = @{ Entries = @(@{ SerialHex = $X0_SERIAL; Date = $REVOCATION_DATE; Extensions = @($cessation) }) }
            Fact = "revokedCertificates: cert-tsa.der (x0), revocationDate $REVOCATION_DATE, cessationOfOperation; same thisUpdate and cRLNumber as crl-ca-current-statement-key-compromise.der"
            Rules = 'W1 (equally recent CRLs with different statements)'; Vectors = 'ind-crl-different-statements*' },
        @{ Name = 'crl-ca-later-without-entries.der'; Number = 58; Args = @{ ThisUpdate = '2027-01-12T00:00:00Z'; NextUpdate = '2027-01-22T00:00:00Z' }
            Fact = 'thisUpdate 2027-01-12T00:00:00Z, nextUpdate 2027-01-22T00:00:00Z (newer than crl-ca-current-revoked-tsa-key-compromise.der)'
            Rules = 'W4 (newer CRL without the entry of an established revocation)'; Vectors = 'rev-conflict-revocation-stays' },
        @{ Name = 'crl-root-archived-revoked-ca-key-compromise.der'; Number = 10
            Args = @{ IssuerCert = $rootCert; IssuerKey = $rootKey; ThisUpdate = '2026-10-01T00:00:00Z'; NextUpdate = '2026-10-15T00:00:00Z'
                Entries = @(@{ SerialHex = $caCert.SerialNumber.ToLowerInvariant(); Date = $REVOCATION_DATE; Extensions = @($keyCompromise) }) }
            Issuer = 'cert-root-ca.der'
            Fact = "thisUpdate 2026-10-01T00:00:00Z, nextUpdate 2026-10-15T00:00:00Z; revokedCertificates: cert-tsa-ca.der (x1), revocationDate $REVOCATION_DATE, keyCompromise"
            Rules = 'W4 (conflict for an intermediate CA)'; Vectors = 'ind-conflict-intermediate-ca' })) {
    $crlArgs = $crlCurrent.Clone()
    foreach ($k in $c.Args.Keys) { $crlArgs[$k] = $c.Args[$k] }
    $issuerFile = if ($c['Issuer']) { $c.Issuer } else { 'cert-tsa-ca.der' }
    $facts = @("kind: CRL v2, issued by $issuerFile", "crlNumber: $($c.Number)", $c.Fact)
    if (-not $c.Fact.Contains('thisUpdate')) { $facts += 'thisUpdate: 2027-01-10T00:00:00Z, nextUpdate: 2027-01-20T00:00:00Z' }
    if (-not $c.Fact.Contains('revokedCertificates')) { $facts += 'revokedCertificates: none' }
    Write-Artefact $c.Name (New-RawCrl -Number $c.Number @crlArgs) -Facts ($facts + @("note: $rawCrlFacts")) `
        -Rules $c.Rules -Vectors $c.Vectors
}
Write-Artefact 'crl-undecodable.der' ([Convert]::FromHexString('3003020100')) `
    -Facts @('kind: SEQUENCE { INTEGER 0 }: valid DER, but not a CertificateList') `
    -Rules 'W1 (a CRL that does not decode is discarded)' -Vectors 'ok-embedded-crl-undecodable'
$x1NoCrlSign = New-CaVariant -Serial ([byte[]](0x10, 0x24)) -KeyUsage 'KeyCertSign'
Write-Artefact 'cert-tsa-ca-no-crl-sign.der' $x1NoCrlSign.RawData `
    -Facts (Get-CertFacts 'certificate, x1 variant with the TSA CA key and name, issued by cert-root-ca.der' $CA_NAME '1024' `
        '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z' 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' `
        'basicConstraints critical cA pathLen 0; keyUsage critical keyCertSign (no cRLSign)') `
    -Rules 'W1 (CRL issuer without cRLSign)' -Vectors 'ind-crl-issuer-not-crl-signer'
$uriHex = [Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes('http://pqc-ers-test.invalid/root-ca.crl')).ToLowerInvariant()
$cdpReasons = New-Tlv '30' (New-Tlv '30' (New-Tlv 'a0' (New-Tlv 'a0' (New-Tlv '86' $uriHex))), '81020560')
$x1Reasons = New-CaVariant -Serial ([byte[]](0x10, 0x25)) `
    -Cdp (New-Object "$X509.X509Extension" -ArgumentList '2.5.29.31', ([Convert]::FromHexString($cdpReasons)), $false)
Write-Artefact 'cert-tsa-ca-cdp-reasons.der' $x1Reasons.RawData `
    -Facts (Get-CertFacts 'certificate, x1 variant with the TSA CA key and name, issued by cert-root-ca.der' $CA_NAME '1025' `
        '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z' 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' `
        "$X1_STANDARD; the cRLDistributionPoints entry has reasons keyCompromise, cACompromise") `
    -Rules 'W1 (CRL does not cover every reason, RFC 5280 6.3.3 (d), (l))' -Vectors 'ind-crl-reasons-not-covered'

# Extension values that do not decode. The expected error offset counts from
# the start of the CRL (or certificate). It is found in the bytes: the faulty TLV, plus 2 (tag and
# length) where the error lies in its contents (an undefined ENUMERATED value, a BOOLEAN content, an
# IA5String octet); a negative INTEGER violates a constraint of the whole TLV and is reported at it.
$badReasonCode = '0a010b'          # ENUMERATED 11: no CRLReason has this value
$badCrlNumber = '0201ff'           # INTEGER -1: a cRLNumber is non-negative
$badIdp = '3003810102'             # onlyContainsUserCerts BOOLEAN with content 02 (DER: 00 or ff)
foreach ($c in @(
        @{ Name = 'crl-ca-reason-code-malformed.der'; Number = 59
            Args = @{ Entries = @(@{ SerialHex = '7ffc'; Date = $REVOCATION_DATE; Extensions = @((New-ExtensionHex '0603551d15' $badReasonCode)) }) }
            Fact = "revokedCertificates: serial 7ffc (not x0), revocationDate $REVOCATION_DATE, reasonCode value $badReasonCode (ENUMERATED 11, undefined)"
            Rules = 'W1 (entry extension does not decode: CRL unusable; error offset within the CRL)'; Vectors = 'ind-crl-reason-code-malformed' },
        @{ Name = 'crl-ca-crl-number-malformed.der'; Number = 60; Args = @{ CrlNumberValue = $badCrlNumber }
            Fact = "cRLNumber value $badCrlNumber (INTEGER -1, negative)"
            Rules = 'W1 (cRLNumber does not decode: CRL unusable; error offset within the CRL)'; Vectors = 'ind-crl-number-malformed' },
        @{ Name = 'crl-ca-idp-malformed.der'; Number = 61; Args = @{ Extensions = @((New-ExtensionHex '0603551d1c' $badIdp -Critical)) }
            Fact = "issuingDistributionPoint (critical) value $badIdp (BOOLEAN with content 02, not DER)"
            Rules = 'W1 (issuingDistributionPoint does not decode: CRL unusable; error offset within the CRL)'; Vectors = 'ind-crl-idp-malformed' })) {
    $crlArgs = $crlCurrent.Clone()
    foreach ($k in $c.Args.Keys) { $crlArgs[$k] = $c.Args[$k] }
    $facts = @('kind: CRL v2, issued by cert-tsa-ca.der', "crlNumber: $($c.Number)", $c.Fact,
        'thisUpdate: 2027-01-10T00:00:00Z, nextUpdate: 2027-01-20T00:00:00Z')
    if (-not $c.Fact.Contains('revokedCertificates')) { $facts += 'revokedCertificates: none' }
    Write-Artefact $c.Name (New-RawCrl -Number $c.Number @crlArgs) -Facts ($facts + @("note: $rawCrlFacts")) `
        -Rules $c.Rules -Vectors $c.Vectors
}
# x1 variant whose only distribution point has a URI that is not an IA5String (octet ff), no reasons.
$badUri = [Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes('http://pqc-ers-test.invalid/root-ca.cr')).ToLowerInvariant() + 'ff'
$badUriTlv = New-Tlv '86' $badUri
$cdpBadUri = New-Tlv '30' (New-Tlv '30' (New-Tlv 'a0' (New-Tlv 'a0' $badUriTlv)))
$x1BadUri = New-CaVariant -Serial ([byte[]](0x10, 0x26)) `
    -Cdp (New-Object "$X509.X509Extension" -ArgumentList '2.5.29.31', ([Convert]::FromHexString($cdpBadUri)), $false)
Write-Artefact 'cert-tsa-ca-cdp-uri-undecodable.der' $x1BadUri.RawData `
    -Facts (Get-CertFacts 'certificate, x1 variant with the TSA CA key and name, issued by cert-root-ca.der' $CA_NAME '1026' `
        '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z' 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' `
        "$X1_STANDARD; the only cRLDistributionPoints entry has no reasons and a URI ending in octet ff (not IA5)") `
    -Rules 'W1 (a distribution point name that does not decode never gives full reason coverage)' -Vectors 'ind-crl-cdp-name-undecodable'

$truncated = [byte[]]$artefacts['crl-ca-current.der']
Write-Artefact 'crl-ca-current-truncated.der' $truncated[0..($truncated.Length - 2)] `
    -Facts @('kind: crl-ca-current.der without its last byte (not decodable)') `
    -Rules 'W1 (a CRL that does not decode is discarded and reported, Section 5.1)' -Vectors 'ind-current-crl-undecodable, ok-undecodable-crls-discarded'

# Token with CRLs in its unsigned crls field (RFC 4998, Section 4.2; RFC 5652, Section 5.1).
function Set-TokenCrls([byte[]]$Token, [string[]]$CrlFiles) {
    $split = Split-SignedData $Token
    $encoded = foreach ($f in $CrlFiles) { Get-ArtefactHex $f }
    $split.Parts.Insert($split.Parts.Count - 1, (New-SortedSet 'a1' ([string[]]@($encoded))))
    Join-SignedData $split
}
# The embedded CRLs in their encoded (DER-sorted) order, for the embedded_crl field.
function Get-SortedCrlFiles([string[]]$CrlFiles) {
    $pairs = foreach ($f in $CrlFiles) { [pscustomobject]@{ Hex = (Get-ArtefactHex $f); File = $f } }
    $hexes = [string[]]@($pairs | ForEach-Object { $_.Hex })
    [Array]::Sort($hexes, [StringComparer]::Ordinal)
    foreach ($h in $hexes) { ($pairs | Where-Object { $_.Hex -eq $h }).File }
}
$EMBEDDED_AT_GENTIME = Get-SortedCrlFiles @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der')
# The index of the standard path each is for (embedded CRL hints in Write-TspVector).
$EMBEDDED_FOR_AT_GENTIME = @{ 'crl-ca-at-gentime.der' = '0'; 'crl-root-at-gentime.der' = '1' }
Write-Artefact 'token-crls-at-gentime.der' (Set-TokenCrls $tokenMain @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der')) `
    -Facts @('kind: token-main.der with crl-ca-at-gentime.der and crl-root-at-gentime.der in the unsigned crls field of SignedData',
        'note: signature value unchanged (the crls field is not signed)') `
    -Rules 'W1 (embedded CRLs do not establish the status at T_ref), W5 (current at genTime)' `
    -Vectors 'ind-nur-archiviert, ok-archived-at-gen-time'
$EMBEDDED_UNDECODABLE = Get-SortedCrlFiles @('crl-undecodable.der', 'crl-ca-at-gentime.der')
Write-Artefact 'token-crls-undecodable.der' (Set-TokenCrls $tokenMain @('crl-undecodable.der', 'crl-ca-at-gentime.der')) `
    -Facts @('kind: token-main.der with crl-undecodable.der and crl-ca-at-gentime.der in the unsigned crls field of SignedData',
        'note: signature value unchanged (the crls field is not signed)') `
    -Rules 'W1 (an embedded CRL that does not decode is discarded; the others are used)' `
    -Vectors 'ok-embedded-crl-undecodable'

$OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'
$OID_SHA1_WITH_RSA = '1.2.840.113549.1.1.5'
$ALG_UNKNOWN_HASH = New-Tlv '30' '060488371402', '0500'  # 2.999.20.2 with NULL, as in token-unknown-hash.der

# Accepted cases (ValidComplete).
Write-TspVector 'ok-complete' -Case 'ok-vollstaendig' -Rule 'all' -Expect 'ok' -GenTime $GEN_TIME -Accuracy '1s' `
    -Comment 'token-main.der over the five-document tree; ArchiveTimeStamp without digestAlgorithm.'
Write-TspVector 'ok-complete-single-document' -Case 'ok-vollstaendig' -Rule 'all, B1 (single document)' -Expect 'ok' `
    -Comment 'token-single-document.der; no reducedHashtree, the document hash is the root.' `
    -Document 'dokument-0' -Record (New-TspRecord -Token 'token-single-document.der' -Lists $null)
Write-TspVector 'ok-second-path' -Case 'ok-zweiter-pfad' -Rule 'Z3' -Expect 'ok' `
    -Comment 'First path via cert-tsa-ca-cross.der to cert-cross-root-ca.der is invalid; the second reaches cert-root-ca.der.' `
    -Record (New-TspRecord -Token 'token-second-path.der') `
    -Anchors @("cert-cross-root-ca.der policy=$TSA_POLICY", $ANCHOR_ROOT)
Write-TspVector 'ok-g4-cessation-of-operation' -Case 'ok-g4-cessation' -Rule 'G4' -Expect 'ok' `
    -Comment 'x0 revoked with cessationOfOperation, genTime < revocationDate < T_ref: RevokedAfterIssuance.' `
    -Current @('crl-ca-current-revoked-tsa-cessation-of-operation.der', 'crl-root-current.der') `
    -Revocation "RevokedAfterIssuance CessationOfOperation date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-cessation-of-operation.der; Good crl=crl-root-current.der"
Write-TspVector 'ok-g4-revocation-at-tref' -Case 'ok-g4-grenze-tref' -Rule 'G4' -Expect 'ok' `
    -Comment 'x0 revoked with cessationOfOperation, revocationDate = T_ref.' `
    -Current @('crl-ca-at-tref-revoked-tsa-cessation-at-tref.der', 'crl-root-current.der') `
    -Revocation "RevokedAfterIssuance CessationOfOperation date=$T_REF crl=crl-ca-at-tref-revoked-tsa-cessation-at-tref.der; Good crl=crl-root-current.der"
Write-TspVector 'ok-policy-any' -Case 'ok-policy-any' -Rule 'K7' -Expect 'ok' `
    -Comment 'Trust anchor with TsaPolicyRule::AnyAcknowledged.' -Anchors @('cert-root-ca.der policy=any')
Write-TspVector 'ok-no-accuracy' -Case 'ok-ohne-accuracy' -Rule 'G2' -Expect 'ok' -Accuracy 'unknown' `
    -Comment 'TSTInfo without accuracy: Accuracy::Unknown.' -Record (New-TspRecord -Token 'token-no-accuracy.der')
Write-TspVector 'ok-tsa-name' -Case 'ok-tsa-name' -Rule 'K6' -Expect 'ok' `
    -Comment 'TSTInfo.tsa is the subject of x0 as directoryName.' -Record (New-TspRecord -Token 'token-tsa-name.der')
Write-TspVector 'ok-digest-algorithm-absent-vs-null' -Case 'ok-digestalg-null' -Rule 'B2' -Expect 'ok' `
    -Comment 'ArchiveTimeStamp digestAlgorithm SHA-256 without parameters; messageImprint SHA-256 with NULL.' `
    -Record (New-TspRecord -Alg $ALG_SHA256)

# Structure and document binding.
Write-TspVector 'err-record-version' -Case 'err-record-version' -Rule 'S1' -Expect 'InvalidRecordVersion' `
    -Comment 'EvidenceRecord.version 2.' `
    -Record (New-Record -Version '020102' -Chains (New-Chain (New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der'))))
$otherDoc = 'anderes-dokument'
$otherLists = Copy-Lists $lists5
$otherLists[0][$otherLists[0].IndexOf($t5.Leaves[4])] = Get-TextHash $otherDoc
Write-TspVector 'err-imprint' -Case 'err-imprint' -Rule 'B1' -Expect 'MessageImprintMismatch' `
    -Comment 'Another document in place of document 4: the reduced hash tree contains its hash,',
             'but the computed root differs from the messageImprint of token-main.der.' `
    -Document $otherDoc -Record (New-TspRecord -Lists $otherLists)
Write-TspVector 'err-digest-algorithm-mismatch' -Case 'err-digestalg-widerspruch' -Rule 'B2' -Expect 'DigestAlgorithmMismatch' `
    -Detail 'ats=2.16.840.1.101.3.4.2.3 imprint=2.16.840.1.101.3.4.2.1' `
    -Comment 'ArchiveTimeStamp digestAlgorithm SHA-512, messageImprint SHA-256; digestAlgorithms lists both.' `
    -Record (New-TspRecord -Alg $ALG_SHA512 -Algs @($ALG_SHA256, $ALG_SHA512))
Write-TspVector 'err-digest-algorithm-not-listed' -Case 'err-digestalg-nicht-gelistet' -Rule 'B3' -Expect 'DigestAlgorithmNotListed' `
    -Detail 'oid=2.16.840.1.101.3.4.2.1' -Comment 'digestAlgorithms lists only SHA-384.' -Record (New-TspRecord -Algs @($ALG_SHA384))

# Token.
Write-TspVector 'err-two-signers' -Case 'err-zwei-signer' -Rule 'K1' -Expect 'SignerCount' `
    -Comment 'Two SignerInfos.' -Record (New-TspRecord -Token 'token-two-signers.der')
Write-TspVector 'err-message-digest' -Case 'err-message-digest' -Rule 'K2' -Expect 'MessageDigestMismatch' `
    -Comment 'message-digest attribute changed (K2 is checked before K3).' -Record (New-TspRecord -Token 'token-message-digest-invalid.der')
Write-TspVector 'err-signature' -Case 'err-signatur' -Rule 'K3' -Expect 'TsaSignatureInvalid' `
    -Comment 'One bit of the signature flipped.' -Record (New-TspRecord -Token 'token-signature-invalid.der')
Write-TspVector 'err-no-signing-certificate' -Case 'err-ohne-signing-cert' -Rule 'K3' -Expect 'SigningCertificateAttributeMissing' `
    -Comment 'Neither signing-certificate nor signing-certificate-v2.' -Record (New-TspRecord -Token 'token-no-signing-certificate.der')
Write-TspVector 'ind-signing-certificate-swapped' -Case 'ind-zertifikat-getauscht' -Rule 'L5, K3' -Expect 'Indeterminate' `
    -Reasons 'TsaCertificateNotMatched' -Revocation 'none' `
    -Comment 'x0 replaced by cert-tsa-same-key.der (same key); ESSCertIDv2 still names cert-tsa.der. The signer identifier',
        'is not signed, so no certificate is selected and the right one may only be missing (L5).' `
    -Record (New-TspRecord -Token 'token-signing-certificate-swapped.der')

# TSA certificate.
foreach ($v in @(
        @{ Name = 'err-eku-missing'; Case = 'err-eku-fehlt'; Token = 'token-tsa-eku-missing.der'; Problem = 'Missing'; Comment = 'x0 without extKeyUsage.' },
        @{ Name = 'err-eku-not-critical'; Case = 'err-eku-unkritisch'; Token = 'token-tsa-eku-not-critical.der'; Problem = 'NotCritical'; Comment = 'extKeyUsage of x0 not critical.' },
        @{ Name = 'err-eku-additional'; Case = 'err-eku-weitere'; Token = 'token-tsa-eku-additional.der'; Problem = 'NotExclusive'; Comment = 'extKeyUsage of x0 also contains id-kp-serverAuth.' },
        @{ Name = 'err-eku-wrong'; Case = 'err-eku-falsch'; Token = 'token-tsa-eku-wrong.der'; Problem = 'Missing'; Comment = 'extKeyUsage of x0 critical, but only id-kp-serverAuth.' })) {
    Write-TspVector $v.Name -Case $v.Case -Rule 'K4' -Expect 'TsaExtendedKeyUsage' -Detail "problem=$($v.Problem)" `
        -Comment $v.Comment -Record (New-TspRecord -Token $v.Token)
}
Write-TspVector 'err-key-usage' -Case 'err-ku' -Rule 'K5' -Expect 'TsaKeyUsageInvalid' `
    -Comment 'keyUsage of x0 only keyEncipherment.' -Record (New-TspRecord -Token 'token-tsa-ku-key-encipherment.der')
Write-TspVector 'ind-eku-missing-ess-not-evaluable' -Case 'ind-eku-missing-ess-not-evaluable' -Rule 'K3, K4' -Expect 'Indeterminate' `
    -Reasons 'Unsupported oid=2.999.20.2; X0NotBound TsaExtendedKeyUsage problem=Missing' `
    -Comment 'x0 without extKeyUsage (as err-eku-fehlt), but the only ESSCertIDv2 uses the unknown hash OID 2.999.20.2:',
        'no evaluable signed identifier binds x0, so the K4 violation is not invalid.' `
    -Record (New-TspRecord -Token 'token-tsa-eku-missing-ess-unsupported-hash.der')
Write-TspVector 'ind-eku-missing-signature-not-verifiable' -Case 'ind-eku-missing-signature-not-verifiable' -Rule 'K3, K4' -Expect 'Indeterminate' `
    -Reasons 'SignatureNotVerifiable; X0NotBound TsaExtendedKeyUsage problem=Missing' `
    -Comment 'x0 without extKeyUsage and with an even RSA modulus (as ind-signature-not-verifiable): the ESSCertIDv2 is',
        'evaluable, but the token signature cannot be verified, so the binding is not confirmed and K4 is not invalid.' `
    -Record (New-TspRecord -Token 'token-tsa-even-modulus-eku-missing.der')
Write-TspVector 'ind-tsa-name' -Case 'ind-tsa-name' -Rule 'K6' -Expect 'Indeterminate' -Reasons 'TsaNameNotConfirmed' `
    -Comment 'TSTInfo.tsa names a foreign directoryName: no exact match, the name is not confirmed.' `
    -Record (New-TspRecord -Token 'token-tsa-name-foreign.der')
Write-TspVector 'err-policy' -Case 'err-policy' -Rule 'K7' -Expect 'TsaPolicyNotAccepted' -Detail "policy=$TSA_POLICY" `
    -Comment 'Trust anchor accepts only 2.999.10.2.' -Anchors @("cert-root-ca.der policy=$OTHER_POLICY")

# Path.
Write-TspVector 'ind-no-trust-anchor' -Revocation 'none' -Case 'ind-kein-anker' -Rule 'Z1' -Expect 'Indeterminate' -Reasons 'NoTrustedPath' `
    -Comment 'cert-root-ca.der is not in the store; the store holds only cert-cross-root-ca.der.',
        'No path to a configured anchor: INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND (ETSI EN 319 102-1).' `
    -Anchors @("cert-cross-root-ca.der policy=$TSA_POLICY")
Write-TspVector 'ind-intermediate-signature' -Revocation 'none' -Case 'ind-zwischen-signatur' -Rule 'Z1' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected SignatureInvalid index=1' `
    -Comment 'Signature of x1 corrupted.' -Record (New-TspRecord -Token 'token-ca-signature-invalid.der')
Write-TspVector 'ind-issuer-not-ca' -Revocation 'none' -Case 'ind-kein-ca' -Rule 'Z1' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected NotACaCertificate index=1' `
    -Comment 'x1 without cA.' -Record (New-TspRecord -Token 'token-ca-not-ca.der')
Write-TspVector 'ind-unknown-critical-extension' -Revocation 'none' -Case 'ind-kritische-erweiterung' -Rule 'Z1' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected UnsupportedCriticalExtension index=1' `
    -Comment 'x1 with an unknown critical extension.' -Record (New-TspRecord -Token 'token-ca-unknown-critical-extension.der')

# Time rules.
Write-TspVector 'ind-gentime-after-tref' -Case 'ind-gentime-nach-tref' -Rule 'G1' -Expect 'Indeterminate' `
    -Reasons 'GenTimeAfterReferenceTime gen_time=2026-06-01T12:00:00Z reference_time=2026-06-01T11:59:59Z; RevocationDataNotCurrent index=1' `
    -Revocation 'NotEvaluated; Unknown RevocationDataNotCurrent index=1 crl=crl-root-current.der' `
    -Comment 'verification_time one second before genTime. T_ref is supplied by the caller: indeterminate (G1).',
        'The other rules still run at T_ref: the current CRLs are issued after T_ref, so they are not current.' -Time '2026-06-01T11:59:59Z'
Write-TspVector 'err-gentime-before-notbefore' -Case 'err-gentime-vor-notbefore' -Rule 'G2' -Expect 'GenTimeOutsideTsaValidity' `
    -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') -Comment 'genTime before notBefore of x0.' -Record (New-TspRecord -Token 'token-before-tsa-validity.der')
Write-TspVector 'ind-tsa-expired' -Revocation 'none' -Case 'ind-tsa-abgelaufen' -Rule 'G3' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected Expired index=0' `
    -Comment 'verification_time one second after notAfter of x0.' -Time '2031-02-01T00:00:01Z'
Write-TspVector 'ind-ca-not-yet-valid' -Revocation 'none' -Case 'ind-ca-noch-nicht-gueltig' -Rule 'G3' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected NotYetValid index=1' `
    -Comment 'x1 not yet valid at T_ref.' -Record (New-TspRecord -Token 'token-ca-not-yet-valid.der')

# Profile ERS-1B.
Write-TspVector 'ind-rsa-1024' -Case 'ind-rsa-1024' -Rule 'P2, X1' -Expect 'Indeterminate' `
    -Reasons "X0NotBound AlgorithmNotAllowed oid=$OID_RSA_ENCRYPTION" `
    -Comment 'x0 with an RSA-1024 key. The profile does not allow it, so the signature is not verified and the',
        'identity of x0 is not established: the P2 violation of the key is not invalid (X1).' `
    -Record (New-TspRecord -Token 'token-tsa-rsa1024.der')
Write-TspVector 'ind-sha1-signature' -Revocation 'none' -Case 'ind-sha1-signatur' -Rule 'Z1, P1 (hint)' -Expect 'Indeterminate' `
    -Reasons "PathAlgorithmRejected Unsupported oid=$OID_SHA1_WITH_RSA" `
    -Comment 'x0 signed with sha1WithRSAEncryption: the profile refuses the path; the diagnostic run only gives the hint.',
        'SHA-1 is not supported in any signature algorithm (P1, G-28; P2 before Phase 1c step 7a).' `
    -Record (New-TspRecord -Token 'token-tsa-sha1.der')
Write-TspVector 'ind-unknown-hash' -Case 'ind-unbekannter-hash' -Rule 'P1' -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2' `
    -Comment 'messageImprint with the unknown hash OID 2.999.20.2; digestAlgorithms lists it. hashtree = None.' `
    -Record (New-TspRecord -Token 'token-unknown-hash.der' -Algs @($ALG_UNKNOWN_HASH))
Write-TspVector 'ind-unknown-signature-algorithm' -Case 'ind-unbekanntes-verfahren' -Rule 'P1' -Expect 'Indeterminate' `
    -Reasons 'Unsupported oid=2.999.20.1.2.3.4.5.6' `
    -Comment 'SignerInfo.signatureAlgorithm is the unknown OID 2.999.20.1.2.3.4.5.6.' `
    -Record (New-TspRecord -Token 'token-unknown-signature-algorithm.der')

# Revocation.
foreach ($v in @(
        @{ Name = 'rev-key-compromise'; Case = 'rev-keycompromise'; Crl = 'crl-ca-current-revoked-tsa-key-compromise.der'; Comment = 'x0 revoked with keyCompromise after genTime.'
            Status = "Revoked KeyCompromise date=$REVOCATION_DATE" },
        @{ Name = 'rev-no-reason-code'; Case = 'rev-ohne-reasoncode'; Crl = 'crl-ca-current-revoked-tsa-no-reason.der'; Comment = 'x0 revoked without reasonCode after genTime.'
            Status = "Revoked no-reason date=$REVOCATION_DATE" },
        @{ Name = 'rev-at-gentime'; Case = 'rev-bei-gentime'; Crl = 'crl-ca-current-revoked-tsa-superseded-at-gentime.der'; Comment = 'x0 revoked with superseded, revocationDate = genTime.'
            Status = "Revoked Superseded date=$GEN_TIME" })) {
    Write-TspVector $v.Name -Case $v.Case -Rule 'G5' -Expect 'CertificateRevoked' -Detail 'index=0' `
        -Comment $v.Comment -Current @($v.Crl, 'crl-root-current.der') `
        -Revocation "$($v.Status) crl=$($v.Crl); Good crl=crl-root-current.der"
}
Write-TspVector 'rev-intermediate-ca' -Case 'rev-zwischen-ca' -Rule 'G5' -Expect 'CertificateRevoked' -Detail 'index=1' `
    -Comment 'x1 revoked with superseded after genTime; x0 is not evaluated.' -Current @('crl-ca-current.der', 'crl-root-current-revoked-ca-superseded.der') `
    -Revocation "NotEvaluated; Revoked Superseded date=$REVOCATION_DATE crl=crl-root-current-revoked-ca-superseded.der"
Write-TspVector 'rev-newer-crl-lists' -Case 'rev-neuere-crl-listet' -Rule 'W4' -Expect 'CertificateRevoked' -Detail 'index=0' `
    -Comment 'Older archived CRL without entry, current CRL lists x0 with keyCompromise: no conflict.' `
    -Archived @('crl-ca-at-gentime.der') -Current @('crl-ca-current-revoked-tsa-key-compromise.der', 'crl-root-current.der') `
    -Revocation "Revoked KeyCompromise date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-key-compromise.der gen=crl-ca-at-gentime.der; Good crl=crl-root-current.der"
Write-TspVector 'ind-no-current-crl' -Case 'ind-keine-aktuelle-crl' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'No current CRL. x1 (issued by the trust anchor) is evaluated first; x0 is not evaluated.' -Current @() `
    -Reasons 'CurrentRevocationDataMissing index=1' -Revocation 'NotEvaluated; Unknown CurrentRevocationDataMissing index=1'
Write-TspVector 'ind-crl-expired' -Case 'ind-crl-abgelaufen' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'CRL for x0 expired before T_ref.' -Current @('crl-ca-expired.der', 'crl-root-current.der') `
    -Reasons 'RevocationDataNotCurrent index=0' `
    -Revocation 'Unknown RevocationDataNotCurrent index=0 crl=crl-ca-expired.der; Good crl=crl-root-current.der'
Write-TspVector 'ind-crl-expired-at-tref' -Case 'ind-crl-abgelaufen' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'CRL for x0 with nextUpdate = T_ref (boundary).' -Current @('crl-ca-nextupdate-at-tref.der', 'crl-root-current.der') `
    -Reasons 'RevocationDataNotCurrent index=0' `
    -Revocation 'Unknown RevocationDataNotCurrent index=0 crl=crl-ca-nextupdate-at-tref.der; Good crl=crl-root-current.der'
Write-TspVector 'ind-crl-future' -Case 'ind-crl-zukunft' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'CRL for x0 with thisUpdate after T_ref.' -Current @('crl-ca-future.der', 'crl-root-current.der') `
    -Reasons 'RevocationDataNotCurrent index=0' `
    -Revocation 'Unknown RevocationDataNotCurrent index=0 crl=crl-ca-future.der; Good crl=crl-root-current.der'
Write-TspVector 'ind-crl-signature' -Case 'ind-crl-signatur' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'Signature of the CRL for x0 corrupted.' -Current @('crl-ca-current-signature-invalid.der', 'crl-root-current.der') `
    -Reasons 'RevocationDataUnverifiable index=0' `
    -Revocation 'Unknown RevocationDataUnverifiable index=0 rejected=crl-ca-current-signature-invalid.der:SignatureNotVerified; Good crl=crl-root-current.der'
Write-TspVector 'ind-certificate-hold' -Case 'ind-hold' -Rule 'W2' -Expect 'Indeterminate' `
    -Comment 'x0 on hold (certificateHold).' -Current @('crl-ca-current-revoked-tsa-certificate-hold.der', 'crl-root-current.der') `
    -Reasons 'CertificateOnHold index=0' `
    -Revocation "OnHold date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-certificate-hold.der; Good crl=crl-root-current.der"
Write-TspVector 'ind-conflicting-crls' -Case 'ind-widerspruch' -Rule 'W4' -Expect 'Indeterminate' `
    -Comment 'Archived CRL X lists x0 with keyCompromise; the newer current CRL Y does not.' `
    -Archived @('crl-ca-archived-revoked-tsa-keycompromise.der') -Reasons 'ConflictingRevocationData index=0' `
    -Revocation 'Unknown ConflictingRevocationData index=0 crl=crl-ca-current.der conflict=NotListed(crl-ca-archived-revoked-tsa-keycompromise.der,crl-ca-current.der); Good crl=crl-root-current.der'

# The three CRL cases of the rule table that need a byte-level builder or embedding.
$GOOD_ROOT = 'Good crl=crl-root-current.der'
Write-TspVector 'ind-crl-without-next-update' -Case 'ind-crl-ohne-nextupdate' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'The only CRL for x0 has no nextUpdate: never current (W1).' `
    -Current @('crl-ca-no-next-update.der', 'crl-root-current.der') -Reasons 'RevocationDataNotCurrent index=0' `
    -Revocation "Unknown RevocationDataNotCurrent index=0 crl=crl-ca-no-next-update.der; $GOOD_ROOT"
Write-TspVector 'ind-only-delta' -Case 'ind-nur-delta' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'The only CRL for x0 is a delta CRL: delta CRLs are not used.' `
    -Current @('crl-ca-delta.der', 'crl-root-current.der') -Reasons 'RevocationDataUnverifiable index=0' `
    -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=crl-ca-delta.der:DeltaCrl; $GOOD_ROOT"
Write-TspVector 'ind-only-archived' -Case 'ind-nur-archiviert' -Rule 'W1, W5' -Expect 'Indeterminate' `
    -Comment 'Only the CRLs embedded at issuance (current at genTime), no current CRL. x1 is evaluated first;',
        'x0 is not evaluated. W5 is reported for x1.' `
    -Record (New-TspRecord -Token 'token-crls-at-gentime.der') -Current @() -Embedded $EMBEDDED_AT_GENTIME -EmbeddedFor $EMBEDDED_FOR_AT_GENTIME `
    -Reasons 'CurrentRevocationDataMissing index=1' `
    -Revocation 'NotEvaluated; Unknown CurrentRevocationDataMissing index=1 gen=crl-root-at-gentime.der'
Write-TspVector 'ok-archived-at-gen-time' -Case 'ok-archived-at-gen-time' -Rule 'W1, W4, W5' -Expect 'ok' `
    -Comment 'Embedded CRLs current at genTime (W5) and current CRLs at T_ref; the older embedded CRLs without entry',
        'do not conflict with the newer current ones.' `
    -Record (New-TspRecord -Token 'token-crls-at-gentime.der') -Embedded $EMBEDDED_AT_GENTIME -EmbeddedFor $EMBEDDED_FOR_AT_GENTIME `
    -Revocation 'Good crl=crl-ca-current.der gen=crl-ca-at-gentime.der; Good crl=crl-root-current.der gen=crl-root-at-gentime.der'

# What makes a CRL usable for x0 (a matching CRL in the sense of the W rules).
foreach ($v in @(
        @{ Name = 'ok-crl-idp-matching-point'; Rule = 'W1'; Crl = 'crl-ca-idp-tsa-ca.der'; Expect = 'ok'
            Comment = 'issuingDistributionPoint names the CDP of x0 and only end-entity certificates: the CRL covers x0.'
            Status = 'Good crl=crl-ca-idp-tsa-ca.der' },
        @{ Name = 'ind-crl-idp-other-point'; Rule = 'W1'; Crl = 'crl-ca-idp-other-point.der'; Reason = 'CurrentRevocationDataMissing'
            Comment = 'issuingDistributionPoint names another distribution point: the CRL does not cover x0.'; Cause = 'OutOfScope' },
        @{ Name = 'ind-crl-idp-ca-certs-only'; Rule = 'W1'; Crl = 'crl-ca-idp-ca-certs-only.der'; Reason = 'CurrentRevocationDataMissing'
            Comment = 'issuingDistributionPoint with onlyContainsCACerts: the CRL does not cover x0.'; Cause = 'OutOfScope' },
        @{ Name = 'ind-crl-idp-indirect'; Rule = 'W1'; Crl = 'crl-ca-idp-indirect.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'Indirect CRL (indirectCRL in issuingDistributionPoint): not used.'; Cause = 'ScopeNotSupported' },
        @{ Name = 'ind-crl-unknown-critical-extension'; Rule = 'W1'; Crl = 'crl-ca-unknown-critical-extension.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'Unknown critical CRL extension (RFC 5280, Section 5.2).'; Cause = 'UnsupportedCriticalExtension(2.999.30.1)' },
        @{ Name = 'ind-crl-entry-unknown-critical-extension'; Rule = 'W1'; Crl = 'crl-ca-entry-unknown-critical-extension.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'Unknown critical extension on an entry of another certificate: the CRL is not used (RFC 5280, Section 5.3).'
            Cause = 'UnsupportedCriticalExtension(2.999.30.1)' },
        @{ Name = 'ind-crl-remove-from-crl'; Rule = 'W1'; Crl = 'crl-ca-remove-from-crl.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'Complete CRL with an entry for x0 with removeFromCRL, which only delta CRLs may carry.'; Cause = 'RemoveFromCrlEntry' },
        @{ Name = 'ind-crl-sha1-signature'; Rule = 'W1, P1'; Crl = 'crl-ca-sha1.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'CRL signed with sha1WithRSAEncryption: the profile does not support it (P1, G-28).'; Cause = 'SignatureNotVerified' },
        @{ Name = 'ind-crl-issued-before-issuer-validity'; Rule = 'W1'; Crl = 'crl-ca-before-issuer-validity.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'thisUpdate before notBefore of the issuer x1 (ETSI EN 319 102-1, 5.2.6.4 step 6).'; Cause = 'IssuedOutsideIssuerValidity' })) {
    $expect = if ($v['Expect']) { $v.Expect } else { 'Indeterminate' }
    $status = if ($v['Status']) { $v.Status } else { "Unknown $($v.Reason) index=0 rejected=$($v.Crl):$($v.Cause)" }
    $reasons = if ($v['Reason']) { "$($v.Reason) index=0" } else { '' }
    Write-TspVector $v.Name -Case $v.Name -Rule $v.Rule -Expect $expect -Comment $v.Comment `
        -Current @($v.Crl, 'crl-root-current.der') -Reasons $reasons -Revocation "$status; $GOOD_ROOT"
}
$TRUNCATED = "crl-ca-current-truncated.der:Undecodable(TruncatedDer offset=$($artefacts['crl-ca-current-truncated.der'].Length))"
$UNDECODABLE = 'crl-undecodable.der:Undecodable(MalformedDer offset=2)'
Write-TspVector 'ind-current-crl-undecodable' -Case 'ind-current-crl-undecodable' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'The only current CRL for x0 does not decode: it is discarded and reported (Section 5.1), and x0 has no',
        'current CRL. The offset is the end of crl-ca-current-truncated.der, where the outer SEQUENCE needs one more byte.' `
    -Current @('crl-ca-current-truncated.der', 'crl-root-current.der') -Reasons 'CurrentRevocationDataMissing index=0' `
    -Revocation "Unknown CurrentRevocationDataMissing index=0; $GOOD_ROOT" -Discarded $TRUNCATED
Write-TspVector 'ok-undecodable-crls-discarded' -Case 'ok-undecodable-crls-discarded' -Rule 'W1, W4' -Expect 'ok' `
    -Comment 'An archived and a current CRL that do not decode are discarded and reported; the other CRLs suffice.' `
    -Archived @('crl-ca-current-truncated.der') `
    -Current @('crl-ca-current-truncated.der', 'crl-ca-current.der', 'crl-root-current.der') `
    -Revocation $REVOCATION_STANDARD -Discarded @($TRUNCATED, $TRUNCATED)
Write-TspVector 'ok-current-crl-newest' -Case 'ok-current-crl-newest' -Rule 'W1' -Expect 'ok' `
    -Comment 'Two current CRLs for x0: the one with the later thisUpdate (crl-ca-current.der) is used.' `
    -Current @('crl-ca-current-older.der', 'crl-ca-current.der', 'crl-root-current.der') `
    -Revocation "Good crl=crl-ca-current.der rejected=crl-ca-current-older.der:NotSelected; $GOOD_ROOT"
Write-TspVector 'ok-current-crl-newest-reversed-input' -Case 'ok-current-crl-newest-reversed-input' -Rule 'W1' -Expect 'ok' `
    -Comment 'As ok-current-crl-newest with current_crls in reverse order: the result does not depend on it.' `
    -Current @('crl-root-current.der', 'crl-ca-current.der', 'crl-ca-current-older.der') `
    -Revocation "Good crl=crl-ca-current.der rejected=crl-ca-current-older.der:NotSelected; $GOOD_ROOT"

# Further W1 and W4 cases.
foreach ($v in @(
        @{ Name = 'ind-crl-idp-only-some-reasons'; Crl = 'crl-ca-idp-only-some-reasons.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'issuingDistributionPoint with onlySomeReasons: partitioned CRLs are not supported.'; Cause = 'ScopeNotSupported' },
        @{ Name = 'ind-crl-idp-relative-name'; Crl = 'crl-ca-idp-relative-name.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'issuingDistributionPoint with nameRelativeToCRLIssuer: not supported.'; Cause = 'ScopeNotSupported' },
        @{ Name = 'ind-crl-entry-critical-invalidity-date'; Crl = 'crl-ca-entry-critical-invalidity-date.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'Critical invalidityDate on an entry of another certificate: not processed, so the CRL is not used.'
            Cause = 'UnsupportedCriticalExtension(2.5.29.24)' },
        @{ Name = 'ind-crl-remove-from-crl-other-serial'; Crl = 'crl-ca-remove-from-crl-other-serial.der'; Reason = 'RevocationDataUnverifiable'
            Comment = 'removeFromCRL on an entry of another certificate: the complete CRL is not usable.'; Cause = 'RemoveFromCrlEntry' })) {
    Write-TspVector $v.Name -Case $v.Name -Rule 'W1' -Expect 'Indeterminate' -Comment $v.Comment `
        -Current @($v.Crl, 'crl-root-current.der') -Reasons "$($v.Reason) index=0" `
        -Revocation "Unknown $($v.Reason) index=0 rejected=$($v.Crl):$($v.Cause); $GOOD_ROOT"
}
Write-TspVector 'ind-crl-future-revocation-date' -Case 'ind-crl-future-revocation-date' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'The selected, fresh CRL lists x0 with a revocationDate after T_ref (and after its thisUpdate): unclear.' `
    -Current @('crl-ca-future-revocation-date.der', 'crl-root-current.der') -Reasons 'RevocationDataUnverifiable index=0' `
    -Revocation "Unknown RevocationDataUnverifiable index=0 crl=crl-ca-future-revocation-date.der; $GOOD_ROOT"
$differentStatements = 'Unknown ConflictingRevocationData index=0 conflict=DifferentStatements(crl-ca-current-statement-key-compromise.der,crl-ca-current-statement-cessation.der)'
Write-TspVector 'ind-crl-different-statements' -Case 'ind-crl-different-statements' -Rule 'W1, W4' -Expect 'Indeterminate' `
    -Comment 'Two current CRLs with the same thisUpdate and cRLNumber list x0 with different reasons: neither is selected.' `
    -Current @('crl-ca-current-statement-key-compromise.der', 'crl-ca-current-statement-cessation.der', 'crl-root-current.der') `
    -Reasons 'ConflictingRevocationData index=0' -Revocation "$differentStatements; $GOOD_ROOT"
Write-TspVector 'ind-crl-different-statements-reversed-input' -Case 'ind-crl-different-statements-reversed-input' -Rule 'W1, W4' `
    -Expect 'Indeterminate' -Comment 'As ind-crl-different-statements with current_crls in another order: same result.' `
    -Current @('crl-root-current.der', 'crl-ca-current-statement-cessation.der', 'crl-ca-current-statement-key-compromise.der') `
    -Reasons 'ConflictingRevocationData index=0' -Revocation "$differentStatements; $GOOD_ROOT"
Write-TspVector 'ind-conflict-intermediate-ca' -Case 'ind-conflict-intermediate-ca' -Rule 'W4' -Expect 'Indeterminate' `
    -Comment 'An archived root CRL lists x1 with keyCompromise; the newer current root CRL does not. x0 is not evaluated.' `
    -Archived @('crl-root-archived-revoked-ca-key-compromise.der') -Reasons 'ConflictingRevocationData index=1' `
    -Revocation 'NotEvaluated; Unknown ConflictingRevocationData index=1 crl=crl-root-current.der conflict=NotListed(crl-root-archived-revoked-ca-key-compromise.der,crl-root-current.der)'
Write-TspVector 'rev-conflict-revocation-stays' -Case 'rev-conflict-revocation-stays' -Rule 'W4, G5' -Expect 'CertificateRevoked' -Detail 'index=0' `
    -Comment 'The selected current CRL revokes x0 with keyCompromise; a newer archived CRL does not list it. The',
        'established revocation stays (W4), the conflict is reported beside it.' `
    -Current @('crl-ca-current-revoked-tsa-key-compromise.der', 'crl-root-current.der') -Archived @('crl-ca-later-without-entries.der') `
    -Revocation "Revoked KeyCompromise date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-key-compromise.der conflict=NotListed(crl-ca-current-revoked-tsa-key-compromise.der,crl-ca-later-without-entries.der); $GOOD_ROOT"
$x1Path = @{ Record = (New-TspRecord -Token 'token-certificates-tsa-only.der'); TrustAnchor = 'cert-root-ca.der' }
Write-TspVector 'ind-crl-issuer-not-crl-signer' -Case 'ind-crl-issuer-not-crl-signer' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'x1 (cert-tsa-ca-no-crl-sign.der) has keyUsage without cRLSign: its CRL for x0 is not usable.' `
    -Extra @('cert-tsa-ca-no-crl-sign.der') -Path @('cert-tsa.der', 'cert-tsa-ca-no-crl-sign.der') @x1Path `
    -Reasons 'RevocationDataUnverifiable index=0' `
    -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=crl-ca-current.der:IssuerNotCrlSigner; $GOOD_ROOT"
Write-TspVector 'ind-crl-reasons-not-covered' -Case 'ind-crl-reasons-not-covered' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'The only distribution point of x1 (cert-tsa-ca-cdp-reasons.der) has reasons keyCompromise and cACompromise:',
        'the root CRL without an entry does not show x1 unrevoked for the other reasons. x0 is not evaluated.' `
    -Extra @('cert-tsa-ca-cdp-reasons.der') -Path @('cert-tsa.der', 'cert-tsa-ca-cdp-reasons.der') @x1Path `
    -Reasons 'RevocationReasonsNotCovered index=1' `
    -Revocation 'NotEvaluated; Unknown RevocationReasonsNotCovered index=1 crl=crl-root-current.der'
Write-TspVector 'ok-embedded-crl-undecodable' -Case 'ok-embedded-crl-undecodable' -Rule 'W1, W5' -Expect 'ok' `
    -Comment 'One CRL in the token does not decode: it is discarded and reported, the other one is used for W5.',
        'The offset counts within the CRL: the INTEGER at offset 2 stands where tbsCertList is expected.' `
    -Record (New-TspRecord -Token 'token-crls-undecodable.der') -Embedded $EMBEDDED_UNDECODABLE `
    -EmbeddedFor @{ 'crl-undecodable.der' = 'none'; 'crl-ca-at-gentime.der' = '0' } `
    -Revocation "Good crl=crl-ca-current.der gen=crl-ca-at-gentime.der; $GOOD_ROOT" `
    -Discarded 'crl-undecodable.der:Undecodable(MalformedDer offset=2)'

# Lazy values must decode completely before a decision. A matching URI precedes
# the directoryName, and a valid attribute precedes the invalid UTF8String.
$badString = '0c0463726cff'
$badAttribute = New-Tlv '30' '060355040b', $badString
$badDirectory = New-Tlv 'a4' (New-Tlv '30' (New-Tlv '31' $rdnCrl), (New-Tlv '31' $badAttribute))
$matchingUri = New-Tlv '86' (Get-Utf8Hex 'http://pqc-ers-test.invalid/tsa-ca.crl')
$badFullName = New-Tlv 'a0' $matchingUri, $badDirectory
$badRelative = New-SortedSet 'a1' @($rdnCrl, $badAttribute)
$badPolicyCert = New-CaVariant -Serial ([byte[]](0x10, 0x29)) `
    -Extra @((New-Object "$X509.X509Extension" -ArgumentList '2.5.29.32', ([Convert]::FromHexString($badPolicies)), $false))
Write-Artefact 'cert-tsa-ca-bad-policy.der' $badPolicyCert.RawData `
    -Facts (Get-CertFacts 'certificate, x1 variant issued by cert-root-ca.der' $CA_NAME '1029' `
        '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z' 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' `
        "$X1_STANDARD; certificatePolicies: invalid second notice number in a policy qualifier") `
    -Rules 'Z1 (decode all policy qualifiers before path building)' -Vectors 'ind-path-bad-policy, ok-path-bad-policy-alternative'
Write-TspVector 'ind-path-bad-policy' -Case 'ind-path-bad-policy' -Rule 'Z1' -Expect 'Indeterminate' `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra @('cert-tsa-ca-bad-policy.der') `
    -Comment 'The only intermediate, an extra certificate, has an undecodable policy qualifier: it is discarded',
        'by the candidate check before any use. No path is chosen.' `
    -Reasons 'NoTrustedPath' -Revocation 'none' -DiscardedExtra @('cert-tsa-ca-bad-policy.der:MalformedDer offset=14')
Write-TspVector 'ok-path-bad-policy-alternative' -Case 'ok-path-bad-policy-alternative' -Rule 'Z1' -Expect 'ok' `
    -Extra @('cert-tsa-ca-bad-policy.der') -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
    -DiscardedExtra @('cert-tsa-ca-bad-policy.der:MalformedDer offset=14') `
    -Comment 'The extra intermediate with an undecodable policy qualifier is discarded by the candidate check. The complete path in the token remains usable.'
# Z1: x1 variants with one undecodable extension each; complete decoding excludes the candidate
# before path building. Without it, Bouncy Castle never reaches the invalid element of the SAN,
# nameConstraints (the excluded subtree differs in its first RDN) or EKU variant, and the path is
# valid; it reads policyMappings completely and refuses the path at index 1 (Malformed).
$okEku = '06082b06010505070308'
$mapping = New-Tlv '30' '060488371e01', '060488371e02'  # 2.999.30.1 -> 2.999.30.2
foreach ($v in @(
        @{ Name = 'san'; Serial = 0x2b; Discarded = 'MalformedDer offset=31'; Oid = '2.5.29.17'; Critical = $false; Value = (New-Tlv '30' $brokenDirectoryName)
            Ext = 'subjectAltName: one directoryName (CN=crl, then an OU attribute with the invalid UTF8String 0c0463726cff)' },
        @{ Name = 'name-constraints'; Serial = 0x2c; Discarded = 'MalformedDer offset=35'; Oid = '2.5.29.30'; Critical = $true
            Value = (New-Tlv '30' (New-Tlv 'a1' (New-Tlv '30' $brokenDirectoryName)))
            Ext = 'nameConstraints critical: one excluded directoryName subtree (CN=crl, then an OU attribute with the invalid UTF8String 0c0463726cff); its first RDN differs from the first RDN of every subject' },
        @{ Name = 'eku'; Serial = 0x2d; Discarded = 'MalformedDer offset=14'; Oid = '2.5.29.37'; Critical = $false; Value = (New-Tlv '30' $okEku, '0600')
            Ext = 'extKeyUsage: id-kp-timeStamping, then an empty OBJECT IDENTIFIER (0600)' },
        @{ Name = 'policy-mappings'; Serial = 0x2e; Discarded = 'MalformedDer offset=24'; Oid = '2.5.29.33'; Critical = $false; Value = (New-Tlv '30' $mapping, (New-Tlv '30' '060488371e03', '0500'))
            Ext = 'policyMappings: 2.999.30.1 to 2.999.30.2, then a mapping with NULL in place of subjectDomainPolicy' })) {
    $file = "cert-tsa-ca-bad-$($v.Name).der"
    $cert = New-CaVariant -Serial ([byte[]](0x10, $v.Serial)) `
        -Extra @((New-Object "$X509.X509Extension" -ArgumentList $v.Oid, ([Convert]::FromHexString($v.Value)), $v.Critical))
    Write-Artefact $file $cert.RawData `
        -Facts (Get-CertFacts 'certificate, x1 variant issued by cert-root-ca.der' $CA_NAME ('10{0:x2}' -f $v.Serial) `
            '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z' 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' `
            "$X1_STANDARD; $($v.Ext)") `
        -Rules 'Z1 (decode the path extensions of x1 before path building)' -Vectors "ind-path-bad-$($v.Name)"
    Write-TspVector "ind-path-bad-$($v.Name)" -Case "ind-path-bad-$($v.Name)" -Rule 'Z1' -Expect 'Indeterminate' `
        -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra @($file) `
        -Comment "The only intermediate, an extra certificate, has an undecodable $($v.Oid) extension: it is discarded",
            'by the candidate check before any use. No path is chosen.' `
        -Reasons 'NoTrustedPath' -Revocation 'none' -DiscardedExtra @("${file}:$($v.Discarded)")
}
Write-TspVector 'ind-tsa-bad-aki' -Case 'ind-tsa-bad-aki' -Rule 'Z1, L5' -Expect 'Indeterminate' `
    -Record (New-TspRecord -Token 'token-tsa-bad-aki.der') -Reasons 'TsaCertificateNotFound' `
    -DiscardedEmbedded @('1 cert-tsa-bad-aki.der:MalformedDer offset=55') `
    -Comment 'The only TSA certificate in the token has an authorityKeyIdentifier whose authorityCertIssuer does not decode.',
        'Bouncy Castle would discard the error and build the path by name. The candidate check, which decodes every extension it reads, discards it,',
        'so no candidate remains for x0.' -Revocation 'none'

# K7: a trust anchor whose issuer name does not decode completely (subject, key and extensions of
# cert-root-ca.der; issuer CN=crl, then an OU attribute with an invalid UTF8String).
# .NET refuses the invalid name, so the certificate is issued with the valid OU value 'crlx' of
# the same length, which is then replaced in tbsCertificate before signing it again.
$placeholderIssuer = $brokenDirectoryName.Substring(4).Replace('0c0463726cff', '0c0463726c78')
$placeholderRoot = New-TestCertificate -Subject $ROOT_NAME -Key $rootKey `
    -IssuerName (New-Object "$X509.X500DistinguishedName" -ArgumentList (, [byte[]][Convert]::FromHexString($placeholderIssuer))) `
    -IssuerKey $rootKey -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2046-01-01T00:00:00Z' -Serial ([byte[]](0x10, 0x2f)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $false, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'))
$rootReader = [System.Formats.Asn1.AsnReader]::new($placeholderRoot.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER)
$badIssuerTbs = Edit-UniqueHex $rootReader.ReadSequence().ReadEncodedValue().ToArray() '0c0463726c78' '0c0463726cff'
$badIssuerSignature = $rootKey.SignData($badIssuerTbs, $HASH_SHA256, $PKCS1)
$badIssuerRoot = [Convert]::FromHexString((New-Tlv '30' ([Convert]::ToHexString($badIssuerTbs)), $ALG_SHA256_RSA,
    (New-Tlv '03' ('00' + [Convert]::ToHexString($badIssuerSignature)))))
Write-Artefact 'cert-root-ca-bad-issuer.der' $badIssuerRoot -Facts @(
    'kind: certificate, signed with the key of cert-root-ca.der (offered as trust anchor)',
    "subject: $ROOT_NAME", 'issuer: CN=crl, then an OU attribute with the invalid UTF8String 0c0463726cff',
    'serialNumber: 102f', 'validity: 2026-01-01T00:00:00Z .. 2046-01-01T00:00:00Z',
    'key: RSA-2048 (key of cert-root-ca.der); signature: sha256WithRSAEncryption',
    'extensions: subjectKeyIdentifier; basicConstraints critical cA; keyUsage critical keyCertSign, cRLSign') `
    -Rules 'K7 (the store decodes an anchor completely)' -Vectors 'err-anchor-undecodable'
Write-TspVector 'err-anchor-undecodable' -Case 'err-anchor-undecodable' -Rule 'K7' -Expect 'TrustAnchorDecode' `
    -Anchors @("cert-root-ca-bad-issuer.der policy=$TSA_POLICY") `
    -Comment 'TrustAnchorStore::add refuses the anchor. Bouncy Castle uses only its subject and key, so',
        'without complete decoding the path to this anchor is accepted (RevocationDataUnverifiable for x1).'

# K1/K2: unsigned SignedData.digestAlgorithms of token-main.der with a second element that is not an
# AlgorithmIdentifier (SEQUENCE with an INTEGER). It sorts after the SHA-256 element.
$badAlgorithm = New-Tlv '30' (New-Tlv '02' ('01' + '00' * 12))
$split = Split-SignedData $tokenMain
if ($split.Parts[1] -ne (New-Tlv '31' $ALG_SHA256)) { throw 'token-main.der must list only SHA-256 without parameters' }
$split.Parts[1] = New-SortedSet '31' @($ALG_SHA256, $badAlgorithm)
if (-not $split.Parts[1].EndsWith($badAlgorithm)) { throw 'The invalid element must come second' }
Write-Artefact 'token-digest-algorithms-bad-second.der' (Join-SignedData $split) `
    -Facts (@('kind: token-main.der with a second, unsigned SignedData.digestAlgorithms element',
        "digestAlgorithms: SHA-256 without parameters, then $badAlgorithm (SEQUENCE with an INTEGER, not an AlgorithmIdentifier)",
        'TSTInfo, signedAttrs and signature: unchanged from token-main.der')) `
    -Rules 'K1 (decode SignedData.digestAlgorithms completely)' -Vectors 'err-token-digest-algorithms-bad-second'
Write-TspVector 'err-token-digest-algorithms-bad-second' -Case 'err-token-digest-algorithms-bad-second' -Rule 'K1' -Expect 'MalformedDer' `
    -Record (New-TspRecord -Token 'token-digest-algorithms-bad-second.der') `
    -Comment 'The signer uses the first element (SHA-256); the second element does not decode.'
Write-TspVector 'err-record-digest-algorithms-bad-second' -Case 'err-record-digest-algorithms-bad-second' -Rule 'B3' -Expect 'MalformedDer' `
    -Record (New-TspRecord -Token 'token-unknown-hash.der' -Algs @($ALG_UNKNOWN_HASH, $badAlgorithm)) `
    -Comment 'EvidenceRecord.digestAlgorithms lists 2.999.20.2, then an element that is not an AlgorithmIdentifier.',
        'The record is refused before the unsupported hash algorithm makes the result indeterminate.'

# K1, K2, K3: TSTInfo, repeated attributes and signingCertificate (v1) decoding.
Write-TspVector 'ind-tst-extension-critical' -Case 'ind-tst-extension-critical' -Rule 'K1' -Expect 'Indeterminate' `
    -Reasons 'TstInfoCriticalExtensionNotSupported oid=2.999.30.1' `
    -Record (New-TspRecord -Token 'token-tst-extension-critical.der') `
    -Comment 'TSTInfo has the critical extension 2.999.30.1, which ers-verify does not process.'
Write-TspVector 'ok-tst-extension-non-critical' -Case 'ok-tst-extension-non-critical' -Rule 'K1' -Expect 'ok' `
    -IgnoredExtensions @('2.999.30.2') -Record (New-TspRecord -Token 'token-tst-extension-non-critical.der') `
    -Comment 'TSTInfo has the non-critical extension 2.999.30.2: ignored and listed in the report.'
Write-TspVector 'err-tsa-name-undecodable' -Case 'err-tsa-name-undecodable' -Rule 'K1' -Expect 'MalformedDer' `
    -Record (New-TspRecord -Token 'token-tsa-name-undecodable.der') `
    -Comment 'TSTInfo.tsa: the CN value of the directoryName is an invalid UTF8String.',
        'An element-wise name comparison alone would give TsaNameNotConfirmed.'
Write-TspVector 'err-content-type-repeated' -Case 'err-content-type-repeated' -Rule 'K2' -Expect 'SignedAttributeRepeated' `
    -Detail 'name=content-type' -Record (New-TspRecord -Token 'token-content-type-repeated.der') `
    -Comment 'Two identical content-type attributes (RFC 5652, Section 11.1: MUST NOT include multiple instances).'
Write-TspVector 'err-message-digest-repeated' -Case 'err-message-digest-repeated' -Rule 'K2' -Expect 'SignedAttributeRepeated' `
    -Detail 'name=message-digest' -Record (New-TspRecord -Token 'token-message-digest-repeated.der') `
    -Comment 'Two identical message-digest attributes (RFC 5652, Section 11.2: MUST NOT include multiple instances).'
Write-TspVector 'err-ess-v1-bad-second-id' -Case 'err-ess-v1-bad-second-id' -Rule 'K3' -Expect 'MalformedDer' `
    -Record (New-TspRecord -Token 'token-ess-v1-bad-second-id.der') `
    -Comment 'signingCertificate (v1): a valid ESSCertID of x0, then NULL in place of a second ESSCertID.'
# Without complete decoding, the directory variants would give Good (the URI matches, or no name is
# compared at all), and the relative IDP variant ScopeNotSupported instead of Undecodable.
foreach ($v in @(
        @{ Kind = 'directory'; Point = $badFullName; Serial = 0x27; Number = 62
            Field = 'fullName: URI http://pqc-ers-test.invalid/tsa-ca.crl, then a directoryName (CN=crl; OU) whose OU attribute'
            IdpNote = 'The URI matches the distribution point of x0; the CRL must not cover x0.' },
        @{ Kind = 'relative'; Point = $badRelative; Serial = 0x28; Number = 63
            Field = 'nameRelativeToCRLIssuer: CN=crl, then an OU attribute that'
            IdpNote = 'Undecodable takes precedence over ScopeNotSupported.' })) {
    $point = New-Tlv '30' (New-Tlv 'a0' $v.Point)
    $description = "$($v.Field) contains an invalid UTF8String ($badString)"
    $certFile = "cert-tsa-ca-cdp-$($v.Kind)-undecodable.der"
    $case = "ind-crl-cdp-$($v.Kind)-undecodable"
    $cdp = New-Tlv '30' $point
    $cert = New-CaVariant -Serial ([byte[]](0x10, $v.Serial)) `
        -Cdp (New-Object "$X509.X509Extension" -ArgumentList '2.5.29.31', ([Convert]::FromHexString($cdp)), $false)
    Write-Artefact $certFile $cert.RawData `
        -Facts (Get-CertFacts 'certificate, x1 variant issued by cert-root-ca.der' $CA_NAME $cert.SerialNumber `
            '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z' 'RSA-2048 (key of cert-tsa-ca.der); signature: sha256WithRSAEncryption' `
            "$X1_STANDARD; cRLDistributionPoints: $description") -Rules 'W1 (undecodable nested name)' -Vectors $case
    $offset = (Get-Offset (Get-ArtefactHex $certFile) $badString) + 2
    Write-TspVector $case -Case $case -Rule 'W1' -Expect 'Indeterminate' `
        -Comment "x1 cRLDistributionPoints: $description. No reasons.",
            'The root CRL has no issuingDistributionPoint, so no name is compared: the name is decoded anyway.' `
        -Extra @($certFile) -Path @('cert-tsa.der', $certFile) @x1Path -Reasons 'RevocationDataUnverifiable index=1' `
        -Revocation "NotEvaluated; Unknown RevocationDataUnverifiable index=1 rejected=crl-root-current.der:Undecodable(MalformedDer offset=$offset)"

    $crlFile = "crl-ca-idp-$($v.Kind)-undecodable.der"
    $case = "ind-crl-idp-$($v.Kind)-undecodable"
    $idp = New-ExtensionHex '0603551d1c' $point -Critical
    Write-Artefact $crlFile (New-RawCrl -Number $v.Number -Extensions @($idp) @crlCurrent) `
        -Facts @('kind: CRL v2, issued by cert-tsa-ca.der', "crlNumber: $($v.Number)", "issuingDistributionPoint (critical): $description",
            'thisUpdate: 2027-01-10T00:00:00Z, nextUpdate: 2027-01-20T00:00:00Z', 'revokedCertificates: none', "note: $rawCrlFacts") `
        -Rules 'W1 (undecodable nested name)' -Vectors $case
    $offset = (Get-Offset (Get-ArtefactHex $crlFile) $badString) + 2
    Write-TspVector $case -Case $case -Rule 'W1' -Expect 'Indeterminate' `
        -Comment "issuingDistributionPoint: $description.", "Decoded before matching or rejecting the scope. $($v.IdpNote)" `
        -Current @($crlFile, 'crl-root-current.der') -Reasons 'RevocationDataUnverifiable index=0' `
        -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=${crlFile}:Undecodable(MalformedDer offset=$offset); $GOOD_ROOT"
}

# CRL extension values that do not decode.
function Get-CrlErrorOffset([string]$File, [string]$Part) { Get-Offset (Get-ArtefactHex $File) $Part }
foreach ($v in @(
        @{ Name = 'ind-crl-reason-code-malformed'; Crl = 'crl-ca-reason-code-malformed.der'; Part = $badReasonCode; Kind = 'MalformedDer'; Contents = 2
            Comment = 'reasonCode of another entry does not decode (ENUMERATED 11). The offset is that of its contents in the CRL.' },
        @{ Name = 'ind-crl-number-malformed'; Crl = 'crl-ca-crl-number-malformed.der'; Part = $badCrlNumber; Kind = 'MalformedDer'; Contents = 0
            Comment = 'cRLNumber does not decode (negative). The offset is that of the INTEGER TLV in the CRL.' },
        @{ Name = 'ind-crl-idp-malformed'; Crl = 'crl-ca-idp-malformed.der'; Part = '810102'; Kind = 'NonCanonicalDer'; Contents = 2
            Comment = 'issuingDistributionPoint does not decode (BOOLEAN 02). The offset is that of the BOOLEAN contents in the CRL.' })) {
    $offset = (Get-CrlErrorOffset $v.Crl $v.Part) + $v.Contents
    Write-TspVector $v.Name -Case $v.Name -Rule 'W1' -Expect 'Indeterminate' -Comment $v.Comment `
        -Current @($v.Crl, 'crl-root-current.der') -Reasons 'RevocationDataUnverifiable index=0' `
        -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=$($v.Crl):Undecodable($($v.Kind) offset=$offset); $GOOD_ROOT"
}
$uriOffset = (Get-Offset (Get-ArtefactHex 'cert-tsa-ca-cdp-uri-undecodable.der') $badUriTlv) + 2
Write-TspVector 'ind-crl-cdp-name-undecodable' -Case 'ind-crl-cdp-name-undecodable' -Rule 'W1' -Expect 'Indeterminate' `
    -Comment 'The distribution point of x1 (cert-tsa-ca-cdp-uri-undecodable.der) has no reasons and a URI that does not decode;',
        'the root CRL names no distribution point. The name is decoded anyway: the CRL is unusable for x1, never Good.',
        'The offset is that of the URI contents in the certificate. x0 is not evaluated.' `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -TrustAnchor 'cert-root-ca.der' `
    -Extra @('cert-tsa-ca-cdp-uri-undecodable.der') -Path @('cert-tsa.der', 'cert-tsa-ca-cdp-uri-undecodable.der') `
    -Reasons 'RevocationDataUnverifiable index=1' `
    -Revocation "NotEvaluated; Unknown RevocationDataUnverifiable index=1 rejected=crl-root-current.der:Undecodable(MalformedDer offset=$uriOffset)"
Write-TspVector 'ok-undecodable-current-crls-order-a' -Case 'ok-undecodable-current-crls-order-a' -Rule 'W1' -Expect 'ok' `
    -Comment 'Two current CRLs that do not decode, beside the usable ones; the report lists them by encoding.' `
    -Current @('crl-ca-current-truncated.der', 'crl-undecodable.der', 'crl-ca-current.der', 'crl-root-current.der') `
    -Revocation $REVOCATION_STANDARD -Discarded @($UNDECODABLE, $TRUNCATED)
Write-TspVector 'ok-undecodable-current-crls-order-b' -Case 'ok-undecodable-current-crls-order-b' -Rule 'W1' -Expect 'ok' `
    -Comment 'As ok-undecodable-current-crls-order-a with the two undecodable CRLs swapped: identical report.' `
    -Current @('crl-undecodable.der', 'crl-ca-current-truncated.der', 'crl-ca-current.der', 'crl-root-current.der') `
    -Revocation $REVOCATION_STANDARD -Discarded @($UNDECODABLE, $TRUNCATED)
Write-TspVector 'rev-crl-number-selects' -Case 'rev-crl-number-selects' -Rule 'W1, G5' -Expect 'CertificateRevoked' -Detail 'index=0' `
    -Comment 'crl-ca-current.der (cRLNumber 5) and crl-ca-current-statement-key-compromise.der (cRLNumber 57) have the same',
        'thisUpdate: the greater cRLNumber selects the second, which revokes x0. The older one without the entry is no conflict.' `
    -Current @('crl-ca-current.der', 'crl-ca-current-statement-key-compromise.der', 'crl-root-current.der') `
    -Revocation "Revoked KeyCompromise date=$REVOCATION_DATE crl=crl-ca-current-statement-key-compromise.der rejected=crl-ca-current.der:NotSelected; $GOOD_ROOT"

# The remaining values of G4 and G5 (CRLs built for the value sets).
foreach ($v in @(
        @{ Name = 'ok-g4-unspecified'; Reason = 'Unspecified'; Suffix = 'unspecified'; Expect = 'ok' },
        @{ Name = 'ok-g4-affiliation-changed'; Reason = 'AffiliationChanged'; Suffix = 'affiliation-changed'; Expect = 'ok' },
        @{ Name = 'ok-g4-superseded'; Reason = 'Superseded'; Suffix = 'superseded'; Expect = 'ok' },
        @{ Name = 'rev-ca-compromise'; Reason = 'CACompromise'; Suffix = 'ca-compromise'; Expect = 'CertificateRevoked' })) {
    $crl = "crl-ca-current-revoked-tsa-$($v.Suffix).der"
    $reason = $v.Reason -replace '^CACompromise$', 'CaCompromise'
    $status = if ($v.Expect -eq 'ok') { "RevokedAfterIssuance $reason" } else { "Revoked $reason" }
    $rule = if ($v.Expect -eq 'ok') { 'G4' } else { 'G5' }
    $detail = if ($v.Expect -eq 'ok') { '' } else { 'index=0' }
    Write-TspVector $v.Name -Case $v.Name -Rule $rule -Expect $v.Expect -Detail $detail `
        -Comment "x0 revoked with reasonCode $($v.Reason) after genTime." -Current @($crl, 'crl-root-current.der') `
        -Revocation "$status date=$REVOCATION_DATE crl=$crl; $GOOD_ROOT"
}

# K1 variants, x0 lookup, signing-certificate variants, signer without signedAttrs.
foreach ($v in @(
        @{ Name = 'err-k1-no-signer'; Token = 'token-no-signer.der'; Expect = 'SignerCount'; Comment = 'signerInfos is empty.' },
        @{ Name = 'err-k1-not-signed-data'; Token = 'token-not-signed-data.der'; Expect = 'NotSignedData'; Comment = 'timeStamp is ContentInfo id-data.' },
        @{ Name = 'err-k1-wrong-econtent-type'; Token = 'token-wrong-econtent-type.der'; Expect = 'WrongEContentType'; Comment = 'eContentType id-data.' },
        @{ Name = 'err-k1-missing-econtent'; Token = 'token-missing-econtent.der'; Expect = 'MissingEContent'; Comment = 'Detached signature without eContent.' },
        @{ Name = 'err-k1-tstinfo-version'; Token = 'token-tstinfo-version-2.der'; Expect = 'InvalidTstInfoVersion'; Comment = 'TSTInfo.version 2.' })) {
    Write-TspVector $v.Name -Case $v.Name -Rule 'K1' -Expect $v.Expect -Comment $v.Comment -Record (New-TspRecord -Token $v.Token)
}
Write-TspVector 'ok-tsa-certificate-in-extra-certificates' -Case 'ok-tsa-certificate-in-extra-certificates' -Rule 'K3, Z1' -Expect 'ok' `
    -Comment 'x0 is not in the token; it is passed as extra certificate.' `
    -Record (New-TspRecord -Token 'token-certificates-ca-only.der') -Extra @('cert-tsa.der')
Write-TspVector 'ind-tsa-certificate-not-found' -Case 'ind-tsa-certificate-not-found' -Rule 'L5' -Expect 'Indeterminate' `
    -Reasons 'TsaCertificateNotFound' -Revocation 'none' `
    -Comment 'x0 is neither in the token nor among the extra certificates. It may only be missing from the input (L5).' `
    -Record (New-TspRecord -Token 'token-certificates-ca-only.der')
foreach ($v in @(
        @{ Name = 'ok-ess-v1-only'; Token = 'token-ess-v1.der'; Comment = 'Only signingCertificate (ESSCertID, SHA-1).'; TrEsor = @($TR_ESS_V1, $TR_V2_MISSING) },
        @{ Name = 'ok-ess-v1-and-v2'; Token = 'token-ess-v1-and-v2.der'; Comment = 'signingCertificate and signingCertificateV2, both matching.'; TrEsor = @($TR_ESS_V1) },
        @{ Name = 'ok-ess-v2-sha384'; Token = 'token-ess-v2-sha384.der'; Comment = 'ESSCertIDv2 with SHA-384.'; TrEsor = @() },
        @{ Name = 'ok-ess-v2-sha512'; Token = 'token-ess-v2-sha512.der'; Comment = 'ESSCertIDv2 with SHA-512.'; TrEsor = @() })) {
    Write-TspVector $v.Name -Case $v.Name -Rule 'K3' -Expect 'ok' -Comment $v.Comment -Record (New-TspRecord -Token $v.Token) -TrEsor $v.TrEsor
}
Write-TspVector 'err-ess-wrong-issuer-serial' -Case 'err-ess-wrong-issuer-serial' -Rule 'K3' -Expect 'SigningCertificateMismatch' `
    -Comment 'ESSCertIDv2 hash matches x0, issuerSerial names another serial number.' -Record (New-TspRecord -Token 'token-ess-wrong-issuer-serial.der')
Write-TspVector 'err-ess-v2-invalid-parameters' -Case 'err-ess-v2-invalid-parameters' -Rule 'K3' -Expect 'AlgorithmParameters' `
    -Detail 'oid=2.16.840.1.101.3.4.2.1' -Comment 'ESSCertIDv2.hashAlgorithm SHA-256 with parameters INTEGER 0.' `
    -Record (New-TspRecord -Token 'token-ess-v2-invalid-parameters.der')
Write-TspVector 'err-signed-attributes-absent' -Case 'err-signed-attributes-absent' -Rule 'K2' -Expect 'SignedAttributesMissing' `
    -Comment 'Signer without signedAttrs; the signature over the TSTInfo is valid.' -Record (New-TspRecord -Token 'token-no-signed-attributes.der')
Write-TspVector 'ind-rsa-encryption-without-null' -Case 'ind-rsa-encryption-without-null' -Rule 'P1' -Expect 'Indeterminate' `
    -Reasons "NullParametersAbsent oid=$OID_RSA_ENCRYPTION" `
    -Comment 'SignerInfo.signatureAlgorithm rsaEncryption without NULL parameters (.NET SignedCms encoding).' `
    -Record (New-TspRecord -Token 'token-rsa-encryption-without-null.der')

# Z2, Z3 with K7, TSA certificate selection (L5), signed attributes.
Write-TspVector 'ind-anchor-only-in-record' -Revocation 'none' -Case 'ind-anker-nur-im-record' -Rule 'Z2' -Expect 'Indeterminate' -Reasons 'NoTrustedPath' `
    -Comment 'cert-root-ca.der is embedded in the token, but the store holds only cert-cross-root-ca.der.' `
    -Record (New-TspRecord -Token 'token-certificates-with-root.der') `
    -Anchors @("cert-cross-root-ca.der policy=$TSA_POLICY")
# The same token with cert-root-ca.der as anchor. The embedded copy of the anchor is no
# anchor of its own (Z2); the path is that of the store, and no TrustAnchorNotEmbedded is named.
Write-TspVector 'ok-anchor-in-token' -Case 'ok-anchor-in-token' -Rule 'Z2, G-08' -Expect 'ok' `
    -Comment 'cert-root-ca.der is embedded in the token and is the anchor of the store: valid, the anchor counts as embedded.' `
    -Record (New-TspRecord -Token 'token-certificates-with-root.der') `
    -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der')
$twoPathAnchors = @($ANCHOR_ROOT, 'cert-cross-root-ca.der policy=2.999.10.2')
$twoPathPolicy = @{ Record = (New-TspRecord -Token 'token-certificates-tsa-only.der'); Anchors = $twoPathAnchors
    TrustAnchor = 'cert-root-ca.der'; Path = @('cert-tsa.der', 'cert-tsa-ca.der') }
Write-TspVector 'ok-two-paths-policy-ca-first' -Case 'ok-two-paths-policy-ca-first' -Rule 'Z3, K7' -Expect 'ok' `
    -Comment 'Two valid paths. K7 removes cert-cross-root-ca.der (rule OneOf(2.999.10.2)) before the search;',
        'the path ends at cert-root-ca.der. Same result as ok-two-paths-policy-cross-first.' `
    -Extra @('cert-tsa-ca.der', 'cert-tsa-ca-cross-valid.der') @twoPathPolicy
Write-TspVector 'ok-two-paths-policy-cross-first' -Case 'ok-two-paths-policy-cross-first' -Rule 'Z3, K7' -Expect 'ok' `
    -Comment 'As ok-two-paths-policy-ca-first with the extra certificates in the other order.' `
    -Extra @('cert-tsa-ca-cross-valid.der', 'cert-tsa-ca.der') @twoPathPolicy
$storeOrder = @{ Record = (New-TspRecord -Token 'token-certificates-tsa-only.der')
    Anchors = @("cert-cross-root-ca.der policy=$TSA_POLICY", $ANCHOR_ROOT)
    Current = @('crl-ca-current.der', 'crl-cross-root-current.der')
    Revocation = 'Good crl=crl-ca-current.der; Good crl=crl-cross-root-current.der'
    TrustAnchor = 'cert-cross-root-ca.der'; Path = @('cert-tsa.der', 'cert-tsa-ca-cross-valid.der') }
Write-TspVector 'ok-two-anchors-store-order-ca-first' -Case 'ok-two-anchors-store-order-ca-first' -Rule 'Z3' -Expect 'ok' `
    -Comment 'Two valid paths, both anchors accept the policy: the first anchor in store order wins,',
        'whatever the order of the certificates. Same result as ok-two-anchors-store-order-cross-first.' `
    -Extra @('cert-tsa-ca.der', 'cert-tsa-ca-cross-valid.der') @storeOrder
Write-TspVector 'ok-two-anchors-store-order-cross-first' -Case 'ok-two-anchors-store-order-cross-first' -Rule 'Z3' -Expect 'ok' `
    -Comment 'As ok-two-anchors-store-order-ca-first with the extra certificates in the other order.' `
    -Extra @('cert-tsa-ca-cross-valid.der', 'cert-tsa-ca.der') @storeOrder
Write-TspVector 'ok-tsa-certificate-decoy-first-in-token' -Case 'ok-tsa-certificate-decoy-first-in-token' -Rule 'L5' -Expect 'ok' `
    -Comment 'A decoy with the serial number of cert-tsa.der precedes it in the unsigned certificates field.',
        'x0 is the candidate whose hash matches ESSCertIDv2; the record stays valid.' `
    -Record (New-TspRecord -Token 'token-certificates-decoy.der')
Write-TspVector 'ok-tsa-certificate-decoy-first-in-extra' -Case 'ok-tsa-certificate-decoy-first-in-extra' -Rule 'L5' -Expect 'ok' `
    -Comment 'Both extra certificates match the signer identifier; the decoy comes first, x0 is cert-tsa.der.' `
    -Record (New-TspRecord -Token 'token-certificates-ca-only.der') -Extra @('cert-tsa-duplicate-serial.der', 'cert-tsa.der')
Write-TspVector 'ok-tsa-certificate-token-before-extra' -Case 'ok-tsa-certificate-token-before-extra' -Rule 'L5' -Expect 'ok' `
    -Comment 'cert-tsa.der in the token; the decoy among the extra certificates is not selected.' `
    -Record (New-TspRecord) -Extra @('cert-tsa-duplicate-serial.der')
Write-TspVector 'ind-tsa-certificate-decoy-only' -Case 'ind-tsa-certificate-decoy-only' -Rule 'L5' -Expect 'Indeterminate' `
    -Reasons 'TsaCertificateNotMatched' -Revocation 'none' `
    -Comment 'Only the decoy matches the signer identifier; its hash does not match ESSCertIDv2. The right certificate',
        'may only be missing (L5).' `
    -Record (New-TspRecord -Token 'token-certificates-ca-only.der') -Extra @('cert-tsa-duplicate-serial.der')
Write-TspVector 'err-content-type-attribute-mismatch' -Case 'err-content-type-attribute-mismatch' -Rule 'K3' `
    -Expect 'ContentTypeAttributeMismatch' -Comment 'contentType attribute id-data; eContentType is id-ct-TSTInfo.' `
    -Record (New-TspRecord -Token 'token-content-type-attribute-mismatch.der')
Write-TspVector 'err-signed-attribute-value-count' -Case 'err-signed-attribute-value-count' -Rule 'K2' `
    -Expect 'SignedAttributeValueCount' -Comment 'messageDigest attribute with two values.' `
    -Record (New-TspRecord -Token 'token-message-digest-two-values.der')
Write-TspVector 'err-signing-certificate-repeated' -Case 'err-signing-certificate-repeated' -Rule 'K3' `
    -Expect 'SigningCertificateAttributeRepeated' -Comment 'Two signingCertificateV2 attributes.' `
    -Record (New-TspRecord -Token 'token-signing-certificate-repeated.der')
Write-TspVector 'err-signature-length' -Case 'err-signature-length' -Rule 'K3' -Expect 'TsaSignatureInvalid' `
    -Comment 'Signature value of 255 octets for a 2048-bit key: invalid by RFC 8017, Section 8.2.2, step 1.' `
    -Record (New-TspRecord -Token 'token-signature-truncated.der')
Write-TspVector 'err-signature-out-of-range' -Case 'err-signature-out-of-range' -Rule 'K3' -Expect 'TsaSignatureInvalid' `
    -Comment 'Signature value of 256 octets 0xff, not below the modulus: invalid by RFC 8017, Section 8.2.2, step 2b.' `
    -Record (New-TspRecord -Token 'token-signature-out-of-range.der')
Write-TspVector 'ind-signature-not-verifiable' -Case 'ind-signature-not-verifiable' -Rule 'K3' -Expect 'Indeterminate' `
    -Reasons 'SignatureNotVerifiable' `
    -Comment 'The RSA key of x0 has an even modulus: the verifier cannot decode it, which proves nothing about the signature.' `
    -Record (New-TspRecord -Token 'token-tsa-even-modulus.der')
Write-TspVector 'ok-path-rsassa-pss' -Case 'ok-path-rsassa-pss' -Rule 'Z1 (RSASSA-PSS)' -Expect 'ok' `
    -Comment 'x0 is signed with RSASSA-PSS in the profile''s form (SHA-256, MGF1 SHA-256, salt 32; hash identifiers without',
        'parameters, as .NET writes them). Indeterminate before Phase 1c step 7a, when RSASSA-PSS was not supported.' `
    -Record (New-TspRecord -Token 'token-tsa-pss.der')
Write-TspVector 'ind-path-unknown-signature-algorithm' -Revocation 'none' -Case 'ind-path-unknown-signature-algorithm' -Rule 'Z1' -Expect 'Indeterminate' `
    -Reasons 'PathAlgorithmRejected' `
    -Comment 'x1 names an unknown signature algorithm: the profile refuses the path, and the diagnostic run finds none, so there is no hint.' `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra @('cert-tsa-ca-unknown-signature-algorithm.der')
Write-TspVector 'ok-ess-v2-path-ca' -Case 'ok-ess-v2-path-ca' -Rule 'K3, Z1' -Expect 'ok' `
    -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
    -Comment 'signingCertificateV2 names cert-tsa.der and, as a path restriction, cert-tsa-ca.der (RFC 5035, Section 3).',
        'The path lies within the restriction; the anchor is not named, so it is unconstrained.' `
    -Record (New-TspRecord -Token 'token-ess-v2-two-cert-ids.der')
Write-TspVector 'ind-ess-v2-policies' -Case 'ind-ess-v2-policies' -Rule 'K3' -Expect 'Indeterminate' `
    -Reasons 'EssPathRestrictionsNotSupported' -Revocation 'none' `
    -Comment 'signingCertificateV2 carries a policies field (RFC 5035, Section 3), which restricts the path.',
        'The restriction is not supported, so no path is built.' `
    -Record (New-TspRecord -Token 'token-ess-v2-policies.der')
Write-TspVector 'err-ess-v2-bad-policy' -Case 'err-ess-v2-bad-policy' -Rule 'K3' -Expect 'MalformedDer' `
    -Comment 'The user notice in an ESS policy has an invalid second notice number.' `
    -Record (New-TspRecord -Token 'token-ess-v2-bad-policy.der')
Write-TspVector 'err-ess-v2-bad-second-id' -Case 'err-ess-v2-bad-second-id' -Rule 'K3' -Expect 'MalformedDer' `
    -Comment 'The first signed identifier binds x0. The second does not decode as ESSCertIDv2.' `
    -Record (New-TspRecord -Token 'token-ess-v2-bad-second-id.der')
Write-TspVector 'ind-path-many-candidates' -Revocation 'none' -Case 'ind-path-many-candidates' -Rule 'Z1' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected SignatureInvalid index=1' `
    -Comment 'As ind-zwischen-signatur (signature of x1 corrupted), with four candidates besides x0: more candidates',
        'do not change the verdict. This vector does not show that the search stopped at its limits; Bouncy Castle',
        'does not report whether it did (Z1).' `
    -Record (New-TspRecord -Token 'token-ca-signature-invalid.der') `
    -Extra @('cert-cross-root-ca.der', 'cert-tsa-duplicate-serial.der', 'cert-tsa-pss.der')
# Z3: two anchors, each reached only by a refused path. The reason of the first anchor in
# store order is reported; the store order is configuration, the certificate order is not.
$twoRefused = @{ Record = (New-TspRecord -Token 'token-ca-signature-invalid.der'); Extra = @('cert-tsa-ca-cross.der') }
Write-TspVector 'ind-two-anchors-rejected-root-first' -Revocation 'none' -Case 'ind-two-anchors-rejected-root-first' -Rule 'Z3' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected SignatureInvalid index=1' `
    -Comment 'Path to cert-root-ca.der: signature of x1 corrupted. Path to cert-cross-root-ca.der: the cross certificate x1 has expired.',
        'cert-root-ca.der comes first in the store.' `
    -Anchors @($ANCHOR_ROOT, "cert-cross-root-ca.der policy=$TSA_POLICY") @twoRefused
Write-TspVector 'ind-two-anchors-rejected-cross-first' -Revocation 'none' -Case 'ind-two-anchors-rejected-cross-first' -Rule 'Z3' -Expect 'Indeterminate' `
    -Reasons 'CertificatePathRejected Expired index=1' `
    -Comment 'As ind-two-anchors-rejected-root-first with cert-cross-root-ca.der first in the store.' `
    -Anchors @("cert-cross-root-ca.der policy=$TSA_POLICY", $ANCHOR_ROOT) @twoRefused
# G1 does not need the path: it is evaluated without one.
Write-TspVector 'ind-gentime-after-tref-without-path' -Case 'ind-gentime-after-tref-without-path' -Rule 'Z1, G1' -Expect 'Indeterminate' `
    -Comment 'No path to the only anchor (cert-cross-root-ca.der) and verification_time one second before genTime:',
        'G1 is evaluated without the path; with a caller-supplied T_ref it is indeterminate (Section 3).' `
    -Reasons 'NoTrustedPath; GenTimeAfterReferenceTime gen_time=2026-06-01T12:00:00Z reference_time=2026-06-01T11:59:59Z' -Revocation 'none' `
    -Anchors @("cert-cross-root-ca.der policy=$TSA_POLICY") -Time '2026-06-01T11:59:59Z'

# G1-G3 boundaries: equal times are inside (RFC 5280, Section 4.1.2.5: the validity
# period includes notBefore and notAfter).
Write-TspVector 'ok-gentime-equals-tref' -Case 'ok-gentime-equals-tref' -Rule 'G1' -Expect 'ok' `
    -Comment 'verification_time = genTime of token-main.der (G1: genTime <= T_ref).' `
    -Time $GEN_TIME -Current @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der') `
    -Revocation 'Good crl=crl-ca-at-gentime.der; Good crl=crl-root-at-gentime.der'
Write-TspVector 'ok-gentime-equals-tsa-notbefore' -Case 'ok-gentime-equals-tsa-notbefore' -Rule 'G2' -Expect 'ok' `
    -Comment 'genTime = notBefore(x0).' -Record (New-TspRecord -Token 'token-gentime-at-tsa-notbefore.der')
Write-TspVector 'ok-gentime-equals-tsa-notafter' -Case 'ok-gentime-equals-tsa-notafter' -Rule 'G1, G2, G3' -Expect 'ok' `
    -Comment 'genTime = notAfter(x0) = verification_time; the only T_ref at which x0 is still valid.' `
    -Record (New-TspRecord -Token 'token-gentime-at-tsa-notafter.der') -Time $X0_NOT_AFTER `
    -Current @('crl-ca-at-tsa-notafter.der', 'crl-root-at-tsa-notafter.der') `
    -Revocation 'Good crl=crl-ca-at-tsa-notafter.der; Good crl=crl-root-at-tsa-notafter.der'
Write-TspVector 'ok-tref-equals-tsa-notbefore' -Case 'ok-tref-equals-tsa-notbefore' -Rule 'G3' -Expect 'ok' `
    -Comment 'verification_time = notBefore(x0) = genTime.' `
    -Record (New-TspRecord -Token 'token-gentime-at-tsa-notbefore.der') -Time $X0_NOT_BEFORE `
    -Current @('crl-ca-at-tsa-notbefore.der', 'crl-root-at-tsa-notbefore.der') `
    -Revocation 'Good crl=crl-ca-at-tsa-notbefore.der; Good crl=crl-root-at-tsa-notbefore.der'
Write-TspVector 'ok-tref-equals-tsa-notafter' -Case 'ok-tref-equals-tsa-notafter' -Rule 'G3' -Expect 'ok' `
    -Comment 'verification_time = notAfter(x0); token-main.der.' `
    -Time $X0_NOT_AFTER -Current @('crl-ca-at-tsa-notafter.der', 'crl-root-at-tsa-notafter.der') `
    -Revocation 'Good crl=crl-ca-at-tsa-notafter.der; Good crl=crl-root-at-tsa-notafter.der'

# Structure: renewal and encryptionInfo are indeterminate.
$atsMain = New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der')
# S2/S3 end before the path is chosen: no revocation result.
Write-TspVector 'ind-renewal' -Revocation 'none' -Case 'ind-erneuerung' -Rule 'S2' -Expect 'Indeterminate' `
    -Reasons 'RenewalNotSupported chains=1 timestamps=2' `
    -Comment 'One chain with two archive time-stamps.' -Record (New-Record -Chains (New-Chain $atsMain, $atsMain))
Write-TspVector 'ind-encryption-info' -Revocation 'none' -Case 'ind-encryptioninfo' -Rule 'S3' -Expect 'Indeterminate' `
    -Reasons 'EncryptionInfoNotSupported' -Comment 'encryptionInfo present.' `
    -Record (New-Record -EncryptionInfo (New-Tlv 'a1' '06032a0304', '0500') -Chains (New-Chain $atsMain))

# ---------------------------------------------------------------------------
# Verdict assembly. Structure before S2/S3, genTime at full precision,
# Revoked only with the identity of x0.
# ---------------------------------------------------------------------------

# S1 before S2/S3: a structural defect is invalid even if the record is also renewed or
# encrypted; with both S2 and S3, the report names both (S2 first).
$encryptionInfo = New-Tlv 'a1' '06032a0304', '0500'
$rec = New-Record -CryptoInfos (New-Tlv 'a0' $notAttr) -EncryptionInfo $encryptionInfo -Chains (New-Chain $atsMain)
Write-TspVector 'err-encryption-info-malformed-crypto-infos' -Case 'err-encryption-info-malformed-crypto-infos' -Rule 'S1, S3' `
    -Expect 'MalformedAttribute' -Detail "field=cryptoInfos index=0 offset=$(Get-Offset $rec $notAttr)" `
    -Comment 'encryptionInfo present, and the only element of cryptoInfos is a UTF8String: S1 is checked first.' -Record $rec
$atsEmptyAttributes = New-Ats -NoAlg -Attributes (New-Tlv '31' @()) -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der')
Write-TspVector 'err-renewal-bad-attributes' -Case 'err-renewal-bad-attributes' -Rule 'S1, S2' -Expect 'EmptyAttributes' `
    -Detail 'field=attributes' -Comment 'Renewed chain; the attributes of the second archive time-stamp are empty: S1 is checked for every one.' `
    -Record (New-Record -Chains (New-Chain $atsMain, $atsEmptyAttributes))
Write-TspVector 'ind-renewal-encryption-info' -Revocation 'none' -Case 'ind-renewal-encryption-info' -Rule 'S2, S3' -Expect 'Indeterminate' `
    -Reasons 'RenewalNotSupported chains=1 timestamps=2; EncryptionInfoNotSupported' `
    -Comment 'One chain with two archive time-stamps and encryptionInfo: both reasons, S2 first.' `
    -Record (New-Record -EncryptionInfo $encryptionInfo -Chains (New-Chain $atsMain, $atsMain))
Write-TspVector 'ind-renewal-two-chains' -Revocation 'none' -Case 'ind-renewal-two-chains' -Rule 'S2' -Expect 'Indeterminate' `
    -Reasons 'RenewalNotSupported chains=2 timestamps=2' -Comment 'Two chains with one archive time-stamp each.' `
    -Record (New-Record -Chains (New-Chain $atsMain), (New-Chain $atsMain))

# genTime with a fraction of a second. G1, G2, G4 and W5 compare it at full precision;
# T_ref is the verification time truncated to the second.
$FRACTION_GEN_TIME = '2026-06-01T12:00:00.5Z'
Write-VariantToken 'token-gentime-fraction.der' -TokenArgs @{ GenTime = $FRACTION_GEN_TIME } `
    -FactArgs @{ GenTime = "$FRACTION_GEN_TIME (half a second after the genTime of token-main.der)" } `
    -Rules 'G1 (genTime at full precision)' -Vectors 'ind-gentime-fraction-after-tref, ok-gentime-fraction-before-tref'
Write-TspVector 'ind-gentime-fraction-after-tref' -Case 'ind-gentime-fraction-after-tref' -Rule 'G1' -Expect 'Indeterminate' `
    -Reasons "GenTimeAfterReferenceTime gen_time=$FRACTION_GEN_TIME reference_time=$GEN_TIME" `
    -Comment 'genTime 12:00:00.5, T_ref 12:00:00: genTime is after T_ref. Truncating genTime to the second would accept it.' `
    -Record (New-TspRecord -Token 'token-gentime-fraction.der') -Time $GEN_TIME `
    -Current @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der') -GenTime $FRACTION_GEN_TIME `
    -Revocation 'Good crl=crl-ca-at-gentime.der; Good crl=crl-root-at-gentime.der'
Write-TspVector 'ok-gentime-fraction-before-tref' -Case 'ok-gentime-fraction-before-tref' -Rule 'G1' -Expect 'ok' `
    -Comment 'genTime 12:00:00.5, T_ref 12:00:01.' `
    -Record (New-TspRecord -Token 'token-gentime-fraction.der') -Time '2026-06-01T12:00:01Z' `
    -Current @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der') `
    -Revocation 'Good crl=crl-ca-at-gentime.der; Good crl=crl-root-at-gentime.der' -GenTime $FRACTION_GEN_TIME -Accuracy '1s'

$FRACTION_AFTER_NOT_AFTER = '2031-02-01T00:00:00.5Z'
Write-VariantToken 'token-gentime-fraction-after-tsa-notafter.der' -TokenArgs @{ GenTime = $FRACTION_AFTER_NOT_AFTER } `
    -FactArgs @{ GenTime = "$FRACTION_AFTER_NOT_AFTER (half a second after notAfter of cert-tsa.der)" } `
    -Rules 'G2 (genTime at full precision)' -Vectors 'err-gentime-fraction-after-tsa-notafter'
Write-TspVector 'err-gentime-fraction-after-tsa-notafter' -Case 'err-gentime-fraction-after-tsa-notafter' -Rule 'G2' `
    -Expect 'GenTimeOutsideTsaValidity' -Reasons 'CertificatePathRejected Expired index=0' `
    -Comment 'genTime half a second after notAfter(x0), T_ref one second after it: G2 is invalid. Truncating genTime',
        'to the second would accept G2. x0 has expired at T_ref; the path reason stays in the report.' `
    -Record (New-TspRecord -Token 'token-gentime-fraction-after-tsa-notafter.der') -Time '2031-02-01T00:00:01Z'

$FRACTION_AT_REVOCATION = '2026-09-01T00:00:00.7Z'
$FRACTION_BEFORE_REVOCATION = '2026-08-31T23:59:59.7Z'
Write-VariantToken 'token-gentime-fraction-after-revocation-date.der' -TokenArgs @{ GenTime = $FRACTION_AT_REVOCATION } `
    -FactArgs @{ GenTime = "$FRACTION_AT_REVOCATION (0.7 seconds after the revocationDate $REVOCATION_DATE)" } `
    -Rules 'G4, G5 (genTime at full precision)' -Vectors 'rev-gentime-fraction-after-revocation-date'
Write-VariantToken 'token-gentime-fraction-before-revocation-date.der' -TokenArgs @{ GenTime = $FRACTION_BEFORE_REVOCATION } `
    -FactArgs @{ GenTime = "$FRACTION_BEFORE_REVOCATION (0.3 seconds before the revocationDate $REVOCATION_DATE)" } `
    -Rules 'G4 (genTime at full precision)' -Vectors 'ok-g4-gentime-fraction-before-revocation-date'
Write-TspVector 'rev-gentime-fraction-after-revocation-date' -Case 'rev-gentime-fraction-after-revocation-date' -Rule 'G4, G5' `
    -Expect 'CertificateRevoked' -Detail 'index=0' `
    -Comment 'x0 revoked with superseded; genTime 0.7 seconds after revocationDate: G4 does not apply.' `
    -Record (New-TspRecord -Token 'token-gentime-fraction-after-revocation-date.der') `
    -Current @('crl-ca-current-revoked-tsa-superseded.der', 'crl-root-current.der') `
    -Revocation "Revoked Superseded date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-superseded.der; Good crl=crl-root-current.der" `
    -GenTime $FRACTION_AT_REVOCATION
Write-TspVector 'ok-g4-gentime-fraction-before-revocation-date' -Case 'ok-g4-gentime-fraction-before-revocation-date' -Rule 'G4' `
    -Expect 'ok' -Comment 'x0 revoked with superseded; genTime 0.3 seconds before revocationDate: RevokedAfterIssuance.' `
    -Record (New-TspRecord -Token 'token-gentime-fraction-before-revocation-date.der') `
    -Current @('crl-ca-current-revoked-tsa-superseded.der', 'crl-root-current.der') `
    -Revocation "RevokedAfterIssuance Superseded date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-superseded.der; Good crl=crl-root-current.der" `
    -GenTime $FRACTION_BEFORE_REVOCATION

# A genTime fraction of nine digits (nanoseconds) is the most the verifier represents; ten
# digits make the token malformed. .NET encodes at most seven, so the GeneralizedTime of the
# TSTInfo is replaced and the token assembled and signed again.
function Set-TstInfoGenTime([byte[]]$TstInfo, [string]$Old, [string]$New) {
    $hex = [Convert]::ToHexString($TstInfo).ToLowerInvariant()
    $header = switch ($hex.Substring(2, 2)) { '81' { 6 } '82' { 8 } default { 4 } }
    $oldTlv = New-Tlv '18' (Get-AsciiHex $Old)
    $content = $hex.Substring($header)
    $null = Get-Offset $content $oldTlv
    [Convert]::FromHexString((New-Tlv '30' $content.Replace($oldTlv, (New-Tlv '18' (Get-AsciiHex $New)))))
}
foreach ($v in @(
        @{ Name = 'token-gentime-nine-fraction-digits.der'; Serial = '0208'; GenTime = '20260601120000.123456789Z'
            Rules = 'G1 (fraction of nine digits)'; Vectors = 'ok-gentime-nine-fraction-digits' },
        @{ Name = 'token-gentime-ten-fraction-digits.der'; Serial = '0209'; GenTime = '20260601120000.1234567891Z'
            Rules = 'K1 (fraction of ten digits: malformed token)'; Vectors = 'err-gentime-ten-fraction-digits' })) {
    $nonce = '1b0100000000c2' + $v.Serial.Substring(2)
    $tst = New-TstInfo -ImprintHex $t5.Root -SerialHex $v.Serial -NonceHex $nonce -GenTime '2026-06-01T12:00:00.1234567Z'
    $tst = Set-TstInfoGenTime $tst '20260601120000.1234567Z' $v.GenTime
    Write-Artefact $v.Name (New-AssembledToken -TstInfo $tst -SignedAttrs (Get-StandardAttributes $tst)) `
        -Facts (Get-TokenFacts -Imprint $imprint5 -GenTime "$($v.GenTime) (GeneralizedTime as encoded)" -Serial $v.Serial -Nonce $nonce `
            -Notes @($assembledNote)) `
        -Rules $v.Rules -Vectors $v.Vectors
}
Write-TspVector 'ok-gentime-nine-fraction-digits' -Case 'ok-gentime-nine-fraction-digits' -Rule 'G1' -Expect 'ok' `
    -Comment 'genTime with a fraction of nine digits; the report names it exactly.' `
    -Record (New-TspRecord -Token 'token-gentime-nine-fraction-digits.der') -GenTime '2026-06-01T12:00:00.123456789Z'
Write-TspVector 'err-gentime-ten-fraction-digits' -Case 'err-gentime-ten-fraction-digits' -Rule 'K1' -Expect 'MalformedDer' `
    -Comment 'genTime with a fraction of ten digits: more precise than a nanosecond, the token is malformed (fail closed).' `
    -Record (New-TspRecord -Token 'token-gentime-ten-fraction-digits.der')

# Revoked needs the identity of x0 (signature verified, ESS identifier bound). Without it,
# the revocation of x0 is reported, but the verdict is Indeterminate.
$evenRevokedCrl = 'crl-ca-current-revoked-tsa-even-modulus-key-compromise.der'
Write-Artefact $evenRevokedCrl (New-TestCrl $caCert $caKey 70 '2027-01-10T00:00:00Z' '2027-01-20T00:00:00Z' `
        @(@{ Cert = $tsaEvenCert; Date = $REVOCATION_DATE; Reason = 'KeyCompromise' })) `
    -Facts @('kind: CRL v2, issued by cert-tsa-ca.der', 'crlNumber: 70',
        'thisUpdate: 2027-01-10T00:00:00Z', 'nextUpdate: 2027-01-20T00:00:00Z',
        "revokedCertificates: cert-tsa-even-modulus.der (x0), revocationDate $REVOCATION_DATE, reasonCode keyCompromise (1)",
        'extensions: authorityKeyIdentifier, cRLNumber; signature: sha256WithRSAEncryption') `
    -Rules 'G5 without the identity of x0' -Vectors 'ind-revoked-signature-not-verifiable'
Write-TspVector 'ind-revoked-signature-not-verifiable' -Case 'ind-revoked-signature-not-verifiable' -Rule 'K3, G5' -Expect 'Indeterminate' `
    -Reasons 'SignatureNotVerifiable' `
    -Comment 'x0 is revoked with keyCompromise after genTime, but its key cannot be decoded: the signature is not verified,',
        'so the identity of x0 is not established and the verdict is not Revoked. The report shows the revocation.' `
    -Record (New-TspRecord -Token 'token-tsa-even-modulus.der') -Current @($evenRevokedCrl, 'crl-root-current.der') `
    -Revocation "Revoked KeyCompromise date=$REVOCATION_DATE crl=$evenRevokedCrl; Good crl=crl-root-current.der"

# K2 without K3: the signature of token-rsa-encryption-without-null.der is not verified
# (NullParametersAbsent), so Bouncy Castle's signer verification, which also compares the
# messageDigest, does not run. Only the separate K2 check finds the mismatch.
Write-Artefact 'token-rsa-encryption-without-null-message-digest-invalid.der' `
    (Switch-BitAfter $artefacts['token-rsa-encryption-without-null.der'] $messageDigestAttr) `
    -Facts @('kind: token-rsa-encryption-without-null.der with the lowest bit of the first messageDigest byte flipped') `
    -Rules 'K2 (MessageDigestMismatch without a verifiable signature)' -Vectors 'err-message-digest-signature-not-verified'
Write-TspVector 'err-message-digest-signature-not-verified' -Case 'err-message-digest-signature-not-verified' -Rule 'K2' `
    -Expect 'MessageDigestMismatch' `
    -Comment 'message-digest attribute changed; signatureAlgorithm rsaEncryption without NULL, so the signature is not',
        'verified (NullParametersAbsent). K2 is checked on its own and is invalid.' `
    -Record (New-TspRecord -Token 'token-rsa-encryption-without-null-message-digest-invalid.der')

# ---------------------------------------------------------------------------
# Every check that decoding and comparison decide alone runs on every
# affected structure before an indeterminate condition ends the verification (S2, S3, P1, ...).
# A check that does not need the unsupported algorithm runs regardless. Each masking vector
# combines one indeterminate trigger with one defect of an independently decodable structure.
# Further: caller-input causes are indeterminate (DocumentRead, TsaCertificateNotFound, a
# mismatch during the selection of x0, GenTimeAfterReferenceTime); undecodable extra
# certificates are discarded. Also cover W5 boundaries and an empty trust store.
# New artefacts follow all earlier ones, so that earlier bytes and serial numbers stay the same.
# ---------------------------------------------------------------------------
$ALG_SHA256_INTEGER = New-Tlv '30' $OID_SHA256, '020101'           # SHA-256 with INTEGER 1 as parameters
$atsUnknownHash = New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-unknown-hash.der')
# A reducedHashtree whose second list is empty (RFC 4998, Section 4.1: SEQUENCE OF
# PartialHashtree; a PartialHashtree holds at least the hash values it combines).
function New-AtsEmptySecondList([string]$Token) {
    New-Tlv '30' (New-Tlv 'a2' ([string[]]@((New-PartialHashtree $lists5[0]), '3000'))), (Get-ArtefactHex $Token)
}

# S2, S3 and both: digestAlgorithms is decoded completely before either ends the verification.
foreach ($v in @(
        @{ Name = 'err-renewal-digest-algorithms-bad-second'; Rule = 'S2, B3'; EncryptionInfo = $null; Stamps = @($atsMain, $atsMain)
            Comment = 'Renewed chain (S2)' },
        @{ Name = 'err-encryption-info-digest-algorithms-bad-second'; Rule = 'S3, B3'; EncryptionInfo = $encryptionInfo; Stamps = @($atsMain)
            Comment = 'encryptionInfo present (S3)' },
        @{ Name = 'err-renewal-encryption-info-digest-algorithms-bad-second'; Rule = 'S2, S3, B3'; EncryptionInfo = $encryptionInfo
            Stamps = @($atsMain, $atsMain); Comment = 'Renewed chain and encryptionInfo (S2, S3)' })) {
    Write-TspVector $v.Name -Case $v.Name -Rule $v.Rule -Expect 'MalformedDer' `
        -Comment "$($v.Comment); EvidenceRecord.digestAlgorithms lists SHA-256, then an element that is not an",
            'AlgorithmIdentifier: decoding decides it, so it is invalid before S2/S3 end the verification (R1).' `
        -Record (New-Record -Algs @($ALG_SHA256, $badAlgorithm) -EncryptionInfo $v.EncryptionInfo -Chains (New-Chain $v.Stamps))
}
# S3 before the check for an empty archiveTimeStampSequence, with its control case.
Write-TspVector 'err-encryption-info-no-archive-time-stamp' -Case 'err-encryption-info-no-archive-time-stamp' -Rule 'S1, S3' `
    -Expect 'NoArchiveTimeStamp' -Comment 'encryptionInfo present and an empty archiveTimeStampSequence: invalid before S3.' `
    -Record (New-Record -EncryptionInfo $encryptionInfo -Chains @())
Write-TspVector 'err-no-archive-time-stamp' -Case 'err-no-archive-time-stamp' -Rule 'S1' -Expect 'NoArchiveTimeStamp' `
    -Comment 'Control case: an empty archiveTimeStampSequence without encryptionInfo.' -Record (New-Record -Chains @())
# S2: the decode-and-compare checks of every archive time-stamp and token, not only the first.
Write-TspVector 'err-renewal-second-ats-digest-algorithm-mismatch' -Case 'err-renewal-second-ats-digest-algorithm-mismatch' `
    -Rule 'S2, B2' -Expect 'DigestAlgorithmMismatch' -Detail 'ats=2.16.840.1.101.3.4.2.3 imprint=2.16.840.1.101.3.4.2.1' `
    -Comment 'Renewed chain; the second archive time-stamp has digestAlgorithm SHA-512, its token a SHA-256 imprint.' `
    -Record (New-Record -Algs @($ALG_SHA256, $ALG_SHA512) -Chains (New-Chain $atsMain, (New-Ats -Alg $ALG_SHA512 -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der'))))
Write-TspVector 'err-renewal-second-ats-empty-list' -Case 'err-renewal-second-ats-empty-list' -Rule 'S2, B1' -Expect 'EmptyList' `
    -Detail 'list=1' -Comment 'Renewed chain; the second list of the reduced hash tree of the second archive time-stamp is empty.' `
    -Record (New-Record -Chains (New-Chain $atsMain, (New-AtsEmptySecondList 'token-main.der')))
Write-TspVector 'err-renewal-second-token-tstinfo-version' -Case 'err-renewal-second-token-tstinfo-version' -Rule 'S2, K1' `
    -Expect 'InvalidTstInfoVersion' -Comment 'Renewed chain; the token of the second archive time-stamp has TSTInfo version 2.' `
    -Record (New-Record -Chains (New-Chain $atsMain, (New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-tstinfo-version-2.der'))))
# S3: the token and the binding structure of the only archive time-stamp.
Write-TspVector 'err-encryption-info-content-type-mismatch' -Case 'err-encryption-info-content-type-mismatch' -Rule 'S3, K3' `
    -Expect 'ContentTypeAttributeMismatch' -Comment 'encryptionInfo present; the contentType attribute is id-data, eContentType id-ct-TSTInfo.' `
    -Record (New-Record -EncryptionInfo $encryptionInfo -Chains (New-Chain (New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-content-type-attribute-mismatch.der'))))
Write-TspVector 'err-encryption-info-imprint-not-listed' -Case 'err-encryption-info-imprint-not-listed' -Rule 'S3, B3' `
    -Expect 'DigestAlgorithmNotListed' -Detail 'oid=2.16.840.1.101.3.4.2.1' `
    -Comment 'encryptionInfo present; digestAlgorithms lists only SHA-384, the imprint uses SHA-256.' `
    -Record (New-Record -Algs @($ALG_SHA384) -EncryptionInfo $encryptionInfo -Chains (New-Chain $atsMain))

# P1 for the imprint (token-unknown-hash.der, 2.999.20.2): the checks that need no hash algorithm still run.
Write-TspVector 'err-unknown-imprint-invalid-listed-parameters' -Case 'err-unknown-imprint-invalid-listed-parameters' -Rule 'P1, 7.1' `
    -Expect 'AlgorithmParameters' -Detail 'oid=2.16.840.1.101.3.4.2.1' -Reasons 'Unsupported oid=2.999.20.2' `
    -Comment 'Imprint algorithm unknown; digestAlgorithms lists it, then SHA-256 with an INTEGER as parameters (rule 2).' `
    -Record (New-TspRecord -Token 'token-unknown-hash.der' -Algs @($ALG_UNKNOWN_HASH, $ALG_SHA256_INTEGER))
Write-TspVector 'err-unknown-imprint-not-listed' -Case 'err-unknown-imprint-not-listed' -Rule 'P1, B3' `
    -Expect 'DigestAlgorithmNotListed' -Detail 'oid=2.999.20.2' `
    -Comment 'Imprint algorithm unknown and not in digestAlgorithms (SHA-256 only): B3 compares OIDs.' `
    -Record (New-TspRecord -Token 'token-unknown-hash.der')
Write-TspVector 'err-unknown-imprint-empty-list' -Case 'err-unknown-imprint-empty-list' -Rule 'P1, B1' -Expect 'EmptyList' `
    -Detail 'list=1' -Reasons 'Unsupported oid=2.999.20.2' -Comment 'Imprint algorithm unknown; the second list of the reduced hash tree is empty.' `
    -Record (New-Record -Algs @($ALG_UNKNOWN_HASH) -Chains (New-Chain (New-AtsEmptySecondList 'token-unknown-hash.der')))
Write-Artefact 'token-unknown-hash-signature-invalid.der' (Switch-LastBit $artefacts['token-unknown-hash.der']) `
    -Facts @('kind: token-unknown-hash.der with the lowest bit of the last signature byte flipped') `
    -Rules 'P1 (imprint), K3 (TsaSignatureInvalid)' -Vectors 'err-unknown-imprint-signature-invalid'
Write-TspVector 'err-unknown-imprint-signature-invalid' -Case 'err-unknown-imprint-signature-invalid' -Rule 'P1, K3' `
    -Expect 'TsaSignatureInvalid' -Reasons 'Unsupported oid=2.999.20.2' `
    -Comment 'Imprint algorithm unknown (listed), and one bit of the signature flipped: the signature needs no imprint algorithm.' `
    -Record (New-TspRecord -Token 'token-unknown-hash-signature-invalid.der' -Algs @($ALG_UNKNOWN_HASH))

# P1 for the signer's algorithms: the structure of the signed attributes needs no algorithm.
# Assembled as in New-AssembledToken; then an unsigned SignerInfo field is replaced by an unknown
# OID of the same encoded length (2.999.20.1.2.3.4.5.6).
$UNKNOWN_SIGNER_DIGEST = '300b0609883714010203040506'           # 2.999.20.1.2.3.4.5.6, no parameters
foreach ($v in @(
        @{ Name = 'token-unknown-signature-algorithm-content-type-missing.der'; Serial = '0210'; Field = 'signatureAlgorithm'
            Attrs = { param($t, $std) @($std[1], $std[2]) }
            SignedAttrs = 'messageDigest, signingCertificateV2 (no contentType)'
            Rules = 'P1 (signatureAlgorithm), K2 (SignedAttributeMissing content-type)'; Vectors = 'err-unknown-signature-algorithm-content-type-missing' },
        @{ Name = 'token-unknown-signature-algorithm-content-type-mismatch.der'; Serial = '0211'; Field = 'signatureAlgorithm'
            Attrs = { param($t, $std) @((New-Attribute $ATTR_CONTENT_TYPE $OID_DATA), $std[1], $std[2]) }
            SignedAttrs = 'contentType id-data (eContentType is id-ct-TSTInfo), messageDigest, signingCertificateV2'
            Rules = 'P1 (signatureAlgorithm), K3 (ContentTypeAttributeMismatch)'; Vectors = 'err-unknown-signature-algorithm-content-type-mismatch' },
        @{ Name = 'token-unknown-signer-digest-message-digest-missing.der'; Serial = '0212'; Field = 'digestAlgorithm'
            Attrs = { param($t, $std) @($std[0], $std[2]) }
            SignedAttrs = 'contentType, signingCertificateV2 (no messageDigest)'
            Rules = 'P1 (SignerInfo.digestAlgorithm), K2 (SignedAttributeMissing message-digest)'; Vectors = 'err-unknown-signer-digest-message-digest-missing' })) {
    $nonce = '1b0100000000c2' + $v.Serial.Substring(2)
    $tst = New-TstInfo -ImprintHex $t5.Root -SerialHex $v.Serial -NonceHex $nonce
    $attrs = & $v.Attrs $tst (Get-StandardAttributes $tst)
    $token = New-AssembledToken -TstInfo $tst -SignedAttrs $attrs
    if ($v.Field -eq 'signatureAlgorithm') {
        $token = Edit-UniqueHex $token $signerAlg $unknownAlg
        $note = 'SignerInfo.signatureAlgorithm: the unknown OID 2.999.20.1.2.3.4.5.6 with NULL parameters (unsigned field)'
    } else {
        $token = Edit-UniqueHex $token ($ALG_SHA256 + 'a0') ($UNKNOWN_SIGNER_DIGEST + 'a0')
        $note = 'SignerInfo.digestAlgorithm: the unknown OID 2.999.20.1.2.3.4.5.6 without parameters (SignedData.digestAlgorithms keeps SHA-256)'
    }
    Write-Artefact $v.Name $token `
        -Facts (Get-TokenFacts -Imprint $imprint5 -Serial $v.Serial -Nonce $nonce -SignedAttrs $v.SignedAttrs -Notes @($assembledNote, $note)) `
        -Rules $v.Rules -Vectors $v.Vectors
}
Write-TspVector 'err-unknown-signature-algorithm-content-type-missing' -Case 'err-unknown-signature-algorithm-content-type-missing' `
    -Rule 'P1, K2' -Expect 'SignedAttributeMissing' -Detail 'name=content-type' `
    -Comment 'signatureAlgorithm unknown, so the signature is not verified; the contentType attribute is missing.' `
    -Record (New-TspRecord -Token 'token-unknown-signature-algorithm-content-type-missing.der')
Write-TspVector 'err-unknown-signature-algorithm-content-type-mismatch' -Case 'err-unknown-signature-algorithm-content-type-mismatch' `
    -Rule 'P1, K3' -Expect 'ContentTypeAttributeMismatch' `
    -Comment 'signatureAlgorithm unknown, so the signature is not verified; the contentType attribute is id-data.' `
    -Record (New-TspRecord -Token 'token-unknown-signature-algorithm-content-type-mismatch.der')
Write-TspVector 'err-unknown-signer-digest-message-digest-missing' -Case 'err-unknown-signer-digest-message-digest-missing' `
    -Rule 'P1, K2' -Expect 'SignedAttributeMissing' -Detail 'name=message-digest' `
    -Comment 'SignerInfo.digestAlgorithm unknown, so the digest is not computed; the messageDigest attribute is missing.' `
    -Record (New-TspRecord -Token 'token-unknown-signer-digest-message-digest-missing.der')

# x0 whose key cannot be decoded (SignatureNotVerifiable): the attribute checks still run, and a
# contradiction within the signed identifier is not invalid without a verified signature.
foreach ($v in @(
        @{ Name = 'token-tsa-even-modulus-content-type-mismatch.der'; Serial = '0213'
            Attrs = { param($t, $std) @((New-Attribute $ATTR_CONTENT_TYPE $OID_DATA), $std[1], $std[2]) }
            SignedAttrs = 'contentType id-data (eContentType is id-ct-TSTInfo), messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa-even-modulus.der, issuerSerial)'
            Rules = 'K3 (SignatureNotVerifiable; ContentTypeAttributeMismatch)'; Vectors = 'err-even-modulus-content-type-mismatch' },
        @{ Name = 'token-tsa-even-modulus-ess-wrong-issuer-serial.der'; Serial = '0214'
            Attrs = { param($t, $std) @($std[0], $std[1], (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (Get-SigningCertificateV2 $tsaEvenCert -SerialHex '1099'))) }
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa-even-modulus.der, issuerSerial with serial number 1099)'
            Rules = 'K3 (SignatureNotVerifiable; SigningCertificateMismatchNotVerified)'; Vectors = 'ind-ess-wrong-issuer-serial-signature-not-verifiable' })) {
    $nonce = '1b0100000000c2' + $v.Serial.Substring(2)
    $tst = New-TstInfo -ImprintHex $t5.Root -SerialHex $v.Serial -NonceHex $nonce
    $attrs = & $v.Attrs $tst (Get-StandardAttributes $tst $tsaEvenCert)
    Write-Artefact $v.Name (New-AssembledToken -TstInfo $tst -SignedAttrs $attrs -SignerCert $tsaEvenCert) `
        -Facts (Get-TokenFacts -Imprint $imprint5 -Serial $v.Serial -Nonce $nonce -SignedAttrs $v.SignedAttrs `
            -Notes @($assembledNote, 'signer: cert-tsa-even-modulus.der (certificates: it and cert-tsa-ca.der); signed with the key of cert-tsa.der')) `
        -Rules $v.Rules -Vectors $v.Vectors
}
Write-TspVector 'err-even-modulus-content-type-mismatch' -Case 'err-even-modulus-content-type-mismatch' -Rule 'K3' `
    -Expect 'ContentTypeAttributeMismatch' `
    -Comment 'x0 with an even RSA modulus, so the signature is not verifiable; the contentType attribute is id-data.' `
    -Record (New-TspRecord -Token 'token-tsa-even-modulus-content-type-mismatch.der')
Write-TspVector 'ind-ess-wrong-issuer-serial-signature-not-verifiable' -Case 'ind-ess-wrong-issuer-serial-signature-not-verifiable' `
    -Rule 'K3' -Expect 'Indeterminate' -Reasons 'SignatureNotVerifiable; SigningCertificateMismatchNotVerified' `
    -Comment 'x0 with an even RSA modulus; the ESSCertIDv2 matches its hash, but its issuerSerial names serial number 1099.',
        'Without a verified signature the contradiction is not established (K3), so it is not invalid.' `
    -Record (New-TspRecord -Token 'token-tsa-even-modulus-ess-wrong-issuer-serial.der')

# L5: an ESSCertIDv2 with an unsupported hash can still select by issuerSerial. The signer
# identifier is not signed, so a certificate that the issuerSerial does not name is not selected.
Write-VariantToken 'token-ess-unsupported-hash-wrong-issuer-serial.der' `
    -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -AlgHex (New-Tlv '30' '060488371402') -SerialHex '1099') } `
    -FactArgs @{ SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (hashAlgorithm 2.999.20.2 without parameters, certHash SHA-256 of cert-tsa.der, issuerSerial with serial number 1099)' } `
    -Rules 'L5 (no certificate selected: TsaCertificateNotMatched)' -Vectors 'ind-ess-unsupported-hash-wrong-issuer-serial'
Write-TspVector 'ind-ess-unsupported-hash-wrong-issuer-serial' -Case 'ind-ess-unsupported-hash-wrong-issuer-serial' -Rule 'L5, K3' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2; TsaCertificateNotMatched' -Revocation 'none' `
    -Comment 'The only ESSCertIDv2 uses the unknown hash OID 2.999.20.2, and its issuerSerial names serial number 1099:',
        'cert-tsa.der, named by the signer identifier, is not selected. Not invalid: the signer identifier is unsigned.' `
    -Record (New-TspRecord -Token 'token-ess-unsupported-hash-wrong-issuer-serial.der')

# Collected reasons stay with an invalid finding of a later check.
Write-Artefact 'token-tst-extension-critical-signature-invalid.der' (Switch-LastBit $artefacts['token-tst-extension-critical.der']) `
    -Facts @('kind: token-tst-extension-critical.der with the lowest bit of the last signature byte flipped') `
    -Rules 'K1 (critical extension), K3 (TsaSignatureInvalid)' -Vectors 'err-tst-extension-critical-signature'
Write-TspVector 'err-tst-extension-critical-signature' -Case 'err-tst-extension-critical-signature' -Rule 'K1, K3' `
    -Expect 'TsaSignatureInvalid' -Reasons 'TstInfoCriticalExtensionNotSupported oid=2.999.30.1' `
    -Comment 'Critical TSTInfo extension (indeterminate) and one bit of the signature flipped (invalid).' `
    -Record (New-TspRecord -Token 'token-tst-extension-critical-signature-invalid.der')
Write-TspVector 'err-tsa-name-foreign-policy-not-accepted' -Case 'err-tsa-name-foreign-policy-not-accepted' -Rule 'K6, K7' `
    -Expect 'TsaPolicyNotAccepted' -Detail "policy=$TSA_POLICY" -Reasons 'TsaNameNotConfirmed' `
    -Comment 'TSTInfo.tsa names a foreign directoryName (indeterminate); the trust anchor accepts only 2.999.10.2 (invalid).' `
    -Record (New-TspRecord -Token 'token-tsa-name-foreign.der') -Anchors @("cert-root-ca.der policy=$OTHER_POLICY")

# B1 and the shared AlgorithmIdentifier rule: every element of digestAlgorithms is evaluated; an unknown one is P1.
Write-TspVector 'ind-additional-unknown-digest-algorithm' -Case 'ind-additional-unknown-digest-algorithm' -Rule 'B1, 7.1' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.3' `
    -Comment 'digestAlgorithms lists SHA-256, then the unknown OID 2.999.20.3. Every other check passes.' `
    -Record (New-TspRecord -Algs @($ALG_SHA256, $ALG_UNKNOWN_HASH_3))
Write-TspVector 'ind-additional-unknown-digest-algorithm-reversed' -Case 'ind-additional-unknown-digest-algorithm' -Rule 'B1, 7.1' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.3' `
    -Comment 'As ind-additional-unknown-digest-algorithm, with the unknown OID first.' `
    -Record (New-TspRecord -Algs @($ALG_UNKNOWN_HASH_3, $ALG_SHA256))
Write-TspVector 'err-additional-unknown-digest-algorithm-imprint' -Case 'err-additional-unknown-digest-algorithm-imprint' -Rule 'B1' `
    -Expect 'MessageImprintMismatch' -Reasons 'Unsupported oid=2.999.20.3' `
    -Comment 'digestAlgorithms lists the unknown OID 2.999.20.3 (indeterminate), and another document is given (invalid).' `
    -Document $otherDoc -Record (New-TspRecord -Lists $otherLists -Algs @($ALG_SHA256, $ALG_UNKNOWN_HASH_3))
Write-TspVector 'ind-renewal-additional-unknown-digest-algorithm' -Case 'ind-renewal-additional-unknown-digest-algorithm' `
    -Rule 'S2, B1' -Expect 'Indeterminate' -Revocation 'none' `
    -Reasons 'Unsupported oid=2.999.20.3; RenewalNotSupported chains=1 timestamps=2' `
    -Comment 'Renewed chain; digestAlgorithms lists the unknown OID 2.999.20.3: a reason of the record, reported before S2.' `
    -Record (New-Record -Algs @($ALG_SHA256, $ALG_UNKNOWN_HASH_3) -Chains (New-Chain $atsMain, $atsMain))

# RFC 3161, Section 2.4.2: the length of hashedMessage must match its algorithm.
$shortImprint = $t5.Root.Substring(0, 62)
Write-VariantToken 'token-imprint-length-31.der' -ImprintHex $shortImprint `
    -FactArgs @{ Imprint = "$shortImprint = the first 31 octets of the root of the five-document tree" } `
    -Rules 'MessageImprintLength (hashedMessage of 31 octets for SHA-256)' -Vectors 'err-message-imprint-length, err-renewal-second-ats-message-imprint-length, err-additional-unknown-digest-algorithm-imprint-length'
Write-TspVector 'err-message-imprint-length' -Case 'err-message-imprint-length' -Rule 'B1' -Expect 'MessageImprintLength' `
    -Detail 'expected=32 actual=31' -Comment 'messageImprint SHA-256 with a hashedMessage of 31 octets.' `
    -Record (New-TspRecord -Token 'token-imprint-length-31.der')
Write-TspVector 'err-renewal-second-ats-message-imprint-length' -Case 'err-renewal-second-ats-message-imprint-length' -Rule 'S2, B1' `
    -Expect 'MessageImprintLength' -Detail 'expected=32 actual=31' `
    -Comment 'Renewed chain; the token of the second archive time-stamp has a hashedMessage of 31 octets.' `
    -Record (New-Record -Chains (New-Chain $atsMain, (New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-imprint-length-31.der'))))

# Discard and report an extra certificate that fails to decode. In SEQUENCE { INTEGER 0 },
# tbsCertificate must be a SEQUENCE (wrong tag at offset 2).
Write-Artefact 'cert-not-a-certificate.der' ([Convert]::FromHexString('3003020100')) `
    -Facts @('kind: SEQUENCE { INTEGER 0 }, not a Certificate (tbsCertificate must be a SEQUENCE)') `
    -Rules 'Z1 (undecodable extra certificate discarded)' `
    -Vectors 'ok-malformed-unrelated-extra-certificate-first, ok-malformed-unrelated-extra-certificate-last'
foreach ($v in @(
        @{ Name = 'ok-malformed-unrelated-extra-certificate-first'; Extra = @('cert-not-a-certificate.der', 'cert-tsa-ca.der'); Where = 'before' },
        @{ Name = 'ok-malformed-unrelated-extra-certificate-last'; Extra = @('cert-tsa-ca.der', 'cert-not-a-certificate.der'); Where = 'after' })) {
    Write-TspVector $v.Name -Case 'ok-malformed-unrelated-extra-certificate' -Rule 'Z1' -Expect 'ok' `
        -Comment "x1 only among the extra certificates; an extra certificate that does not decode comes $($v.Where) it:",
            'it is discarded and reported, and the path is built without it.' `
        -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra $v.Extra `
        -DiscardedExtra @('cert-not-a-certificate.der:MalformedDer offset=2')
}

# W5: an archived CRL is current at genTime if thisUpdate <= genTime < nextUpdate.
$CA_AT_GENTIME_THIS_UPDATE = '2026-05-25T00:00:00Z'
$CA_AT_GENTIME_NEXT_UPDATE = '2026-06-08T00:00:00Z'
Write-VariantToken 'token-gentime-at-crl-this-update.der' -TokenArgs @{ GenTime = $CA_AT_GENTIME_THIS_UPDATE } `
    -FactArgs @{ GenTime = "$CA_AT_GENTIME_THIS_UPDATE (= thisUpdate of crl-ca-at-gentime.der and crl-root-at-gentime.der)" } `
    -Rules 'W5 (boundary genTime = thisUpdate)' -Vectors 'ok-gentime-equals-crl-this-update'
Write-VariantToken 'token-gentime-at-crl-next-update.der' -TokenArgs @{ GenTime = $CA_AT_GENTIME_NEXT_UPDATE } `
    -FactArgs @{ GenTime = "$CA_AT_GENTIME_NEXT_UPDATE (= nextUpdate of crl-ca-at-gentime.der)" } `
    -Rules 'W5 (boundary genTime = nextUpdate)' -Vectors 'ok-gentime-equals-crl-next-update'
Write-TspVector 'ok-gentime-equals-crl-this-update' -Case 'ok-gentime-equals-crl-this-update' -Rule 'W5' -Expect 'ok' `
    -Comment 'genTime = thisUpdate of the archived CRLs: both are current at genTime (gen=).' `
    -Record (New-TspRecord -Token 'token-gentime-at-crl-this-update.der') -Archived @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der') `
    -Revocation 'Good crl=crl-ca-current.der gen=crl-ca-at-gentime.der; Good crl=crl-root-current.der gen=crl-root-at-gentime.der'
Write-TspVector 'ok-gentime-equals-crl-next-update' -Case 'ok-gentime-equals-crl-next-update' -Rule 'W5' -Expect 'ok' `
    -Comment 'genTime = nextUpdate of crl-ca-at-gentime.der: it is no longer current at genTime (no gen= for x0);',
        'crl-root-at-gentime.der (nextUpdate 2026-06-25) still is.' `
    -Record (New-TspRecord -Token 'token-gentime-at-crl-next-update.der') -Archived @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der') `
    -Revocation 'Good crl=crl-ca-current.der; Good crl=crl-root-current.der gen=crl-root-at-gentime.der'

# An empty trust store cannot establish a trusted path.
Write-TspVector 'ind-empty-trust-store' -Case 'ind-empty-trust-store' -Rule 'Z3, K7' -Expect 'Indeterminate' `
    -Reasons 'NoTrustedPath' -Revocation 'none' -Anchors @() `
    -Comment 'The trust store is empty: no path to a configured anchor; K7 refuses nothing.'


# ---------------------------------------------------------------------------
# Candidate rules X1/X2, the candidate check, the parameter rule for every ESSCertIDv2 and one
# reason collection per run.
# ---------------------------------------------------------------------------

# X1/X2: decoys with the issuer and serial number of cert-tsa.der. The ESSCertIDv2 of the token
# uses the unknown hash OID 2.999.20.2, so only its issuerSerial selects x0 (L5): the first
# matching candidate. Such a candidate never yields Invalid.
$UNKNOWN_ESS_HASH = New-Tlv '30' '060488371402'                     # 2.999.20.2, no parameters
$serial = '{0:x4}' -f $script:nextTokenSerial
$nonce = '1b0100000000' + ('{0:x4}' -f (0xc0de + $script:nextTokenSerial - 0x0101))
$script:nextTokenSerial++
$unsupportedEssToken = New-SignedToken -ImprintHex $t5.Root -SerialHex $serial -NonceHex $nonce `
    -EssV2Hex (Get-SigningCertificateV2 $tsaCert -AlgHex $UNKNOWN_ESS_HASH)
Write-Artefact 'token-ess-unsupported-hash-certificates-ca-only.der' (Set-TokenCertificates $unsupportedEssToken @($caCert)) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial $serial -Nonce $nonce -Certificates 'cert-tsa-ca.der only' `
        -SignedAttrs 'contentType, messageDigest, signingCertificateV2 (hashAlgorithm 2.999.20.2 without parameters, certHash SHA-256 of cert-tsa.der, issuerSerial)') `
    -Rules 'L5 (selection by issuerSerial only), X1, X2' `
    -Vectors 'ind-unsupported-ess-decoy-invalid-validity-first/-last, ind-unsupported-ess-decoy-wrong-key-first/-last, ind-unsupported-ess-decoy-disallowed-key-first/-last'
$decoyExtensions = @((New-KeyUsage 'DigitalSignature'),
    (New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true),
    (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))
foreach ($v in @(
        @{ Name = 'invalid-validity'; Key = $tsaKey; NotBefore = '2026-07-01T00:00:00Z'; KeyText = 'RSA-2048 (key of cert-tsa.der)'
            Validity = '2026-07-01T00:00:00Z .. 2031-02-01T00:00:00Z (genTime 2026-06-01 before notBefore)'
            Rule = 'X1 (G2)'; Reasons = 'X0NotBound GenTimeOutsideTsaValidity'
            What = 'is valid only from 2026-07-01, after genTime (G2), and is signed with the TSA key' },
        @{ Name = 'wrong-key'; Key = $caKey; NotBefore = '2026-02-01T00:00:00Z'; KeyText = 'RSA-2048 (key of cert-tsa-ca.der, not of the token signer)'
            Validity = $x0Validity; Rule = 'X2 (K3)'; Reasons = 'X0NotBound TsaSignatureInvalid'
            What = 'has another key, so the token signature does not verify with it (K3)' },
        @{ Name = 'disallowed-key'; Key = $tsaRsa1024Key; NotBefore = '2026-02-01T00:00:00Z'; KeyText = 'RSA-1024 (key of cert-tsa-rsa1024.der)'
            Validity = $x0Validity; Rule = 'X1 (P2)'; Reasons = "X0NotBound AlgorithmNotAllowed oid=$OID_RSA_ENCRYPTION"
            What = 'has an RSA-1024 key that the profile does not allow (P2)' })) {
    $file = "cert-tsa-decoy-$($v.Name).der"
    $decoy = New-TestCertificate -Subject $TSA_NAME -Key $v.Key -IssuerName $caCert.SubjectName -IssuerKey $caKey -IssuerCert $caCert `
        -NotBefore $v.NotBefore -NotAfter '2031-02-01T00:00:00Z' -Serial ([byte[]](0x10, 0x03)) -Extensions $decoyExtensions
    Write-Artefact $file $decoy.RawData `
        -Facts (Get-CertFacts 'certificate, x0 decoy with the issuer and serial number of cert-tsa.der, issued by cert-tsa-ca.der' `
            $TSA_NAME '1003 (as cert-tsa.der)' $v.Validity "$($v.KeyText); signature: sha256WithRSAEncryption" $X0_STANDARD) `
        -Rules "$($v.Rule) (decoy selected by issuerSerial only)" `
        -Vectors "ind-unsupported-ess-decoy-$($v.Name)-first, ind-unsupported-ess-decoy-$($v.Name)-last, ok-ess-hash-decoy-$($v.Name)"
    Write-TspVector "ind-unsupported-ess-decoy-$($v.Name)-first" -Case "ind-unsupported-ess-decoy-$($v.Name)" -Rule "L5, $($v.Rule)" `
        -Expect 'Indeterminate' -Reasons "Unsupported oid=2.999.20.2; $($v.Reasons)" `
        -Comment 'The ESSCertIDv2 uses the unknown hash OID 2.999.20.2, so its issuerSerial alone selects x0. The decoy comes first',
            "among the extra certificates and $($v.What). Not bound to the token, so the violation is not invalid." `
        -Record (New-TspRecord -Token 'token-ess-unsupported-hash-certificates-ca-only.der') -Extra @($file, 'cert-tsa.der')
    Write-TspVector "ind-unsupported-ess-decoy-$($v.Name)-last" -Case "ind-unsupported-ess-decoy-$($v.Name)" -Rule "L5, $($v.Rule)" `
        -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2' `
        -Comment "As ind-unsupported-ess-decoy-$($v.Name)-first with cert-tsa.der first: it is selected, and only P1 of the",
            'ESS hash remains.' `
        -Record (New-TspRecord -Token 'token-ess-unsupported-hash-certificates-ca-only.der') -Extra @('cert-tsa.der', $file)
    Write-TspVector "ok-ess-hash-decoy-$($v.Name)" -Case "ok-ess-hash-decoy-$($v.Name)" -Rule "L5, $($v.Rule)" -Expect 'ok' `
        -Comment 'Control: the ESSCertIDv2 uses SHA-256, so its certHash selects cert-tsa.der although the decoy comes first.' `
        -Record (New-TspRecord -Token 'token-certificates-ca-only.der') -Extra @($file, 'cert-tsa.der') `
        -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der')
}

# X2 for the RSA signature length (part of K3): the signature of 255 octets is invalid only if an
# ESS certHash with a supported hash algorithm binds x0 (err-signature-length); here it does not.
$tst = New-TstInfo -ImprintHex $t5.Root -SerialHex '0215' -NonceHex '1b0100000000c215'
$std = Get-StandardAttributes $tst
$attrs = @($std[0], $std[1], (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (Get-SigningCertificateV2 $tsaCert -AlgHex $UNKNOWN_ESS_HASH)))
Write-Artefact 'token-signature-truncated-ess-unsupported-hash.der' (New-AssembledToken -TstInfo $tst -SignedAttrs $attrs -TruncateSignature) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0215' -Nonce '1b0100000000c215' `
        -SignedAttrs 'contentType, messageDigest, signingCertificateV2 (hashAlgorithm 2.999.20.2 without parameters, certHash SHA-256 of cert-tsa.der, issuerSerial)' `
        -Notes @($assembledNote, 'signature value: the last octet of the valid signature removed (255 octets)')) `
    -Rules 'K3 (signature length), X2' -Vectors 'ind-signature-length-ess-unsupported-hash'
Write-TspVector 'ind-signature-length-ess-unsupported-hash' -Case 'ind-signature-length-ess-unsupported-hash' -Rule 'K3, X2' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2; X0NotBound TsaSignatureInvalid' `
    -Comment 'As err-signature-length (255 octets for a 2048-bit key), but the ESSCertIDv2 uses the unknown hash OID 2.999.20.2:',
        'x0 is selected by issuerSerial only, so the invalid signature is not invalid (X2).' `
    -Record (New-TspRecord -Token 'token-signature-truncated-ess-unsupported-hash.der')

# L5: an extra certificate whose subjectKeyIdentifier does not decode (NULL in place of the
# OCTET STRING). The signer identifier of the token is a subjectKeyIdentifier, so matching would
# read it; complete decoding discards the candidate before matching.
$badSkiRequest = New-Object "$X509.CertificateRequest" -ArgumentList $TSA_NAME, $tsaKey, $HASH_SHA256, $PKCS1
$badSkiRequest.CertificateExtensions.Add((New-Object "$X509.X509Extension" -ArgumentList '2.5.29.14', ([byte[]](0x05, 0x00)), $false))
$badSkiRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($caCert, $true, $false))
foreach ($e in $decoyExtensions) { $badSkiRequest.CertificateExtensions.Add($e) }
$badSkiCert = $badSkiRequest.Create($caCert.SubjectName, [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($caKey, $PKCS1),
    (Get-Utc '2026-02-01T00:00:00Z'), (Get-Utc '2031-02-01T00:00:00Z'), [byte[]](0x10, 0x30))
Write-Artefact 'cert-tsa-bad-ski.der' $badSkiCert.RawData `
    -Facts (Get-CertFacts 'certificate, x0 variant with the subject and key of cert-tsa.der, issued by cert-tsa-ca.der' `
        $TSA_NAME '1030' $x0Validity 'RSA-2048 (key of cert-tsa.der); signature: sha256WithRSAEncryption' `
        "subjectKeyIdentifier: NULL (0500) in place of an OCTET STRING; $X0_STANDARD") `
    -Rules 'L5 (undecodable extra certificate discarded before matching)' `
    -Vectors 'ok-ski-malformed-extra-certificate-first, ok-ski-malformed-extra-certificate-last'
$serial = '{0:x4}' -f $script:nextTokenSerial
$nonce = '1b0100000000' + ('{0:x4}' -f (0xc0de + $script:nextTokenSerial - 0x0101))
$script:nextTokenSerial++
$skiToken = New-SignedToken -ImprintHex $t5.Root -SerialHex $serial -NonceHex $nonce -SidSki
Write-Artefact 'token-sid-ski-certificates-ca-only.der' (Set-TokenCertificates $skiToken @($caCert)) `
    -Facts (Get-TokenFacts -Imprint $imprint5 -Serial $serial -Nonce $nonce -Certificates 'cert-tsa-ca.der only' `
        -Notes @('signer: subjectKeyIdentifier of cert-tsa.der in place of issuerAndSerialNumber (SignerInfo version 3)')) `
    -Rules 'L5 (signer identifier subjectKeyIdentifier)' `
    -Vectors 'ok-ski-malformed-extra-certificate-first, ok-ski-malformed-extra-certificate-last'
foreach ($v in @(
        @{ Name = 'ok-ski-malformed-extra-certificate-first'; Extra = @('cert-tsa-bad-ski.der', 'cert-tsa.der'); Where = 'before' },
        @{ Name = 'ok-ski-malformed-extra-certificate-last'; Extra = @('cert-tsa.der', 'cert-tsa-bad-ski.der'); Where = 'after' })) {
    Write-TspVector $v.Name -Case 'ok-ski-malformed-extra-certificate' -Rule 'L5' -Expect 'ok' `
        -Comment "The signer identifier is a subjectKeyIdentifier; x0 only among the extra certificates. An extra certificate",
            "whose subjectKeyIdentifier does not decode comes $($v.Where) it: it is discarded before matching and reported." `
        -Record (New-TspRecord -Token 'token-sid-ski-certificates-ca-only.der') -Extra $v.Extra `
        -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
        -DiscardedExtra @('cert-tsa-bad-ski.der:MalformedDer offset=0') -TrEsor @($TR_SKI)
}

# K3: the shared AlgorithmIdentifier rule applies to the hashAlgorithm of every ESSCertIDv2. The
# second one (of cert-tsa-ca.der) gives SHA-256 with an INTEGER as parameters. Each record stops
# at its first structural check of the token, before S2, S3 or the signature algorithm.
$secondEssId = New-Tlv '30' (New-Tlv '30' '0609608648016503040201', '020101'),
    (New-Tlv '04' ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($caCert.RawData)))), (Get-IssuerSerial $caCert)
Write-VariantToken 'token-ess-v2-second-cert-id-invalid-parameters.der' `
    -TokenArgs @{ EssV2Hex = (New-Tlv '30' (New-Tlv '30' (Get-EssCertIdV2 $tsaCert), $secondEssId)) } `
    -FactArgs @{ Notes = @('signingCertificateV2: certs = ESSCertIDv2 of cert-tsa.der (SHA-256 by DEFAULT, issuerSerial), then of cert-tsa-ca.der with hashAlgorithm SHA-256 and INTEGER 1 as parameters') } `
    -Rules 'K3 (7.1 parameter rule for every ESSCertIDv2)' `
    -Vectors 'err-encryption-info-second-ess-invalid-parameters, err-renewal-second-ess-invalid-parameters, err-unknown-signature-second-ess-invalid-parameters'
Write-Artefact 'token-unknown-signature-second-ess-invalid-parameters.der' (Edit-UniqueHex $script:lastToken $signerAlg $unknownAlg) `
    -Facts @('kind: token-ess-v2-second-cert-id-invalid-parameters.der with SignerInfo.signatureAlgorithm the unknown OID 2.999.20.1.2.3.4.5.6 with NULL parameters (unsigned field)') `
    -Rules 'K3, P1 (signatureAlgorithm)' -Vectors 'err-unknown-signature-second-ess-invalid-parameters'
$badEssAts = New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-ess-v2-second-cert-id-invalid-parameters.der')
Write-TspVector 'err-encryption-info-second-ess-invalid-parameters' -Case 'err-encryption-info-second-ess-invalid-parameters' -Rule 'S3, K3' `
    -Expect 'AlgorithmParameters' -Detail 'oid=2.16.840.1.101.3.4.2.1' `
    -Comment 'encryptionInfo present (S3); the second ESSCertIDv2 of the token gives SHA-256 with an INTEGER as parameters.' `
    -Record (New-Record -EncryptionInfo $encryptionInfo -Chains (New-Chain $badEssAts))
Write-TspVector 'err-renewal-second-ess-invalid-parameters' -Case 'err-renewal-second-ess-invalid-parameters' -Rule 'S2, K3' `
    -Expect 'AlgorithmParameters' -Detail 'oid=2.16.840.1.101.3.4.2.1' `
    -Comment 'Renewed chain (S2); in the token of the second archive time-stamp, the second ESSCertIDv2 gives SHA-256',
        'with an INTEGER as parameters.' `
    -Record (New-Record -Chains (New-Chain $atsMain, $badEssAts))
Write-TspVector 'err-unknown-signature-second-ess-invalid-parameters' -Case 'err-unknown-signature-second-ess-invalid-parameters' `
    -Rule 'P1, K3' -Expect 'AlgorithmParameters' -Detail 'oid=2.16.840.1.101.3.4.2.1' `
    -Comment 'signatureAlgorithm unknown (P1); the second ESSCertIDv2 gives SHA-256 with an INTEGER as parameters.' `
    -Record (New-TspRecord -Token 'token-unknown-signature-second-ess-invalid-parameters.der')

# One reason collection per run: a reason registered before a later invalid finding stays in the Invalid report.
Write-TspVector 'err-additional-unknown-digest-algorithm-imprint-length' -Case 'err-additional-unknown-digest-algorithm-imprint-length' `
    -Rule 'B1, 7.1' -Expect 'MessageImprintLength' -Detail 'expected=32 actual=31' -Reasons 'Unsupported oid=2.999.20.3' `
    -Comment 'digestAlgorithms lists the unknown OID 2.999.20.3 (indeterminate); the hashedMessage has 31 octets (invalid).' `
    -Record (New-TspRecord -Token 'token-imprint-length-31.der' -Algs @($ALG_SHA256, $ALG_UNKNOWN_HASH_3))
Write-TspVector 'rev-additional-unknown-digest-algorithm' -Case 'rev-additional-unknown-digest-algorithm' -Rule 'B1, G5' `
    -Expect 'CertificateRevoked' -Detail 'index=0' -Reasons 'Unsupported oid=2.999.20.3' `
    -Comment 'digestAlgorithms lists the unknown OID 2.999.20.3 (indeterminate); x0 revoked with keyCompromise after genTime.' `
    -Record (New-TspRecord -Algs @($ALG_SHA256, $ALG_UNKNOWN_HASH_3)) `
    -Current @('crl-ca-current-revoked-tsa-key-compromise.der', 'crl-root-current.der') `
    -Revocation "Revoked KeyCompromise date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-key-compromise.der; Good crl=crl-root-current.der"

# ---------------------------------------------------------------------------
# One candidate check for embedded and extra certificates, no `?` before the X1/X2
# classification, and the RSA signature length without the signer digest (K3).
# ---------------------------------------------------------------------------

# L5: a decoy with the issuer and serial number of cert-tsa.der whose keyUsage does not decode
# (NULL in place of the BIT STRING). Selected by issuerSerial only, K5 would read it.
$badKuDecoy = New-TestCertificate -Subject $TSA_NAME -Key $tsaKey -IssuerName $caCert.SubjectName -IssuerKey $caKey -IssuerCert $caCert `
    -NotBefore '2026-02-01T00:00:00Z' -NotAfter '2031-02-01T00:00:00Z' -Serial ([byte[]](0x10, 0x03)) -Extensions @(
        (New-Object "$X509.X509Extension" -ArgumentList '2.5.29.15', ([byte[]](0x05, 0x00)), $true),
        (New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true),
        (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/tsa-ca.crl'))
Write-Artefact 'cert-tsa-decoy-malformed-key-usage.der' $badKuDecoy.RawData `
    -Facts (Get-CertFacts 'certificate, x0 decoy with the issuer and serial number of cert-tsa.der, issued by cert-tsa-ca.der' `
        $TSA_NAME '1003 (as cert-tsa.der)' $x0Validity 'RSA-2048 (key of cert-tsa.der); signature: sha256WithRSAEncryption' `
        'keyUsage critical: NULL (0500) in place of a BIT STRING; extKeyUsage critical id-kp-timeStamping only') `
    -Rules 'L5 (candidate check: keyUsage)' -Vectors 'ind-unsupported-ess-malformed-key-usage-first, ind-unsupported-ess-malformed-key-usage-last'
foreach ($v in @(
        @{ Name = 'ind-unsupported-ess-malformed-key-usage-first'; Extra = @('cert-tsa-decoy-malformed-key-usage.der', 'cert-tsa.der'); Where = 'before' },
        @{ Name = 'ind-unsupported-ess-malformed-key-usage-last'; Extra = @('cert-tsa.der', 'cert-tsa-decoy-malformed-key-usage.der'); Where = 'after' })) {
    Write-TspVector $v.Name -Case 'ind-unsupported-ess-malformed-key-usage' -Rule 'L5' -Expect 'Indeterminate' `
        -Reasons 'Unsupported oid=2.999.20.2' `
        -Comment 'The ESSCertIDv2 uses the unknown hash OID 2.999.20.2, so its issuerSerial alone selects x0. A decoy whose',
            "keyUsage does not decode comes $($v.Where) cert-tsa.der: the candidate check discards it, cert-tsa.der is x0." `
        -Record (New-TspRecord -Token 'token-ess-unsupported-hash-certificates-ca-only.der') -Extra $v.Extra `
        -DiscardedExtra @('cert-tsa-decoy-malformed-key-usage.der:MalformedDer offset=0')
}

# L5: cert-tsa-bad-ski.der (subjectKeyIdentifier NULL) embedded next to cert-tsa.der and
# cert-tsa-ca.der. With a subjectKeyIdentifier signer identifier, selection would read it.
Write-Artefact 'token-sid-ski.der' $skiToken `
    -Facts @('kind: token-sid-ski-certificates-ca-only.der before its certificates were replaced: certificates = cert-tsa.der, cert-tsa-ca.der') `
    -Rules 'L5 (control: the defective candidate supplied externally)' -Vectors 'ok-ski-malformed-extra-unrelated-certificate'
Write-Artefact 'token-sid-ski-certificates-bad-ski.der' (Set-TokenCertificates $skiToken @($tsaCert, $caCert, $badSkiCert)) `
    -Facts @('kind: token-sid-ski.der with certificates = cert-tsa.der, cert-tsa-ca.der, cert-tsa-bad-ski.der (unsigned field; DER-sorted)') `
    -Rules 'L5 (candidate check: embedded certificates)' -Vectors 'ok-ski-malformed-embedded-unrelated-certificate'
Write-Artefact 'token-certificates-bad-ski.der' (Set-TokenCertificates $tokenMain @($tsaCert, $caCert, $badSkiCert)) `
    -Facts @('kind: token-main.der with certificates = cert-tsa.der, cert-tsa-ca.der, cert-tsa-bad-ski.der (unsigned field; DER-sorted)') `
    -Rules 'L5 (control: issuerAndSerialNumber)' -Vectors 'ok-issuer-serial-malformed-embedded-unrelated-certificate'
Write-TspVector 'ok-ski-malformed-embedded-unrelated-certificate' -Case 'ok-ski-malformed-embedded-unrelated-certificate' `
    -Rule 'L5' -Expect 'ok' -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
    -Comment 'The signer identifier is a subjectKeyIdentifier. The token embeds cert-tsa.der, cert-tsa-ca.der and',
        'cert-tsa-bad-ski.der, whose subjectKeyIdentifier does not decode: the candidate check discards it.' `
    -Record (New-TspRecord -Token 'token-sid-ski-certificates-bad-ski.der') -DiscardedEmbedded @('0 cert-tsa-bad-ski.der:MalformedDer offset=0') `
    -TrEsor @($TR_SKI)
Write-TspVector 'ok-issuer-serial-malformed-embedded-unrelated-certificate' -Case 'ok-issuer-serial-malformed-embedded-unrelated-certificate' `
    -Rule 'L5' -Expect 'ok' -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
    -Comment 'Control: as ok-ski-malformed-embedded-unrelated-certificate with an issuerAndSerialNumber signer identifier.' `
    -Record (New-TspRecord -Token 'token-certificates-bad-ski.der') -DiscardedEmbedded @('0 cert-tsa-bad-ski.der:MalformedDer offset=0')
Write-TspVector 'ok-ski-malformed-extra-unrelated-certificate' -Case 'ok-ski-malformed-extra-unrelated-certificate' `
    -Rule 'L5' -Expect 'ok' -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
    -Comment 'Control: as ok-ski-malformed-embedded-unrelated-certificate with cert-tsa-bad-ski.der as an extra certificate.' `
    -Record (New-TspRecord -Token 'token-sid-ski.der') -Extra @('cert-tsa-bad-ski.der') `
    -DiscardedExtra @('cert-tsa-bad-ski.der:MalformedDer offset=0') -TrEsor @($TR_SKI)

# L5: an embedded element that is a SEQUENCE but not a Certificate. The SET OF stays valid DER, so
# the element is a candidate that fails the candidate check, not an error of SignedData
# (err-cms-unsorted-certificates keeps an unsorted SET invalid).
Write-Artefact 'token-certificates-not-a-certificate.der' (Set-TokenCertificates $tokenMain @($tsaCert, $caCert,
        [pscustomobject]@{ RawData = [byte[]](0x30, 0x03, 0x02, 0x01, 0x00) })) `
    -Facts @('kind: token-main.der with certificates = cert-tsa.der, cert-tsa-ca.der and SEQUENCE { INTEGER 0 } (as cert-not-a-certificate.der; unsigned field; DER-sorted)') `
    -Rules 'L5, Z1 (candidate check: an embedded element that does not decode)' -Vectors 'ok-embedded-not-a-certificate'
Write-TspVector 'ok-embedded-not-a-certificate' -Case 'ok-embedded-not-a-certificate' -Rule 'L5, Z1' -Expect 'ok' `
    -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') `
    -Comment 'The token embeds cert-tsa.der, cert-tsa-ca.der and SEQUENCE { INTEGER 0 }: the candidate check discards',
        'the element that is not a Certificate; the token stays valid.' `
    -Record (New-TspRecord -Token 'token-certificates-not-a-certificate.der') -DiscardedEmbedded @('0 cert-not-a-certificate.der:MalformedDer offset=2')

# 1b: a decoy whose RSA public key does not decode (RSAPublicKey is SEQUENCE { INTEGER 0 }).
# The candidate check does not read the key; the key check does, and its error goes through X1.
$badRsaKey = [Security.Cryptography.X509Certificates.PublicKey]::new($tsaCert.PublicKey.Oid,
    [Security.Cryptography.AsnEncodedData]::new([byte[]](0x05, 0x00)),
    [Security.Cryptography.AsnEncodedData]::new([byte[]](0x30, 0x03, 0x02, 0x01, 0x00)))
$badKeyRequest = New-Object "$X509.CertificateRequest" -ArgumentList $tsaCert.SubjectName, $badRsaKey, $HASH_SHA256, $PKCS1
$badKeyRequest.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $badRsaKey, $false))
$badKeyRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($caCert, $true, $false))
foreach ($e in $decoyExtensions) { $badKeyRequest.CertificateExtensions.Add($e) }
$badKeyDecoy = $badKeyRequest.Create($caCert.SubjectName, [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($caKey, $PKCS1),
    (Get-Utc '2026-02-01T00:00:00Z'), (Get-Utc '2031-02-01T00:00:00Z'), [byte[]](0x10, 0x03))
Write-Artefact 'cert-tsa-decoy-malformed-key.der' $badKeyDecoy.RawData `
    -Facts (Get-CertFacts 'certificate, x0 decoy with the issuer and serial number of cert-tsa.der, issued by cert-tsa-ca.der' `
        $TSA_NAME '1003 (as cert-tsa.der)' $x0Validity 'rsaEncryption with NULL parameters; RSAPublicKey SEQUENCE { INTEGER 0 } (does not decode as RSAPublicKey); signature: sha256WithRSAEncryption' $X0_STANDARD) `
    -Rules 'X1 (key check: decoding error of an unbound candidate)' `
    -Vectors 'ind-unsupported-ess-decoy-malformed-key-first, ind-unsupported-ess-decoy-malformed-key-last'
Write-TspVector 'ind-unsupported-ess-decoy-malformed-key-first' -Case 'ind-unsupported-ess-decoy-malformed-key' -Rule 'L5, X1' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2; X0NotBound MalformedDer offset=0' `
    -Comment 'The ESSCertIDv2 uses the unknown hash OID 2.999.20.2, so its issuerSerial alone selects x0. The decoy comes first',
        'and its RSA public key does not decode: an error of an unbound candidate, so not invalid (X1).' `
    -Record (New-TspRecord -Token 'token-ess-unsupported-hash-certificates-ca-only.der') -Extra @('cert-tsa-decoy-malformed-key.der', 'cert-tsa.der')
Write-TspVector 'ind-unsupported-ess-decoy-malformed-key-last' -Case 'ind-unsupported-ess-decoy-malformed-key' -Rule 'L5, X1' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2' `
    -Comment 'As ind-unsupported-ess-decoy-malformed-key-first with cert-tsa.der first: it is selected.' `
    -Record (New-TspRecord -Token 'token-ess-unsupported-hash-certificates-ca-only.der') -Extra @('cert-tsa.der', 'cert-tsa-decoy-malformed-key.der')

# K3: the RSA signature length needs a known RSA signature algorithm and the key of x0, not the
# signer digest. Assembled as in New-AssembledToken, signature truncated to 255 octets; then
# SignerInfo.digestAlgorithm is replaced by the unknown OID 2.999.20.1.2.3.4.5.6 (unsigned field).
foreach ($v in @(
        @{ Name = 'token-signature-truncated-unknown-signer-digest.der'; Serial = '0216'; UnsupportedEss = $false
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial)'
            Vectors = 'err-signature-length-unknown-signer-digest' },
        @{ Name = 'token-signature-truncated-unknown-signer-digest-ess-unsupported-hash.der'; Serial = '0217'; UnsupportedEss = $true
            SignedAttrs = 'contentType, messageDigest, signingCertificateV2 (hashAlgorithm 2.999.20.2 without parameters, certHash SHA-256 of cert-tsa.der, issuerSerial)'
            Vectors = 'ind-signature-length-unknown-signer-digest-unsupported-ess' })) {
    $nonce = '1b0100000000c2' + $v.Serial.Substring(2)
    $tst = New-TstInfo -ImprintHex $t5.Root -SerialHex $v.Serial -NonceHex $nonce
    $attrs = Get-StandardAttributes $tst
    if ($v.UnsupportedEss) {
        $attrs = @($attrs[0], $attrs[1], (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (Get-SigningCertificateV2 $tsaCert -AlgHex $UNKNOWN_ESS_HASH)))
    }
    $token = New-AssembledToken -TstInfo $tst -SignedAttrs $attrs -TruncateSignature
    $token = Edit-UniqueHex $token ($ALG_SHA256 + 'a0') ($UNKNOWN_SIGNER_DIGEST + 'a0')
    Write-Artefact $v.Name $token `
        -Facts (Get-TokenFacts -Imprint $imprint5 -Serial $v.Serial -Nonce $nonce -SignedAttrs $v.SignedAttrs -Notes @($assembledNote,
            'signature value: the last octet of the valid signature removed (255 octets)',
            'SignerInfo.digestAlgorithm: the unknown OID 2.999.20.1.2.3.4.5.6 without parameters (SignedData.digestAlgorithms keeps SHA-256)')) `
        -Rules 'K3 (RSA signature length without the signer digest), X2' -Vectors $v.Vectors
}
Write-TspVector 'err-signature-length-unknown-signer-digest' -Case 'err-signature-length-unknown-signer-digest' -Rule 'K3, P1, X2' `
    -Expect 'TsaSignatureInvalid' -Reasons 'Unsupported oid=2.999.20.1.2.3.4.5.6' `
    -Comment 'Signer digest unknown (P1), signature of 255 octets for a 2048-bit key; the SHA-256 certHash binds x0.',
        'The length check needs no signer digest, so the signature is invalid.' `
    -Record (New-TspRecord -Token 'token-signature-truncated-unknown-signer-digest.der') `
    -TrEsor @("${TR_DIGEST_NOT_LISTED}2.999.20.1.2.3.4.5.6")
Write-TspVector 'ind-signature-length-unknown-signer-digest-unsupported-ess' -Case 'ind-signature-length-unknown-signer-digest-unsupported-ess' `
    -Rule 'K3, P1, X2' -Expect 'Indeterminate' `
    -Reasons 'Unsupported oid=2.999.20.1.2.3.4.5.6; Unsupported oid=2.999.20.2; X0NotBound TsaSignatureInvalid' `
    -Comment 'As err-signature-length-unknown-signer-digest, but the ESSCertIDv2 uses the unknown hash OID 2.999.20.2:',
        'x0 is selected by issuerSerial only, so the wrong length is not invalid (X2).' `
    -Record (New-TspRecord -Token 'token-signature-truncated-unknown-signer-digest-ess-unsupported-hash.der') `
    -TrEsor @("${TR_DIGEST_NOT_LISTED}2.999.20.1.2.3.4.5.6")

# L5: signingCertificate (v1) and signingCertificateV2 contradict each other. Both name the
# issuer and serial number of cert-tsa.der (1003); the certHash of one is that of cert-tsa.der,
# the certHash of the other that of the decoy cert-tsa-duplicate-serial.der. Every identifier
# must select x0 (K3), so no candidate is selected: neither cert-tsa.der in the token nor the
# decoy among the extra certificates. Added last, so that no earlier token serial number shifts.
$essV1Decoy = 'signingCertificate (ESSCertID: certHash SHA-1 of cert-tsa-duplicate-serial.der, issuerSerial)'
$essV2Decoy = 'signingCertificateV2 (certHash SHA-256 of cert-tsa-duplicate-serial.der, issuerSerial)'
foreach ($v in @(
        @{ Name = 'v1-matches'; Matching = 'signingCertificate (v1)'; Other = 'signingCertificateV2'
            TokenArgs = @{ EssV1 = $true; EssV2Hex = (Get-SigningCertificateV2 $tsaDuplicateCert) }
            SignedAttrs = "contentType, messageDigest, $essV2Decoy, $essV1" },
        @{ Name = 'v2-matches'; Matching = 'signingCertificateV2'; Other = 'signingCertificate (v1)'
            TokenArgs = @{ EssV1 = $true; EssV1Hex = (Get-SigningCertificateV1 $tsaDuplicateCert) }
            SignedAttrs = "contentType, messageDigest, $essV2, $essV1Decoy" })) {
    $token = "token-ess-contradiction-$($v.Name).der"
    $vectors = "ind-ess-contradiction-$($v.Name), ind-ess-contradiction-$($v.Name)-decoy-extra"
    Write-VariantToken $token -TokenArgs $v.TokenArgs -FactArgs @{ SignedAttrs = $v.SignedAttrs } `
        -Rules 'K3, L5 (signingCertificate and signingCertificateV2 contradict each other)' -Vectors $vectors
    $comment = "$($v.Matching) names cert-tsa.der, $($v.Other) the decoy cert-tsa-duplicate-serial.der (same issuer and serial number)."
    Write-TspVector "ind-ess-contradiction-$($v.Name)" -Case 'ind-ess-contradiction' -Rule 'K3, L5' -Expect 'Indeterminate' `
        -Reasons 'TsaCertificateNotMatched' -Revocation 'none' -TrEsor @($TR_ESS_V1) `
        -Comment $comment, 'Every identifier must select x0: cert-tsa.der is not selected, and no other candidate is named (L5).' `
        -Record (New-TspRecord -Token $token)
    Write-TspVector "ind-ess-contradiction-$($v.Name)-decoy-extra" -Case 'ind-ess-contradiction' -Rule 'K3, L5' -Expect 'Indeterminate' `
        -Reasons 'TsaCertificateNotMatched' -Revocation 'none' -TrEsor @($TR_ESS_V1) `
        -Comment $comment, 'The decoy is passed as extra certificate: each candidate is selected by one identifier only, so none is x0 (L5).' `
        -Record (New-TspRecord -Token $token) -Extra @('cert-tsa-duplicate-serial.der')
}

# ---------------------------------------------------------------------------
# Certificate names for display. Names are built as DER from TLVs, with a chosen string type
# per attribute and a controlled order of the RDNs and of the attributes of a multi-valued RDN
# (in DER order, as X.690 requires for SET OF). Every expected display string below is written
# by hand, never taken from a tool or from the verifier. Added last, so that no earlier
# artefact, serial number or token serial number shifts.
# ---------------------------------------------------------------------------
$OID_CN = '0603550403'                      # 2.5.4.3 commonName
$OID_L = '0603550407'                       # 2.5.4.7 localityName
$OID_O = '060355040a'                       # 2.5.4.10 organizationName
$OID_C = '0603550406'                       # 2.5.4.6 countryName
$OID_UID = '060a0992268993f22c640101'       # 0.9.2342.19200300.100.1.1 userId
$OID_ORGANIZATION_IDENTIFIER = '0603550461' # 2.5.4.97
$OID_DN_SERIAL_NUMBER = '0603550405'        # 2.5.4.5 serialNumber (a DN attribute)
$OID_EMAIL_ADDRESS = '06092a864886f70d010901' # 1.2.840.113549.1.9.1
$OID_UNKNOWN_ATTRIBUTE = '060488372801'     # 2.999.40.1
$OID_UNKNOWN_ATTRIBUTE_11 = '06048837280b'  # 2.999.40.11

# A string value: 0c UTF8String, 13 PrintableString and 16 IA5String as UTF-8 octets,
# 1e BMPString as UTF-16 big-endian (BMP characters only), 1c UniversalString as UTF-32 big-endian.
function New-StringTlv([string]$Tag, [string]$Text) {
    $bytes = switch ($Tag) {
        '1e' { [Text.Encoding]::BigEndianUnicode.GetBytes($Text) }
        '1c' { [Text.UTF32Encoding]::new($true, $false).GetBytes($Text) }
        default { [Text.Encoding]::UTF8.GetBytes($Text) }
    }
    New-Tlv $Tag ([Convert]::ToHexString($bytes).ToLowerInvariant())
}
function New-Atv([string]$OidHex, [string]$ValueTlv) { New-Tlv '30' $OidHex, $ValueTlv }
# One RDN; its attributes are sorted into DER order.
function New-Rdn([string[]]$Atvs) { New-SortedSet '31' $Atvs }
# A Name from its RDNs in encoded order (the display order is the reverse).
function New-DerName([string[]]$Rdns) { New-Tlv '30' ([string[]]@($Rdns)) }
function New-Cn([string]$Tag, [string]$Text) { New-Rdn (New-Atv $OID_CN (New-StringTlv $Tag $Text)) }

# The elements of a certificate's tbsCertificate (RFC 5280, Section 4.1): version, serialNumber,
# signature, issuer, validity, subject, subjectPublicKeyInfo, extensions.
function Split-Tbs([byte[]]$Der) {
    $tbs = [System.Formats.Asn1.AsnReader]::new($Der, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence().ReadSequence()
    $parts = [System.Collections.Generic.List[string]]::new()
    while ($tbs.HasData) { $parts.Add([Convert]::ToHexString($tbs.ReadEncodedValue().ToArray()).ToLowerInvariant()) }
    , $parts.ToArray()
}

# A certificate with the tbsCertificate of Template, where given with another serial number,
# issuer or subject (DER hex), signed again with IssuerKey (sha256WithRSAEncryption).
function New-NamedCertificate {
    param($Template = $tsaCert, $IssuerKey = $caKey, [string]$SerialHex, [string]$IssuerHex, [string]$SubjectHex)
    $parts = Split-Tbs $Template.RawData
    if ($SerialHex) { $parts[1] = New-Tlv '02' $SerialHex }
    if ($IssuerHex) { $parts[3] = $IssuerHex }
    if ($PSBoundParameters.ContainsKey('SubjectHex')) { $parts[5] = $SubjectHex }
    $tbs = New-Tlv '30' $parts
    $signature = $IssuerKey.SignData([Convert]::FromHexString($tbs), $HASH_SHA256, $PKCS1)
    [Convert]::FromHexString((New-Tlv '30' $tbs, $parts[2], (New-Tlv '03' ('00' + [Convert]::ToHexString($signature).ToLowerInvariant()))))
}
function Import-Certificate([byte[]]$Der) { [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate($Der) }

$nameDir = Join-Path $tspDir 'names'
$null = New-Item -ItemType Directory -Force $nameDir
# Expected display names of one certificate artefact. Subject, Issuer and Serial are written
# quoted; the test removes exactly one pair of quotes. -Unavailable: the certificate does not
# decode completely, so no name is shown. -Limit: display_limited(Limit) of the subject gives
# SubjectLimited; SubjectChars is the number of characters of the whole subject.
function Write-NameVector {
    param([string]$Name, [string[]]$Comment, [string]$Certificate, [string]$Subject, [string]$Issuer,
        [string]$Serial, [switch]$Unavailable, [int]$Limit, [string]$SubjectLimited, [int]$SubjectChars)
    $null = Get-ArtefactHex $Certificate
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $Comment) { $lines.Add("# $c") }
    $lines.Add("certificate: $Certificate")
    if ($Unavailable) {
        $lines.Add('names: unavailable')
    } else {
        $lines.Add("subject: `"$Subject`"")
        $lines.Add("issuer: `"$Issuer`"")
        $lines.Add("serial: `"$Serial`"")
    }
    if ($Limit) {
        $lines.Add("limit: $Limit")
        $lines.Add("subject_limited: `"$SubjectLimited`"")
        $lines.Add("subject_truncated: $(if ($SubjectChars -gt $Limit) { 'true' } else { 'false' })")
        $lines.Add("subject_chars: $SubjectChars")
    }
    [IO.File]::WriteAllText((Join-Path $nameDir "$Name.txt"), (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
    "tsp/names/$Name.txt"
}

$CA_SUBJECT_HEX = [Convert]::ToHexString($caCert.SubjectName.RawData).ToLowerInvariant()
$TSA_SUBJECT_HEX = [Convert]::ToHexString($tsaCert.SubjectName.RawData).ToLowerInvariant()
$PKI_O = New-Rdn (New-Atv $OID_O (New-StringTlv '13' 'pqc-ers Test PKI'))
if ((New-DerName $PKI_O, (New-Cn '13' 'pqc-ers Test TSA CA')) -ne $CA_SUBJECT_HEX) { throw 'Unexpected encoding of the TSA CA name' }
if ((New-DerName $PKI_O, (New-Cn '13' 'pqc-ers Test TSA')) -ne $TSA_SUBJECT_HEX) { throw 'Unexpected encoding of the TSA name' }
# Display names of the test PKI (written by hand).
$SHOWN_CA = 'CN=pqc-ers Test TSA CA,O=pqc-ers Test PKI'
$SHOWN_TSA = 'CN=pqc-ers Test TSA,O=pqc-ers Test PKI'
$nameCertFacts = 'x0 variant for display only: the tbsCertificate of cert-tsa.der with the subject below, signed by the key of cert-tsa-ca.der'

# Display-only certificates: name artefact, serial number, subject (or another issuer).
function Write-NameCertificate([string]$File, [string]$SerialHex, [string]$SubjectHex, [string]$IssuerHex, [string]$Fact) {
    $certArgs = @{ SerialHex = $SerialHex; SubjectHex = $SubjectHex }
    if ($IssuerHex) { $certArgs.IssuerHex = $IssuerHex }
    $bytes = New-NamedCertificate @certArgs
    Write-Artefact $File $bytes -Facts @('kind: certificate', "note: $nameCertFacts", "serialNumber: $SerialHex", $Fact) `
        -Rules 'display of certificate names (section 10)' -Vectors "tsp/names/$($File -replace '\.der$', '.txt')"
}

# N1: PrintableString, RDNs encoded C, O, CN.
Write-NameCertificate 'cert-name-printable.der' '4001' (New-DerName (New-Rdn (New-Atv $OID_C (New-StringTlv '13' 'PL'))),
    (New-Rdn (New-Atv $OID_O (New-StringTlv '13' 'b'))), (New-Cn '13' 'a')) -Fact 'subject: C=PL, O=b, CN=a (encoded order, PrintableString)'
Write-NameVector 'printable' -Certificate 'cert-name-printable.der' -Comment 'N1: PrintableString; the RDNs are shown in reverse order.' `
    -Subject 'CN=a,O=b,C=PL' -Issuer $SHOWN_CA -Serial '4001'

# N2: RFC 4514, Section 2.4 escapes (UTF8String), one RDN per value.
Write-NameCertificate 'cert-name-special-characters.der' '4002' (New-DerName (New-Cn '0c' 'a"b+c,d;e<f>g\h'),
    (New-Cn '0c' ' lead'), (New-Cn '0c' '  two'), (New-Cn '0c' 'trail '), (New-Cn '0c' 'trail  '), (New-Cn '0c' ' '),
    (New-Cn '0c' '#start'), (New-Cn '0c' 'in#side'), (New-Cn '0c' 'a=b'), (New-Cn '0c' 'back\41')) `
    -Fact 'subject: ten CN (UTF8String) with special characters, leading and trailing spaces, "#", "=" and a backslash'
Write-NameVector 'special-characters' -Certificate 'cert-name-special-characters.der' `
    -Comment 'N2: " + , ; < > \ escaped everywhere, "#" and space at the start, space at the end; "=" and an inner "#" not.',
        'The value back\41 has a real backslash, shown as \\41.' `
    -Subject 'CN=back\\41,CN=a=b,CN=in#side,CN=\#start,CN=\ ,CN=trail \ ,CN=trail\ ,CN=\  two,CN=\ lead,CN=a\"b\+c\,d\;e\<f\>g\\h' `
    -Issuer $SHOWN_CA -Serial '4002'

# N3: multi-valued RDNs in DER order (shorter encoding first).
Write-NameCertificate 'cert-name-multi-valued.der' '4003' (New-DerName (New-Rdn (New-Atv $OID_CN (New-StringTlv '0c' 'a')),
        (New-Atv $OID_UID (New-StringTlv '0c' 'b')))) `
    -IssuerHex (New-DerName (New-Rdn (New-Atv $OID_CN (New-StringTlv '0c' 'aaaaaaaaaa')), (New-Atv $OID_UID (New-StringTlv '0c' 'b')))) `
    -Fact 'subject: one RDN CN=a + UID=b; issuer: one RDN UID=b + CN=aaaaaaaaaa (UTF8String, DER order)'
Write-NameVector 'multi-valued' -Certificate 'cert-name-multi-valued.der' `
    -Comment 'N3: the attributes of one RDN are joined with "+" in DER order: CN first in the subject, UID first in the issuer.' `
    -Subject 'CN=a+UID=b' -Issuer 'UID=b+CN=aaaaaaaaaa' -Serial '4003'

# N4: attributes without a short name, and an unknown string type under CN.
Write-NameCertificate 'cert-name-oid-attributes.der' '4004' (New-DerName (New-Rdn (New-Atv $OID_ORGANIZATION_IDENTIFIER (New-StringTlv '0c' 'VATDE-12345678'))),
    (New-Rdn (New-Atv $OID_DN_SERIAL_NUMBER (New-StringTlv '13' '42'))), (New-Rdn (New-Atv $OID_EMAIL_ADDRESS (New-StringTlv '16' 'a@b.example'))),
    (New-Rdn (New-Atv $OID_UNKNOWN_ATTRIBUTE (New-StringTlv '0c' 'x'))), (New-Rdn (New-Atv $OID_CN '04020102'))) `
    -Fact 'subject: organizationIdentifier (UTF8String), serialNumber (PrintableString), emailAddress (IA5String), 2.999.40.1 (UTF8String), CN as OCTET STRING'
Write-NameVector 'oid-attributes' -Certificate 'cert-name-oid-attributes.der' `
    -Comment 'N4: every attribute without a short name is its dotted OID with # and the hex of the whole value, even a valid string.',
        'A CN of an unknown type is # and the hex of the whole value.' `
    -Subject 'CN=#04020102,2.999.40.1=#0c0178,1.2.840.113549.1.9.1=#160b6140622e6578616d706c65,2.5.4.5=#13023432,2.5.4.97=#0c0e56415444452d3132333435363738' `
    -Issuer $SHOWN_CA -Serial '4004'

# N5: BMPString, UniversalString and TeletexString, and invalid BMP/UniversalString values.
$grinning = [char]::ConvertFromUtf32(0x1F600)
Write-NameCertificate 'cert-name-bmp-universal-teletex.der' '4005' (New-DerName (New-Rdn (New-Atv $OID_O (New-Tlv '14' '616263'))),
    (New-Cn '1c' "$([char]0x141)$grinning"), (New-Rdn (New-Atv $OID_L (New-StringTlv '1e' "Z$([char]0xfc)rich")))) `
    -Fact 'subject: O TeletexString "abc", CN UniversalString U+0141 U+1F600, L BMPString "Zuerich" (u with diaeresis)'
Write-NameVector 'bmp-universal-teletex' -Certificate 'cert-name-bmp-universal-teletex.der' `
    -Comment 'N5: BMPString and UniversalString are decoded; U+0141 is plain, U+1F600 escaped per UTF-8 octet.',
        'A TeletexString is # and the hex of the whole value.' `
    -Subject "L=Z$([char]0xfc)rich,CN=$([char]0x141)\F0\9F\98\80,O=#1403616263" -Issuer $SHOWN_CA -Serial '4005'
foreach ($v in @(
        @{ Name = 'bmp-odd-length'; Serial = '4006'; Value = '1e03005a00'; Fact = 'BMPString of three octets' },
        @{ Name = 'bmp-surrogate'; Serial = '4007'; Value = '1e04d83dde00'; Fact = 'BMPString with the surrogates D83D DE00' },
        @{ Name = 'universal-length'; Serial = '4008'; Value = '1c060000005a0000'; Fact = 'UniversalString of six octets' },
        @{ Name = 'universal-surrogate'; Serial = '4009'; Value = '1c040000d800'; Fact = 'UniversalString with the surrogate D800' },
        @{ Name = 'universal-above-max'; Serial = '400a'; Value = '1c0400110000'; Fact = 'UniversalString with the value 110000 (above U+10FFFF)' })) {
    Write-NameCertificate "cert-name-$($v.Name).der" $v.Serial (New-DerName (New-Rdn (New-Atv $OID_CN $v.Value))) -Fact "subject: CN $($v.Fact)"
    Write-NameVector $v.Name -Certificate "cert-name-$($v.Name).der" -Unavailable `
        -Comment "N5: CN is a $($v.Fact): the certificate does not decode, no name is shown."
}

# N6: control, format and non-Latin characters, and the bounds of the plain ranges.
$c0 = "a$([char]0x1b)b$([char]0x00)c$([char]0x0d)d$([char]0x0a)e$([char]0x09)f$([char]0x7f)g"
$other = "h$([char]0x85)i$([char]0x202e)j$([char]0x2028)k$([char]0x430)l$([char]0x301)m"
$bounds = -join @(0xbf, 0xc0, 0xd6, 0xd7, 0xd8, 0xf6, 0xf7, 0xf8, 0xff, 0x100, 0x131, 0x17f, 0x180 | ForEach-Object { [char]$_ })
$n6Rdns = @((New-Cn '0c' $bounds), (New-Cn '0c' $other), (New-Cn '0c' $c0))
$n6Name = New-DerName $n6Rdns
$SHOWN_N6 = 'CN=a\1Bb\00c\0Dd\0Ae\09f\7Fg,CN=h\C2\85i\E2\80\AEj\E2\80\A8k\D0\B0l\CC\81m,' +
    "CN=\C2\BF$([char]0xc0)$([char]0xd6)\C3\97$([char]0xd8)$([char]0xf6)\C3\B7$([char]0xf8)$([char]0xff)$([char]0x100)$([char]0x131)$([char]0x17f)\C6\80"
Write-NameCertificate 'cert-name-control-characters.der' '400b' $n6Name `
    -Fact 'subject: three CN (UTF8String): ESC NUL CR LF TAB DEL; U+0085 U+202E U+2028 U+0430 U+0301; U+00BF U+00C0 U+00D6 U+00D7 U+00D8 U+00F6 U+00F7 U+00F8 U+00FF U+0100 U+0131 U+017F U+0180'
Write-NameVector 'control-characters' -Certificate 'cert-name-control-characters.der' `
    -Comment 'N6: every character outside U+0020-U+007E, U+00C0-U+00D6, U+00D8-U+00F6, U+00F8-U+017F is \XX per UTF-8 octet.' `
    -Subject $SHOWN_N6 -Issuer $SHOWN_CA -Serial '400b'

# N7: the empty name, lengths around the limit of 256 characters and cuts between units.
Write-NameCertificate 'cert-name-empty.der' '400c' '3000' -Fact 'subject: empty SEQUENCE'
Write-NameVector 'empty' -Certificate 'cert-name-empty.der' -Comment 'N7: an empty subject is the empty string.' `
    -Subject '' -Issuer $SHOWN_CA -Serial '400c'
$a = { param($n) 'a' * $n }
foreach ($v in @(
        @{ Name = 'length-255'; Serial = '400d'; Value = (& $a 252); Subject = 'CN=' + (& $a 252); Limited = 'CN=' + (& $a 252); Chars = 255 },
        @{ Name = 'length-256'; Serial = '400e'; Value = (& $a 253); Subject = 'CN=' + (& $a 253); Limited = 'CN=' + (& $a 253); Chars = 256 },
        @{ Name = 'length-257'; Serial = '400f'; Value = (& $a 254); Subject = 'CN=' + (& $a 254); Limited = 'CN=' + (& $a 253); Chars = 257 },
        @{ Name = 'cut-escape'; Serial = '4010'; Value = (& $a 252) + ',b'; Subject = 'CN=' + (& $a 252) + '\,b'; Limited = 'CN=' + (& $a 252); Chars = 258 },
        @{ Name = 'cut-multibyte'; Serial = '4011'; Value = (& $a 250) + "$([char]0x430)b"; Subject = 'CN=' + (& $a 250) + '\D0\B0b'
            Limited = 'CN=' + (& $a 250); Chars = 260 },
        @{ Name = 'cut-backslash'; Serial = '401a'; Value = (& $a 252) + '\41'; Subject = 'CN=' + (& $a 252) + '\\41'
            Limited = 'CN=' + (& $a 252); Chars = 259 },
        @{ Name = 'cut-space'; Serial = '401b'; Value = (& $a 252) + ' '; Subject = 'CN=' + (& $a 252) + '\ '
            Limited = 'CN=' + (& $a 252); Chars = 257 })) {
    Write-NameCertificate "cert-name-$($v.Name).der" $v.Serial (New-DerName (New-Cn '0c' $v.Value)) -Fact "subject: one CN (UTF8String) of $($v.Value.Length) characters"
    Write-NameVector $v.Name -Certificate "cert-name-$($v.Name).der" -Comment 'N7: display_limited(256) cuts only between atomic units.' `
        -Subject $v.Subject -Issuer $SHOWN_CA -Serial $v.Serial -Limit 256 -SubjectLimited $v.Limited -SubjectChars $v.Chars
}
$longValue = '048196' + ('ab' * 150)
Write-NameCertificate 'cert-name-cut-hex.der' '4012' (New-DerName (New-Rdn (New-Atv $OID_UNKNOWN_ATTRIBUTE_11 $longValue))) `
    -Fact 'subject: 2.999.40.11 with an OCTET STRING of 150 octets ab'
Write-NameVector 'cut-hex' -Certificate 'cert-name-cut-hex.der' `
    -Comment 'N7: each octet of a #hex value is one unit (the # belongs to the first): the cut falls between two octets.' `
    -Subject ('2.999.40.11=#048196' + ('ab' * 150)) -Issuer $SHOWN_CA -Serial '4012' `
    -Limit 256 -SubjectLimited ('2.999.40.11=#048196' + ('ab' * 118)) -SubjectChars 319

# N9c: an error only in the second RDN or the second attribute of a SET, and data after the certificate.
$badUtf8 = '0c02c328'
Write-NameCertificate 'cert-name-second-rdn-invalid.der' '4013' (New-DerName (New-Cn '13' 'a'), (New-Rdn (New-Atv $OID_O $badUtf8))) `
    -Fact 'subject: CN=a, then O as a UTF8String with the invalid octets c3 28'
Write-NameVector 'second-rdn-invalid' -Certificate 'cert-name-second-rdn-invalid.der' -Unavailable `
    -Comment 'N9c: only the second RDN is invalid (UTF-8): no partial name is shown.'
Write-NameCertificate 'cert-name-second-attribute-invalid.der' '4014' (New-DerName (New-Rdn (New-Atv $OID_CN (New-StringTlv '0c' 'a')), (New-Atv $OID_O $badUtf8))) `
    -Fact 'subject: one RDN CN=a + O, O a UTF8String with the invalid octets c3 28 (second in DER order)'
Write-NameVector 'second-attribute-invalid' -Certificate 'cert-name-second-attribute-invalid.der' -Unavailable `
    -Comment 'N9c: only the second attribute of a multi-valued RDN is invalid (UTF-8): no partial name is shown.'
Write-Artefact 'cert-name-trailing-data.der' ([byte[]]($artefacts['cert-name-printable.der'] + [byte[]](0))) `
    -Facts @('kind: cert-name-printable.der followed by one octet 00') -Rules 'display of certificate names (section 10)' `
    -Vectors 'tsp/names/trailing-data.txt'
Write-NameVector 'trailing-data' -Certificate 'cert-name-trailing-data.der' -Unavailable `
    -Comment 'N9c: data after the certificate: it does not decode, no name is shown.'

# Invalid alphabets: PrintableString with "@", IA5String with an octet above 7F.
foreach ($v in @(
        @{ Name = 'printable-alphabet'; Serial = '4016'; Value = '130140'; Fact = 'PrintableString "@" (not in its alphabet)' },
        @{ Name = 'ia5-alphabet'; Serial = '4017'; Value = '160180'; Fact = 'IA5String with the octet 80 (not in its alphabet)' })) {
    Write-NameCertificate "cert-name-$($v.Name).der" $v.Serial (New-DerName (New-Rdn (New-Atv $OID_CN $v.Value))) -Fact "subject: CN $($v.Fact)"
    Write-NameVector $v.Name -Certificate "cert-name-$($v.Name).der" -Unavailable `
        -Comment "CN is a $($v.Fact): the certificate does not decode, no name is shown."
}

# Short names ST, STREET, DC (IA5String) and OU.
$OID_ST = '0603550408'                      # 2.5.4.8 stateOrProvinceName
$OID_STREET = '0603550409'                  # 2.5.4.9 streetAddress
$OID_OU = '060355040b'                      # 2.5.4.11 organizationalUnitName
$OID_DC = '060a0992268993f22c640119'        # 0.9.2342.19200300.100.1.25 domainComponent
Write-NameCertificate 'cert-name-short-names.der' '4018' (New-DerName (New-Rdn (New-Atv $OID_DC (New-StringTlv '16' 'org'))),
    (New-Rdn (New-Atv $OID_DC (New-StringTlv '16' 'example'))), (New-Rdn (New-Atv $OID_ST (New-StringTlv '0c' 'Bayern'))),
    (New-Rdn (New-Atv $OID_STREET (New-StringTlv '0c' 'Hauptstr. 1'))), (New-Rdn (New-Atv $OID_OU (New-StringTlv '13' 'Unit'))),
    (New-Cn '13' 'n')) -Fact 'subject (encoded order): DC=org, DC=example (IA5String), ST=Bayern, STREET=Hauptstr. 1 (UTF8String), OU=Unit, CN=n (PrintableString)'
Write-NameVector 'short-names' -Certificate 'cert-name-short-names.der' -Comment 'The short names ST, STREET, DC (IA5String) and OU.' `
    -Subject 'CN=n,OU=Unit,STREET=Hauptstr. 1,ST=Bayern,DC=example,DC=org' -Issuer $SHOWN_CA -Serial '4018'

# An error only in the issuer; the subject is valid.
Write-NameCertificate 'cert-name-issuer-invalid.der' '4019' $TSA_SUBJECT_HEX -IssuerHex (New-DerName (New-Rdn (New-Atv $OID_CN $badUtf8))) `
    -Fact 'subject as cert-tsa.der; issuer: CN as a UTF8String with the invalid octets c3 28'
Write-NameVector 'issuer-invalid' -Certificate 'cert-name-issuer-invalid.der' -Unavailable `
    -Comment 'Only the issuer is invalid (UTF-8), the subject is valid: no name is shown, not even the subject.'

# N10: serialNumber as the hex of its content octets as encoded.
foreach ($v in @(
        @{ Name = 'serial-0080'; Serial = '0080'; Fact = '00 80 (128)' },
        @{ Name = 'serial-zero'; Serial = '00'; Fact = '00 (zero)' },
        @{ Name = 'serial-negative'; Serial = 'ff7f'; Fact = 'ff 7f (negative, -129)' },
        @{ Name = 'serial-20-octets'; Serial = '7f0102030405060708090a0b0c0d0e0f10111213'; Fact = '20 octets' })) {
    Write-NameCertificate "cert-name-$($v.Name).der" $v.Serial $TSA_SUBJECT_HEX -Fact "serialNumber content octets: $($v.Fact); subject as cert-tsa.der"
    Write-NameVector $v.Name -Certificate "cert-name-$($v.Name).der" `
        -Comment "N10: serial number $($v.Fact), shown as its content octets in lowercase hex, a leading 00 included." `
        -Subject $SHOWN_TSA -Issuer $SHOWN_CA -Serial $v.Serial
}

# Names of the test PKI.
Write-NameVector 'cert-tsa' -Certificate 'cert-tsa.der' -Comment 'The x0 of the test PKI (PrintableString, encoded O, then CN).' `
    -Subject $SHOWN_TSA -Issuer $SHOWN_CA -Serial '1003'

# N8: the issuer of x0 has the CN of the TSA CA as BMPString, the subject of the TSA CA as
# UTF8String: the same display, but no match. This pins the behaviour of Bouncy Castle's
# names_match, which compares only PrintableString, UTF8String and IA5String values as text
# (across these three types) and any other value by its encoding; support for BMPString in the
# comparison is optional in RFC 5280, Section 7.1. The positive control has the issuer as
# UTF8String. Each control below is identical to its case except for the intended change and its
# necessary cryptographic consequences (signatures, hashes): the same certificate serial number,
# TSTInfo serial number and nonce (-SameSerial).
$NAME_CA_UTF8 = New-DerName $PKI_O, (New-Cn '0c' 'pqc-ers Test TSA CA')
$NAME_CA_BMP = New-DerName $PKI_O, (New-Cn '1e' 'pqc-ers Test TSA CA')
$NAME_CA_CASE = New-DerName $PKI_O, (New-Cn '13' 'PQC-ERS Test TSA CA')
$NAME_TSA_UTF8 = New-DerName $PKI_O, (New-Cn '0c' 'pqc-ers Test TSA')
$caUtf8Bytes = New-NamedCertificate -Template $caCert -IssuerKey $rootKey -SerialHex '1040' -SubjectHex $NAME_CA_UTF8
$caUtf8Cert = Import-Certificate $caUtf8Bytes
Write-Artefact 'cert-tsa-ca-utf8.der' $caUtf8Bytes -Facts @('kind: certificate, x1 variant issued by cert-root-ca.der',
    'note: the tbsCertificate of cert-tsa-ca.der with serial number 1040 and the subject below, signed again by the root key',
    'subject: O=pqc-ers Test PKI (PrintableString), CN=pqc-ers Test TSA CA (UTF8String) (encoded order)') `
    -Rules 'Z1 (name chaining)' -Vectors 'ind-name-issuer-bmp, ok-name-issuer-utf8'
$x0Variants = @{}
foreach ($v in @(
        @{ File = 'cert-tsa-issuer-bmp.der'; Serial = '1041'; Issuer = $NAME_CA_BMP; Fact = 'issuer: O=pqc-ers Test PKI (PrintableString), CN=pqc-ers Test TSA CA (BMPString)'; Vectors = 'ind-name-issuer-bmp' },
        @{ File = 'cert-tsa-issuer-utf8.der'; Serial = '1041'; Issuer = $NAME_CA_UTF8; Fact = 'issuer: O=pqc-ers Test PKI (PrintableString), CN=pqc-ers Test TSA CA (UTF8String)'; Vectors = 'ok-name-issuer-utf8' },
        @{ File = 'cert-tsa-issuer-case.der'; Serial = '1043'; Issuer = $NAME_CA_CASE; Fact = 'issuer: O=pqc-ers Test PKI, CN=PQC-ERS Test TSA CA (PrintableString, other case)'; Vectors = 'ok-name-issuer-case' },
        @{ File = 'cert-tsa-display.der'; Serial = '1044'; Subject = (New-DerName (@((New-Rdn (New-Atv $OID_O (New-StringTlv '0c' ('x' * 200))))) + $n6Rdns))
            Fact = 'subject (encoded order): O of 200 characters x (UTF8String), then the three CN of cert-name-control-characters.der'; Vectors = 'ok-name-x0-display' })) {
    $certArgs = @{ SerialHex = $v.Serial }
    if ($v.ContainsKey('Issuer')) { $certArgs.IssuerHex = $v.Issuer }
    if ($v.ContainsKey('Subject')) { $certArgs.SubjectHex = $v.Subject }
    $bytes = New-NamedCertificate @certArgs
    $x0Variants[$v.File] = Import-Certificate $bytes
    Write-Artefact $v.File $bytes -Facts @('kind: certificate, x0 variant',
        "note: the tbsCertificate of cert-tsa.der with serial number $($v.Serial) and the name below, signed again by the key of cert-tsa-ca.der",
        $v.Fact) -Rules 'Z1 (name chaining), section 10' -Vectors $v.Vectors
}

# N8/N8b: the display of these names (written by hand). The BMPString issuer of
# cert-tsa-issuer-bmp.der is shown like the UTF8String subject of cert-tsa-ca-utf8.der; the issuer
# of cert-tsa-issuer-case.der is shown differently from the subject of cert-tsa-ca.der.
$SHOWN_ROOT = 'CN=pqc-ers Test Root CA,O=pqc-ers Test PKI'
Write-NameVector 'cert-tsa-ca' -Certificate 'cert-tsa-ca.der' -Comment 'The TSA CA of the test PKI.' `
    -Subject $SHOWN_CA -Issuer $SHOWN_ROOT -Serial '1002'
Write-NameVector 'tsa-ca-utf8' -Certificate 'cert-tsa-ca-utf8.der' -Comment 'N8: the subject CN is a UTF8String.' `
    -Subject $SHOWN_CA -Issuer $SHOWN_ROOT -Serial '1040'
Write-NameVector 'tsa-issuer-bmp' -Certificate 'cert-tsa-issuer-bmp.der' -Comment 'N8: the issuer CN is a BMPString, shown as the subject of cert-tsa-ca-utf8.der.' `
    -Subject $SHOWN_TSA -Issuer $SHOWN_CA -Serial '1041'
Write-NameVector 'tsa-issuer-case' -Certificate 'cert-tsa-issuer-case.der' -Comment 'N8b: the issuer differs from the subject of cert-tsa-ca.der in ASCII case.' `
    -Subject $SHOWN_TSA -Issuer 'CN=PQC-ERS Test TSA CA,O=pqc-ers Test PKI' -Serial '1043'
Write-NameVector 'tsa-display' -Certificate 'cert-tsa-display.der' -Comment 'The x0 of ok-name-x0-display: escapes, and a subject of 314 characters.' `
    -Subject ($SHOWN_N6 + ',O=' + ('x' * 200)) -Issuer $SHOWN_CA -Serial '1044' `
    -Limit 256 -SubjectLimited ($SHOWN_N6 + ',O=' + ('x' * 142)) -SubjectChars 314

# CRLs of the TSA CA, current at T_ref, without entries. crl-ca-utf8-current.der is issued by
# cert-tsa-ca-utf8.der; the others by cert-tsa-ca.der with the issuer name given.
$nameCrlFacts = 'thisUpdate: 2027-01-10T00:00:00Z, nextUpdate: 2027-01-20T00:00:00Z; revokedCertificates: none'
foreach ($c in @(
        @{ Name = 'crl-ca-utf8-current.der'; Number = 80; Cert = $caUtf8Cert; Issuer = ''
            Fact = 'issuer: subject of cert-tsa-ca-utf8.der (CN UTF8String)'; Vectors = 'ok-name-issuer-utf8, ind-name-issuer-bmp' },
        @{ Name = 'crl-ca-issuer-case.der'; Number = 81; Cert = $caCert; Issuer = $NAME_CA_CASE
            Fact = 'issuer: the issuer of cert-tsa-issuer-case.der, copied (CN=PQC-ERS Test TSA CA, PrintableString)'; Vectors = 'ok-name-issuer-case' },
        @{ Name = 'crl-ca-issuer-utf8.der'; Number = 82; Cert = $caCert; Issuer = $NAME_CA_UTF8
            Fact = 'issuer: CN=pqc-ers Test TSA CA as UTF8String (cert-tsa-ca.der has PrintableString)'; Vectors = 'ind-name-crl-issuer-utf8' },
        @{ Name = 'crl-ca-issuer-exact.der'; Number = 82; Cert = $caCert; Issuer = $CA_SUBJECT_HEX
            Fact = 'issuer: the subject of cert-tsa-ca.der, exactly'; Vectors = 'ok-name-crl-issuer-exact' })) {
    $crlArgs = $crlCurrent.Clone()
    $crlArgs.IssuerCert = $c.Cert
    if ($c.Issuer) { $crlArgs.IssuerHex = $c.Issuer }
    Write-Artefact $c.Name (New-RawCrl -Number $c.Number @crlArgs) `
        -Facts @('kind: CRL v2, signed by the key of cert-tsa-ca.der', "crlNumber: $($c.Number)", $c.Fact, $nameCrlFacts, "note: $rawCrlFacts") `
        -Rules 'W1 (the CRL issuer is compared with the issuer of the certificate as DER)' -Vectors $c.Vectors
}

# Tokens over document 4: x0 variants, a TSTInfo.tsa name, and signing-certificate identifiers
# whose issuer is encoded differently. Each negative case has a positive control that differs
# only in that encoding.
Write-VariantToken 'token-tsa-issuer-bmp.der' -TokenArgs @{ SignerCert = $x0Variants['cert-tsa-issuer-bmp.der']; ExtraCerts = @($caUtf8Cert) } `
    -FactArgs @{ SignerFile = 'cert-tsa-issuer-bmp.der'; Certificates = 'cert-tsa-issuer-bmp.der, cert-tsa-ca-utf8.der' } `
    -Rules 'Z1 (no path: the names differ in their string type)' -Vectors 'ind-name-issuer-bmp'
Write-VariantToken 'token-tsa-issuer-utf8.der' -SameSerial -TokenArgs @{ SignerCert = $x0Variants['cert-tsa-issuer-utf8.der']; ExtraCerts = @($caUtf8Cert) } `
    -FactArgs @{ SignerFile = 'cert-tsa-issuer-utf8.der'; Certificates = 'cert-tsa-issuer-utf8.der, cert-tsa-ca-utf8.der' } `
    -Rules 'Z1 (positive control of ind-name-issuer-bmp)' -Vectors 'ok-name-issuer-utf8'
Write-VariantToken 'token-tsa-issuer-case.der' -TokenArgs @{ SignerCert = $x0Variants['cert-tsa-issuer-case.der'] } `
    -FactArgs @{ SignerFile = 'cert-tsa-issuer-case.der'; Certificates = 'cert-tsa-issuer-case.der, cert-tsa-ca.der' } `
    -Rules 'Z1 (names_match ignores ASCII case)' -Vectors 'ok-name-issuer-case'
Write-VariantToken 'token-tsa-display.der' -TokenArgs @{ SignerCert = $x0Variants['cert-tsa-display.der'] } `
    -FactArgs @{ SignerFile = 'cert-tsa-display.der'; Certificates = 'cert-tsa-display.der, cert-tsa-ca.der' } `
    -Rules 'section 10 (CLI display of x0)' -Vectors 'ok-name-x0-display'
Write-VariantToken 'token-tsa-name-utf8.der' -TokenArgs @{ TsaHex = (New-Tlv 'a4' $NAME_TSA_UTF8) } `
    -FactArgs @{ Tsa = 'directoryName O=pqc-ers Test PKI, CN=pqc-ers Test TSA (UTF8String; cert-tsa.der has PrintableString)' } `
    -Rules 'K6 (no exact match: TsaNameNotConfirmed)' -Vectors 'ind-name-tsa-utf8'
Write-VariantToken 'token-tsa-name-exact.der' -SameSerial -TokenArgs @{ TsaHex = (New-Tlv 'a4' $TSA_SUBJECT_HEX) } `
    -FactArgs @{ Tsa = 'directoryName: the subject of cert-tsa.der, exactly' } `
    -Rules 'K6 (positive control of ind-name-tsa-utf8)' -Vectors 'ok-name-tsa-exact'
Write-VariantToken 'token-sid-exact.der' -Rules 'L5 (positive control of ind-name-sid-issuer-utf8)' `
    -Vectors 'ok-name-sid-exact, ind-name-sid-issuer-utf8 (base)'
$sidToken = $script:lastToken
# Replace only the issuer in the unsigned signer identifier (SignerInfo.sid, RFC 5652, Section 5.3).
$signerReader = [System.Formats.Asn1.AsnReader]::new([Convert]::FromHexString(@(Get-TokenSigners $sidToken)[0]),
    [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
$signerParts = [System.Collections.Generic.List[string]]::new()
while ($signerReader.HasData) { $signerParts.Add([Convert]::ToHexString($signerReader.ReadEncodedValue().ToArray()).ToLowerInvariant()) }
$sidReader = [System.Formats.Asn1.AsnReader]::new([Convert]::FromHexString($signerParts[1]), [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
$sidIssuer = [Convert]::ToHexString($sidReader.ReadEncodedValue().ToArray()).ToLowerInvariant()
if ($sidIssuer -ne $CA_SUBJECT_HEX) { throw 'Unexpected signer identifier' }
$signerParts[1] = New-Tlv '30' $NAME_CA_UTF8, ([Convert]::ToHexString($sidReader.ReadEncodedValue().ToArray()).ToLowerInvariant())
Write-Artefact 'token-sid-issuer-utf8.der' (Set-TokenSigners $sidToken @(New-Tlv '30' $signerParts.ToArray())) `
    -Facts @('kind: token-sid-exact.der with the issuer of SignerInfo.sid (issuerAndSerialNumber) re-encoded:',
        '  CN=pqc-ers Test TSA CA as UTF8String instead of PrintableString (unsigned field)') `
    -Rules 'L5 (the signer identifier names no candidate: TsaCertificateNotFound)' -Vectors 'ind-name-sid-issuer-utf8'
$essUtf8 = 'signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial with CN=pqc-ers Test TSA CA as UTF8String)'
$essExact = 'signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial with the issuer of cert-tsa.der)'
Write-VariantToken 'token-ess-issuer-utf8.der' -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -IssuerHex $NAME_CA_UTF8) } `
    -FactArgs @{ SignedAttrs = "contentType, messageDigest, $essUtf8" } -Rules 'K3 (SigningCertificateMismatch)' -Vectors 'err-name-ess-issuer-utf8'
Write-VariantToken 'token-ess-issuer-exact.der' -SameSerial -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -IssuerHex $CA_SUBJECT_HEX) } `
    -FactArgs @{ SignedAttrs = "contentType, messageDigest, $essExact" } -Rules 'K3 (positive control of err-name-ess-issuer-utf8)' -Vectors 'ok-name-ess-issuer-exact'
Write-VariantToken 'token-ess-unsupported-hash-issuer-utf8.der' `
    -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -AlgHex $UNKNOWN_ESS_HASH -IssuerHex $NAME_CA_UTF8) } `
    -FactArgs @{ SignedAttrs = "contentType, messageDigest, $essUtf8 and hashAlgorithm 2.999.20.2 without parameters" } `
    -Rules 'L5 (no certificate selected: TsaCertificateNotMatched)' -Vectors 'ind-name-ess-unsupported-hash-issuer-utf8'
Write-VariantToken 'token-ess-unsupported-hash-issuer-exact.der' -SameSerial `
    -TokenArgs @{ EssV2Hex = (Get-SigningCertificateV2 $tsaCert -AlgHex $UNKNOWN_ESS_HASH -IssuerHex $CA_SUBJECT_HEX) } `
    -FactArgs @{ SignedAttrs = "contentType, messageDigest, $essExact and hashAlgorithm 2.999.20.2 without parameters" } `
    -Rules 'L5 (positive control of ind-name-ess-unsupported-hash-issuer-utf8)' -Vectors 'ind-name-ess-unsupported-hash-issuer-exact'

# N9a/N9b: extra certificates that do not decode are discarded and reported with their
# fingerprint; no name is shown. The offsets are those of the input: the end of the truncated
# input, and the content of the invalid UTF8String.
$truncatedName = [byte[]]$artefacts['cert-name-printable.der']
Write-Artefact 'cert-name-truncated.der' ([byte[]]$truncatedName[0..($truncatedName.Length - 2)]) `
    -Facts @('kind: cert-name-printable.der without its last octet') -Rules 'L5, Z1 (candidate check)' -Vectors 'ok-name-extra-truncated'
Write-NameVector 'truncated' -Certificate 'cert-name-truncated.der' -Unavailable `
    -Comment 'N9a: the certificate without its last octet does not decode, no name is shown.'
Write-NameCertificate 'cert-name-invalid-utf8.der' '4015' (New-DerName (New-Rdn (New-Atv $OID_CN $badUtf8))) `
    -Fact 'subject: CN as a UTF8String with the invalid octets c3 28'
Write-NameVector 'invalid-utf8' -Certificate 'cert-name-invalid-utf8.der' -Unavailable `
    -Comment 'N9b: CN is invalid UTF-8: the certificate does not decode, no name is shown.'

# Executable vectors for the display of certificate names. Expected results are written by hand.
$CRLS_CA_UTF8 = @('crl-ca-utf8-current.der', 'crl-root-current.der')
Write-TspVector 'ind-name-issuer-bmp' -Case 'ind-name-issuer-bmp' -Rule 'Z1' -Expect 'Indeterminate' -Reasons 'NoTrustedPath' `
    -Current $CRLS_CA_UTF8 -Revocation 'none' -Record (New-TspRecord -Token 'token-tsa-issuer-bmp.der') `
    -Comment 'N8: the issuer of x0 has CN=pqc-ers Test TSA CA as BMPString, the subject of the TSA CA (cert-tsa-ca-utf8.der)',
        'as UTF8String. Both are shown alike, but they do not match (RFC 5280, Section 7.1): no path.'
Write-TspVector 'ok-name-issuer-utf8' -Case 'ok-name-issuer-utf8' -Rule 'Z1' -Expect 'ok' `
    -Current $CRLS_CA_UTF8 -Revocation 'Good crl=crl-ca-utf8-current.der; Good crl=crl-root-current.der' `
    -Record (New-TspRecord -Token 'token-tsa-issuer-utf8.der') `
    -Comment 'Positive control of ind-name-issuer-bmp: the issuer of x0 is the subject of cert-tsa-ca-utf8.der, exactly.'
Write-TspVector 'ok-name-issuer-case' -Case 'ok-name-issuer-case' -Rule 'Z1, W1' -Expect 'ok' `
    -Current @('crl-ca-issuer-case.der', 'crl-root-current.der') `
    -Revocation 'Good crl=crl-ca-issuer-case.der; Good crl=crl-root-current.der' -Record (New-TspRecord -Token 'token-tsa-issuer-case.der') `
    -Comment 'N8b: the issuer of x0 differs from the subject of the TSA CA in ASCII case only: names_match accepts it,',
        'although the names are shown differently. The CRL issuer is copied exactly from the issuer of x0.'
Write-TspVector 'ok-name-x0-display' -Case 'ok-name-x0-display' -Rule 'section 10' -Expect 'ok' `
    -Record (New-TspRecord -Token 'token-tsa-display.der') `
    -Comment 'x0 with control characters and a subject longer than 256 characters (CLI display).'
Write-TspVector 'ind-name-tsa-utf8' -Case 'ind-name-tsa-utf8' -Rule 'K6' -Expect 'Indeterminate' -Reasons 'TsaNameNotConfirmed' `
    -Record (New-TspRecord -Token 'token-tsa-name-utf8.der') `
    -Comment 'N8c: TSTInfo.tsa is the subject of x0 with CN as UTF8String instead of PrintableString; x0 has no subjectAltName.'
Write-TspVector 'ok-name-tsa-exact' -Case 'ok-name-tsa-exact' -Rule 'K6' -Expect 'ok' -Record (New-TspRecord -Token 'token-tsa-name-exact.der') `
    -Comment 'Positive control of ind-name-tsa-utf8: TSTInfo.tsa is the subject of x0, exactly.'
Write-TspVector 'ind-name-sid-issuer-utf8' -Case 'ind-name-sid-issuer-utf8' -Rule 'L5' -Expect 'Indeterminate' `
    -Reasons 'TsaCertificateNotFound' -Revocation 'none' -Record (New-TspRecord -Token 'token-sid-issuer-utf8.der') `
    -Comment 'N8c: only the unsigned signer identifier changed: its issuer has CN as UTF8String, so it names no candidate.'
Write-TspVector 'ok-name-sid-exact' -Case 'ok-name-sid-exact' -Rule 'L5' -Expect 'ok' -Record (New-TspRecord -Token 'token-sid-exact.der') `
    -Comment 'Positive control of ind-name-sid-issuer-utf8: the token before the signer identifier was changed.'
Write-TspVector 'err-name-ess-issuer-utf8' -Case 'err-name-ess-issuer-utf8' -Rule 'K3' -Expect 'SigningCertificateMismatch' `
    -Record (New-TspRecord -Token 'token-ess-issuer-utf8.der') `
    -Comment 'N8c: the ESSCertIDv2 (SHA-256) matches the hash of x0, its issuerSerial has CN as UTF8String; the token is signed.'
Write-TspVector 'ok-name-ess-issuer-exact' -Case 'ok-name-ess-issuer-exact' -Rule 'K3' -Expect 'ok' `
    -Record (New-TspRecord -Token 'token-ess-issuer-exact.der') `
    -Comment 'Positive control of err-name-ess-issuer-utf8: the issuerSerial names the issuer of x0, exactly.'
Write-TspVector 'ind-name-ess-unsupported-hash-issuer-utf8' -Case 'ind-name-ess-unsupported-hash-issuer-utf8' -Rule 'L5, K3' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2; TsaCertificateNotMatched' -Revocation 'none' `
    -Record (New-TspRecord -Token 'token-ess-unsupported-hash-issuer-utf8.der') `
    -Comment 'N8c: the only ESSCertIDv2 uses the unknown hash OID 2.999.20.2; its issuerSerial has CN as UTF8String,',
        'so it does not select cert-tsa.der.'
Write-TspVector 'ind-name-ess-unsupported-hash-issuer-exact' -Case 'ind-name-ess-unsupported-hash-issuer-exact' -Rule 'L5, K3' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2' `
    -Record (New-TspRecord -Token 'token-ess-unsupported-hash-issuer-exact.der') `
    -Comment 'Positive control of ind-name-ess-unsupported-hash-issuer-utf8: the issuerSerial selects cert-tsa.der.'
Write-TspVector 'ind-name-crl-issuer-utf8' -Case 'ind-name-crl-issuer-utf8' -Rule 'W1' -Expect 'Indeterminate' `
    -Reasons 'CurrentRevocationDataMissing index=0' -Current @('crl-ca-issuer-utf8.der', 'crl-root-current.der') `
    -Revocation 'Unknown CurrentRevocationDataMissing index=0; Good crl=crl-root-current.der' `
    -Comment 'N8c: the only CRL of the TSA CA has its issuer with CN as UTF8String: it is not addressed to x0.'
Write-TspVector 'ok-name-crl-issuer-exact' -Case 'ok-name-crl-issuer-exact' -Rule 'W1' -Expect 'ok' `
    -Current @('crl-ca-issuer-exact.der', 'crl-root-current.der') `
    -Revocation 'Good crl=crl-ca-issuer-exact.der; Good crl=crl-root-current.der' `
    -Comment 'Positive control of ind-name-crl-issuer-utf8: the CRL issuer is the issuer of x0, exactly.'
$truncatedLength = $artefacts['cert-name-truncated.der'].Length
Write-TspVector 'ok-name-extra-truncated' -Case 'ok-name-extra-truncated' -Rule 'L5, Z1' -Expect 'ok' -Extra @('cert-name-truncated.der') `
    -DiscardedExtra @("cert-name-truncated.der:TruncatedDer offset=$truncatedLength") `
    -Comment 'N9a: a truncated extra certificate is discarded with the end of the input as offset.'
$invalidUtf8Offset = (Get-Offset (Get-ArtefactHex 'cert-name-invalid-utf8.der') $badUtf8) + 2
Write-TspVector 'ok-name-extra-invalid-utf8' -Case 'ok-name-extra-invalid-utf8' -Rule 'L5, Z1' -Expect 'ok' -Extra @('cert-name-invalid-utf8.der') `
    -DiscardedExtra @("cert-name-invalid-utf8.der:MalformedDer offset=$invalidUtf8Offset") `
    -Comment 'N9b: an extra certificate with invalid UTF-8 in its subject is discarded with the offset of the string content.'

# ---------------------------------------------------------------------------
# Hash tree algorithms. New artefacts follow all earlier ones, so that earlier
# bytes and serial numbers stay the same. Each token covers the root of the five-document tree
# (UTF-8 'dokument-0' .. 'dokument-4') hashed with its algorithm; the record holds the proof
# for document 4 and lists that algorithm in digestAlgorithms (without parameters).
# ---------------------------------------------------------------------------
$ALG_SHA1 = New-Tlv '30' '06052b0e03021a'                # 1.3.14.3.2.26, no parameters
$ALG_SHA224 = New-Tlv '30' '0609608648016503040204'      # 2.16.840.1.101.3.4.2.4, no parameters
$ALG_SHA3_256 = New-Tlv '30' '0609608648016503040208'    # 2.16.840.1.101.3.4.2.8, no parameters
$ALG_SHA3_384 = New-Tlv '30' '0609608648016503040209'    # 2.16.840.1.101.3.4.2.9, no parameters
$ALG_SHA3_512 = New-Tlv '30' '060960864801650304020a'    # 2.16.840.1.101.3.4.2.10, no parameters
function Get-TreeImprint($Tree, [string]$Label) {
    "$($Tree.Root) = root of the five-document tree hashed with $Label (document 4: $($Tree.Leaves[4]))"
}

# TR-ESOR-ERS 1.3, Table 22: computed and allowed. SHA-3 parameters are absent (RFC 9688,
# Section 2); .NET writes NULL, which New-TstInfo removes.
$hashtreeCases = [ordered]@{
    'sha384'   = @{ Label = 'SHA-384'; Oid = '2.16.840.1.101.3.4.2.2'; AlgHex = $ALG_SHA384; Absent = $false }
    'sha512'   = @{ Label = 'SHA-512'; Oid = '2.16.840.1.101.3.4.2.3'; AlgHex = $ALG_SHA512; Absent = $false
        Also = ', err-hashtree-sha512-modified-sibling' }
    'sha3-256' = @{ Label = 'SHA3-256'; Oid = '2.16.840.1.101.3.4.2.8'; AlgHex = $ALG_SHA3_256; Absent = $true }
    'sha3-384' = @{ Label = 'SHA3-384'; Oid = '2.16.840.1.101.3.4.2.9'; AlgHex = $ALG_SHA3_384; Absent = $true }
    'sha3-512' = @{ Label = 'SHA3-512'; Oid = '2.16.840.1.101.3.4.2.10'; AlgHex = $ALG_SHA3_512; Absent = $true }
}
$hashtreeLists = @{}
foreach ($alg in $hashtreeCases.Keys) {
    $c = $hashtreeCases[$alg]
    $tree = $trees5[$alg]
    $hashtreeLists[$alg] = Get-ReducedTree $tree 4
    $params = if ($c.Absent) { 'parameters absent' } else { 'with NULL parameters' }
    Write-VariantToken "token-hashtree-$alg.der" -ImprintHex $tree.Root `
        -TokenArgs @{ HashOid = $c.Oid; ImprintParametersAbsent = $c.Absent } `
        -FactArgs @{ HashAlg = "$($c.Label) ($params)"; Imprint = (Get-TreeImprint $tree $c.Label) } `
        -Rules 'B1 (hash tree algorithm of TR-ESOR-ERS 1.3, Table 22)' -Vectors "ok-hashtree-$alg$($c['Also'])"
    Write-TspVector "ok-hashtree-$alg" -Case "ok-hashtree-$alg" -Rule 'B1' -Expect 'ok' -HashtreeAlgorithm $alg `
        -Comment "token-hashtree-$alg.der over the five-document tree hashed with $($c.Label) ($params)." `
        -Record (New-TspRecord -Token "token-hashtree-$alg.der" -Lists $hashtreeLists[$alg] -Algs @($c.AlgHex))
}
$flipped = Copy-Lists $hashtreeLists['sha512']
$flipped[1][0] = Switch-FirstBit $flipped[1][0]
Write-TspVector 'err-hashtree-sha512-modified-sibling' -Case 'err-hashtree-sha512-modified-sibling' -Rule 'B1' `
    -Expect 'MessageImprintMismatch' `
    -Comment 'As ok-hashtree-sha512 with one bit flipped in the sibling of the second list:',
        'the computed SHA-512 root differs from the messageImprint.' `
    -Record (New-TspRecord -Token 'token-hashtree-sha512.der' -Lists $flipped -Algs @($ALG_SHA512))

# Shared AlgorithmIdentifier rule: SHA-3 with NULL parameters (invalid), as .NET writes the messageImprint.
$tree = $trees5['sha3-256']
Write-VariantToken 'token-hashtree-sha3-256-null-parameters.der' -ImprintHex $tree.Root `
    -TokenArgs @{ HashOid = '2.16.840.1.101.3.4.2.8' } `
    -FactArgs @{ HashAlg = 'SHA3-256 with NULL parameters (RFC 9688, Section 2: must be absent)'; Imprint = (Get-TreeImprint $tree 'SHA3-256') } `
    -Rules 'Section 7.1, rule 2 (SHA-3 parameters absent)' -Vectors 'err-hashtree-sha3-256-null-parameters'
Write-TspVector 'err-hashtree-sha3-256-null-parameters' -Case 'err-hashtree-sha3-256-null-parameters' -Rule 'B1, 7.1' `
    -Expect 'AlgorithmParameters' -Detail 'oid=2.16.840.1.101.3.4.2.8' `
    -Comment 'As ok-hashtree-sha3-256, but the signed messageImprint has SHA3-256 with NULL parameters.' `
    -Record (New-TspRecord -Token 'token-hashtree-sha3-256-null-parameters.der' -Lists $hashtreeLists['sha3-256'] -Algs @($ALG_SHA3_256))

# SHA-1 and SHA-224 in the hash tree are not computed (P1).
$t5Sha1 = New-Tree 5 'SHA1'
Write-VariantToken 'token-hashtree-sha1.der' -ImprintHex $t5Sha1.Root -TokenArgs @{ HashOid = '1.3.14.3.2.26' } `
    -FactArgs @{ HashAlg = 'SHA-1 (with NULL parameters)'; Imprint = (Get-TreeImprint $t5Sha1 'SHA-1') } `
    -Rules 'B1, P1 (SHA-1 in the hash tree is not computed)' -Vectors 'ind-hashtree-sha1'
Write-TspVector 'ind-hashtree-sha1' -Case 'ind-hashtree-sha1' -Rule 'B1, P1' -Expect 'Indeterminate' `
    -Reasons 'Unsupported oid=1.3.14.3.2.26' `
    -Comment 'token-hashtree-sha1.der over the five-document tree hashed with SHA-1: the tree is not computed.' `
    -Record (New-TspRecord -Token 'token-hashtree-sha1.der' -Lists (Get-ReducedTree $t5Sha1 4) -Algs @($ALG_SHA1))
# .NET has no SHA-224. The values are the first 28 octets of those of the SHA-256 tree: they
# have the SHA-224 output length, and ers-verify does not compute SHA-224.
$sha224Root = $t5.Root.Substring(0, 56)
$sha224Lists = [System.Collections.Generic.List[string[]]]::new()
foreach ($l in (Get-ReducedTree $t5 4)) { $sha224Lists.Add([string[]]($l | ForEach-Object { $_.Substring(0, 56) })) }
Write-VariantToken 'token-hashtree-sha224.der' -ImprintHex $sha224Root -TokenArgs @{ HashOid = '2.16.840.1.101.3.4.2.4' } `
    -FactArgs @{ HashAlg = 'SHA-224 (with NULL parameters)'
        Imprint = "$sha224Root = the first 28 octets of the root of the five-document tree (SHA-256; .NET has no SHA-224)" } `
    -Rules 'B1, P1 (SHA-224 in the hash tree is not computed)' -Vectors 'ind-hashtree-sha224'
Write-TspVector 'ind-hashtree-sha224' -Case 'ind-hashtree-sha224' -Rule 'B1, P1' -Expect 'Indeterminate' `
    -Reasons 'Unsupported oid=2.16.840.1.101.3.4.2.4' `
    -Comment 'messageImprint SHA-224: the tree is not computed. Its values are the first 28 octets of those',
        'of the SHA-256 tree (.NET has no SHA-224); only their length matters.' `
    -Record (New-TspRecord -Token 'token-hashtree-sha224.der' -Lists $sha224Lists -Algs @($ALG_SHA224))

# The hash tree allows SHA3-256, the signer digest does not (P1): the tree is computed, the
# signature is not verified. .NET writes SHA3-256 in digestAlgorithms and SignerInfo without parameters.
Write-VariantToken 'token-hashtree-sha3-256-signer-digest-sha3-256.der' -ImprintHex $trees5['sha3-256'].Root `
    -TokenArgs @{ HashOid = '2.16.840.1.101.3.4.2.8'; ImprintParametersAbsent = $true; DigestOid = '2.16.840.1.101.3.4.2.8' } `
    -FactArgs @{ HashAlg = 'SHA3-256 (parameters absent)'; Imprint = (Get-TreeImprint $trees5['sha3-256'] 'SHA3-256')
        SignerDigest = 'SHA3-256 (parameters absent, also in SignedData.digestAlgorithms)' } `
    -Rules 'B1 (SHA3-256 hash tree), P1 (SHA3-256 signer digest)' -Vectors 'ind-hashtree-sha3-256-signer-digest-sha3-256'
Write-TspVector 'ind-hashtree-sha3-256-signer-digest-sha3-256' -Case 'ind-hashtree-sha3-256-signer-digest-sha3-256' `
    -Rule 'B1, P1' -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.16.840.1.101.3.4.2.8' -HashtreeAlgorithm 'sha3-256' `
    -Comment 'As ok-hashtree-sha3-256, but the token is signed with the signer digest SHA3-256: the hash tree is computed',
        '(Table 22), the signer digest is unsupported (P1), so the signature and the identity of x0 are not established.' `
    -Record (New-TspRecord -Token 'token-hashtree-sha3-256-signer-digest-sha3-256.der' -Lists $hashtreeLists['sha3-256'] -Algs @($ALG_SHA3_256))

# ---------------------------------------------------------------------------
# ESS path references: further certificate identifiers restrict the certification path
# (RFC 5035, Section 3; RFC 2634, Section 5.4). New artefacts follow all earlier ones, so that
# earlier bytes and serial numbers stay the same.
# ---------------------------------------------------------------------------
function New-SigningCertificateHex([string[]]$Ids, [string]$Policies) {
    New-Tlv '30' (New-Tlv '30' $Ids), $Policies
}
$ANCHOR_CROSS_ROOT = "cert-cross-root-ca.der policy=$TSA_POLICY"
$ALG_ESS_SHA1 = New-Tlv '30' '06052b0e03021a'           # 1.3.14.3.2.26, no parameters
$idTsa = Get-EssCertIdV2 $tsaCert
$idCa = Get-EssCertIdV2 $caCert
$idRoot = Get-EssCertIdV2 $rootCert
$essPathTokens = @(
    @{ Name = 'token-ess-v2-path-full.der'; Ids = @($idTsa, $idCa, $idRoot)
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-tsa-ca.der, cert-root-ca.der'
        Rules = 'K3, Z1 (path restriction with the anchor named)'; Vectors = 'ok-ess-v2-path-full, ok-ess-v2-path-anchor-referenced' },
    @{ Name = 'token-ess-v2-path-reordered.der'; Ids = @($idTsa, $idRoot, $idCa)
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-root-ca.der, cert-tsa-ca.der'
        Rules = 'K3, Z1 (path restriction, order irrelevant)'; Vectors = 'ok-ess-v2-path-reordered' },
    @{ Name = 'token-ess-v1-path.der'; V1Ids = @((Get-EssCertIdV1 $tsaCert), (Get-EssCertIdV1 $caCert), (Get-EssCertIdV1 $rootCert))
        Ess = 'signingCertificate only: ESSCertID (SHA-1, issuerSerial) of cert-tsa.der, cert-tsa-ca.der, cert-root-ca.der'
        Rules = 'K3, Z1 (path restriction in signingCertificate)'; Vectors = 'ok-ess-v1-path' },
    @{ Name = 'token-ess-v2-path-cross.der'; Ids = @($idTsa, (Get-EssCertIdV2 $crossCaValidCert)); TsaOnly = $true
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-tsa-ca-cross-valid.der'
        Rules = 'K3, Z1, Z3 (path restriction selects the cross certificate)'; Vectors = 'ok-ess-v2-path-selects-cross' },
    @{ Name = 'token-ess-v2-path-ca-not-referenced.der'; Ids = @($idTsa, $idRoot)
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-root-ca.der'
        Rules = 'K3, Z1 (embedded cert-tsa-ca.der not admitted)'; Vectors = 'ind-ess-v2-path-ca-not-referenced' },
    @{ Name = 'token-ess-v1-v2-path-disjoint.der'; V1Ids = @((Get-EssCertIdV1 $tsaCert), (Get-EssCertIdV1 $caCert))
        Ids = @($idTsa, (Get-EssCertIdV2 $crossCaValidCert)); TsaOnly = $true
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-tsa-ca-cross-valid.der; signingCertificate: ESSCertID (SHA-1, issuerSerial) of cert-tsa.der, cert-tsa-ca.der'
        Rules = 'K3, Z1 (each attribute restricts the path; the sets admit no common issuer)'; Vectors = 'ind-ess-v1-v2-path-disjoint' },
    @{ Name = 'token-ess-v2-path-unsupported-hash.der'; Ids = @($idTsa, (Get-EssCertIdV2 $caCert -AlgHex $UNKNOWN_ESS_HASH))
        Ess = 'signingCertificateV2: ESSCertIDv2 of cert-tsa.der (SHA-256, issuerSerial), of cert-tsa-ca.der with hashAlgorithm 2.999.20.2 without parameters (certHash SHA-256, issuerSerial)'
        Rules = 'K3, P1 (path restriction not determinable: no path)'; Vectors = 'ind-ess-v2-path-unsupported-hash, ind-ess-v2-path-unsupported-hash-revoked-ca' },
    @{ Name = 'token-ess-v2-path-wrong-issuer-serial.der'; Ids = @($idTsa, (Get-EssCertIdV2 $caCert -IssuerSerialOf $tsaCert))
        Ess = 'signingCertificateV2: ESSCertIDv2 of cert-tsa.der (SHA-256, issuerSerial), then certHash SHA-256 of cert-tsa-ca.der with the issuerSerial of cert-tsa.der'
        Rules = 'K3, Z1 (identifier names cert-tsa-ca.der by hash only: not admitted)'; Vectors = 'ind-ess-v2-path-wrong-issuer-serial' },
    @{ Name = 'token-ess-v2-path-sha1.der'; Ids = @($idTsa, (Get-EssCertIdV2 $caCert -Hash 'SHA1' -AlgHex $ALG_ESS_SHA1))
        Ess = 'signingCertificateV2: ESSCertIDv2 of cert-tsa.der (SHA-256, issuerSerial), of cert-tsa-ca.der with hashAlgorithm SHA-1 without parameters (certHash SHA-1, issuerSerial)'
        Rules = 'K3, P2 (SHA-1 in a further ESSCertIDv2)'; Vectors = 'err-ess-v2-path-sha1' },
    @{ Name = 'token-ess-v2-path-and-policies.der'; Ids = @($idTsa, $idCa); Policies = (New-Tlv '30' (New-Tlv '30' '0604551d2000'))
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-tsa-ca.der; policies = one PolicyInformation anyPolicy (2.5.29.32.0)'
        Rules = 'K3 (path restriction met, policies not supported)'; Vectors = 'ind-ess-v2-path-and-policies' },
    @{ Name = 'token-ess-v2-path-anchor-cross.der'; Ids = @($idTsa, $idCa, (Get-EssCertIdV2 $crossRootCert))
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-tsa-ca.der, cert-cross-root-ca.der'
        Rules = 'K3, Z1 (anchor rule: the named anchor ends the path if it is in the store)'
        Vectors = 'ind-ess-v2-path-anchor-not-referenced, ok-ess-v2-path-anchor-not-in-store' }
)
function Write-EssPathTokens($Tokens) {
  foreach ($t in $Tokens) {
    $tokenArgs = @{}
    if ($t['V1Ids']) { $tokenArgs.EssV1 = $true; $tokenArgs.EssV1Hex = New-SigningCertificateHex $t.V1Ids }
    if ($t['Ids']) { $tokenArgs.EssV2Hex = New-SigningCertificateHex $t.Ids $t['Policies'] } else { $tokenArgs.NoEss = $true }
    if ($t['TsaOnly']) { $tokenArgs.ExtraCerts = @() }
    $factArgs = @{ SignedAttrs = "contentType, messageDigest, $($t.Ess)" }
    if ($t['TsaOnly']) { $factArgs.Certificates = 'cert-tsa.der only' }
    Write-VariantToken $t.Name -TokenArgs $tokenArgs -FactArgs $factArgs -Rules $t.Rules -Vectors $t.Vectors
  }
}
Write-EssPathTokens $essPathTokens

$pathTsaCa = @{ TrustAnchor = 'cert-root-ca.der'; Path = @('cert-tsa.der', 'cert-tsa-ca.der') }
Write-TspVector 'ok-ess-v2-path-full' -Case 'ok-ess-v2-path-full' -Rule 'K3, Z1' -Expect 'ok' @pathTsaCa `
    -Comment 'signingCertificateV2 names x0, x1 and the anchor: the path lies within the restriction and ends at the named anchor.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-full.der')
Write-TspVector 'ok-ess-v2-path-reordered' -Case 'ok-ess-v2-path-reordered' -Rule 'K3, Z1' -Expect 'ok' @pathTsaCa `
    -Comment 'As ok-ess-v2-path-full with the anchor named before x1: the identifiers form a set, without order.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-reordered.der')
Write-TspVector 'ok-ess-v1-path' -Case 'ok-ess-v1-path' -Rule 'K3, Z1' -Expect 'ok' @pathTsaCa -TrEsor @($TR_ESS_V1, $TR_V2_MISSING) `
    -Comment 'signingCertificate (v1, SHA-1) names x0, x1 and the anchor, as the Sectigo token of CC-4 does.' `
    -Record (New-TspRecord -Token 'token-ess-v1-path.der')
Write-TspVector 'ok-ess-v2-path-selects-cross' -Case 'ok-ess-v2-path-selects-cross' -Rule 'K3, Z1, Z3' -Expect 'ok' `
    -Comment 'The restriction admits only cert-tsa-ca-cross-valid.der: although cert-root-ca.der comes first in the store',
        'and cert-tsa-ca.der is given, the path runs over the cross certificate to cert-cross-root-ca.der.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-cross.der') -Extra @('cert-tsa-ca.der', 'cert-tsa-ca-cross-valid.der') `
    -Anchors @($ANCHOR_ROOT, $ANCHOR_CROSS_ROOT) -Current @('crl-ca-current.der', 'crl-cross-root-current.der') `
    -Revocation 'Good crl=crl-ca-current.der; Good crl=crl-cross-root-current.der' `
    -TrustAnchor 'cert-cross-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca-cross-valid.der')
Write-TspVector 'ind-ess-v2-path-ca-not-referenced' -Case 'ind-ess-v2-path-ca-not-referenced' -Rule 'K3, Z1' `
    -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' `
    -Comment 'signingCertificateV2 names x0 and the anchor, but not the embedded x1: no path lies within the restriction.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-ca-not-referenced.der')
Write-TspVector 'ind-ess-v1-v2-path-disjoint' -Case 'ind-ess-v1-v2-path-disjoint' -Rule 'K3, Z1' `
    -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' -TrEsor @($TR_ESS_V1) `
    -Comment 'signingCertificate admits cert-tsa-ca.der, signingCertificateV2 admits cert-tsa-ca-cross-valid.der. Each attribute',
        'is evaluated on its own (RFC 5035, Section 2), so neither x1 is admitted by both: no path, although both exist.' `
    -Record (New-TspRecord -Token 'token-ess-v1-v2-path-disjoint.der') -Extra @('cert-tsa-ca.der', 'cert-tsa-ca-cross-valid.der') `
    -Anchors @($ANCHOR_ROOT, $ANCHOR_CROSS_ROOT)
Write-TspVector 'ind-ess-v2-path-unsupported-hash' -Case 'ind-ess-v2-path-unsupported-hash' -Rule 'K3, P1' `
    -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2' -Revocation 'none' `
    -Comment 'The second ESSCertIDv2 uses the unknown hash OID 2.999.20.2: the restriction is not determinable, so no path',
        'is built. The first identifier binds x0.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-unsupported-hash.der')
Write-TspVector 'ind-ess-v2-path-unsupported-hash-revoked-ca' -Case 'ind-ess-v2-path-unsupported-hash-revoked-ca' `
    -Rule 'K3, P1, G5' -Expect 'Indeterminate' -Reasons 'Unsupported oid=2.999.20.2' -Revocation 'none' `
    -Current @('crl-ca-current.der', 'crl-root-current-revoked-ca-superseded.der') `
    -Comment 'As ind-ess-v2-path-unsupported-hash with x1 revoked (as rev-intermediate-ca): the unrestricted path is not',
        'evaluated, so the result is not CertificateRevoked.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-unsupported-hash.der')
Write-TspVector 'ind-ess-v2-path-wrong-issuer-serial' -Case 'ind-ess-v2-path-wrong-issuer-serial' -Rule 'K3, Z1' `
    -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' `
    -Comment 'The second identifier has the certHash of cert-tsa-ca.der, but its issuerSerial names cert-tsa.der:',
        'it does not name cert-tsa-ca.der, so x1 is not admitted.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-wrong-issuer-serial.der')
Write-TspVector 'err-ess-v2-path-sha1' -Case 'err-ess-v2-path-sha1' -Rule 'K3, P2' -Expect 'AlgorithmNotAllowed' `
    -Detail 'oid=1.3.14.3.2.26' `
    -Comment 'The second ESSCertIDv2 uses SHA-1, which the profile does not allow (P2), as for the first identifier.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-sha1.der')
Write-TspVector 'ind-ess-v2-path-and-policies' -Case 'ind-ess-v2-path-and-policies' -Rule 'K3' -Expect 'Indeterminate' `
    -Reasons 'EssPathRestrictionsNotSupported' -Revocation 'none' `
    -Comment 'The identifiers admit the path, but signingCertificateV2 also carries policies, which are not supported:',
        'the restriction cannot be determined, so no path is built.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-and-policies.der')
Write-TspVector 'ind-ess-v2-path-anchor-not-referenced' -Case 'ind-ess-v2-path-anchor-not-referenced' -Rule 'K3, Z1' `
    -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' -Anchors @($ANCHOR_ROOT, $ANCHOR_CROSS_ROOT) `
    -Comment 'signingCertificateV2 names cert-cross-root-ca.der, a trust anchor of the store: the path must end there.',
        'The only path, over cert-tsa-ca.der, ends at cert-root-ca.der, which the identifiers do not name.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-anchor-cross.der')
Write-TspVector 'ok-ess-v2-path-anchor-referenced' -Case 'ok-ess-v2-path-anchor-referenced' -Rule 'K3, Z1' -Expect 'ok' `
    -Anchors @($ANCHOR_ROOT, $ANCHOR_CROSS_ROOT) @pathTsaCa `
    -Comment 'Positive control of ind-ess-v2-path-anchor-not-referenced: the identifiers name cert-root-ca.der instead.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-full.der')
Write-TspVector 'ok-ess-v2-path-anchor-not-in-store' -Case 'ok-ess-v2-path-anchor-not-in-store' -Rule 'K3, Z1' -Expect 'ok' @pathTsaCa `
    -Comment 'As ind-ess-v2-path-anchor-not-referenced, but the store holds only cert-root-ca.der: the named',
        'cert-cross-root-ca.der is no trust anchor, so the anchor is unconstrained.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-anchor-cross.der')

# The first identifier binds x0 only; further cases of the path restriction.
Write-EssPathTokens @(
    @{ Name = 'token-ess-v2-path-anchor-policy.der'; Ids = @($idTsa, $idCa, $idRoot, (Get-EssCertIdV2 $crossCaValidCert))
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, cert-tsa-ca.der, cert-root-ca.der, cert-tsa-ca-cross-valid.der'
        Rules = 'K3, K7, Z1 (named anchor not accepted by K7: the restriction stays)'; Vectors = 'ind-ess-v2-path-anchor-excluded-by-policy' },
    @{ Name = 'token-ess-v2-path-no-issuer-serial.der'; Ids = @($idTsa, (Get-EssCertIdV2 $caCert -IssuerSerialOf $null))
        Ess = 'signingCertificateV2: ESSCertIDv2 of cert-tsa.der (SHA-256, issuerSerial), of cert-tsa-ca.der (SHA-256, without issuerSerial)'
        Rules = 'K3, Z1 (further identifier without issuerSerial, by hash only)'; Vectors = 'ok-ess-v2-path-no-issuer-serial' },
    @{ Name = 'token-ess-v2-path-wrong-hash.der'; Ids = @($idTsa, (Get-EssCertIdV2 $rootCert -IssuerSerialOf $caCert))
        Ess = 'signingCertificateV2: ESSCertIDv2 of cert-tsa.der (SHA-256, issuerSerial), then certHash SHA-256 of cert-root-ca.der with the issuerSerial of cert-tsa-ca.der'
        Rules = 'K3, Z1 (issuerSerial names cert-tsa-ca.der, certHash does not: not admitted)'; Vectors = 'ind-ess-v2-path-wrong-hash' },
    @{ Name = 'token-ess-v2-path-x0-twice.der'; Ids = @($idTsa, $idTsa)
        Ess = 'signingCertificateV2: ESSCertIDv2 (SHA-256, issuerSerial) of cert-tsa.der, twice'
        Rules = 'K3, Z1 (further identifier names x0 only: x1 not admitted)'; Vectors = 'ind-ess-v2-path-x0-twice' }
)
Write-TspVector 'ind-ess-v2-policies-revoked-ca' -Case 'ind-ess-v2-policies-revoked-ca' -Rule 'K3, G5' `
    -Expect 'Indeterminate' -Reasons 'EssPathRestrictionsNotSupported' -Revocation 'none' `
    -Current @('crl-ca-current.der', 'crl-root-current-revoked-ca-superseded.der') `
    -Comment 'As ind-ess-v2-policies with x1 revoked (as rev-intermediate-ca): the policies restriction cannot be',
        'determined, so the path is not evaluated and the result is not CertificateRevoked.' `
    -Record (New-TspRecord -Token 'token-ess-v2-policies.der')
Write-TspVector 'ok-ess-v2-path-x0-anchor-in-store' -Case 'ok-ess-v2-path-x0-anchor-in-store' -Rule 'K3, Z1' -Expect 'ok' `
    -Anchors @($ANCHOR_ROOT, "cert-tsa.der policy=$TSA_POLICY") @pathTsaCa `
    -Comment 'signingCertificateV2 names cert-tsa.der and cert-tsa-ca.der; cert-tsa.der is also a trust anchor of the store.',
        'The first identifier binds x0 and does not restrict the path, so the anchor stays unconstrained.' `
    -Record (New-TspRecord -Token 'token-ess-v2-two-cert-ids.der')
Write-TspVector 'ind-ess-v2-path-anchor-excluded-by-policy' -Case 'ind-ess-v2-path-anchor-excluded-by-policy' `
    -Rule 'K3, K7, Z1' -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' `
    -Anchors @('cert-root-ca.der policy=2.999.10.2', $ANCHOR_CROSS_ROOT) -Extra @('cert-tsa-ca-cross-valid.der') `
    -Comment 'The identifiers name cert-root-ca.der, a trust anchor of the store that K7 excludes (other policy). The',
        'path over cert-tsa-ca-cross-valid.der to cert-cross-root-ca.der is admitted except for its anchor: no path.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-anchor-policy.der')
Write-TspVector 'ok-ess-v2-path-no-issuer-serial' -Case 'ok-ess-v2-path-no-issuer-serial' -Rule 'K3, Z1' -Expect 'ok' @pathTsaCa `
    -Comment 'The second identifier names cert-tsa-ca.der by its hash only (issuerSerial is OPTIONAL, RFC 5035, Section 4).' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-no-issuer-serial.der')
Write-TspVector 'ind-ess-v2-path-wrong-hash' -Case 'ind-ess-v2-path-wrong-hash' -Rule 'K3, Z1' `
    -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' `
    -Comment 'The second identifier has the issuerSerial of cert-tsa-ca.der, but the certHash of cert-root-ca.der:',
        'it does not name cert-tsa-ca.der, so x1 is not admitted.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-wrong-hash.der')
Write-TspVector 'ind-ess-v2-path-x0-twice' -Case 'ind-ess-v2-path-x0-twice' -Rule 'K3, Z1' `
    -Expect 'Indeterminate' -Reasons 'NoTrustedPath' -Revocation 'none' `
    -Comment 'signingCertificateV2 names cert-tsa.der twice: the further identifier admits only x0, so x1 is not',
        'admitted and no path reaches the anchor.' `
    -Record (New-TspRecord -Token 'token-ess-v2-path-x0-twice.der')

# ---------------------------------------------------------------------------
# SignedData rules. Each token is token-main.der
# (or token-sid-ski.der) with unsigned fields of SignedData or SignerInfo rewritten; the
# signature value stays valid. New artefacts follow all earlier ones.
# ---------------------------------------------------------------------------
# Rewrite the SignedData of Token: Edit receives the list of its fields (version,
# digestAlgorithms, encapContentInfo, certificates, [crls,] signerInfos) and changes it.
function Edit-SignedData([byte[]]$Token, [scriptblock]$Edit) {
    $split = Split-SignedData $Token
    & $Edit $split.Parts
    Join-SignedData $split
}
# The crls [1] field from elements as given (not sorted), inserted before signerInfos.
function Add-CrlsField($Parts, [string[]]$Elements) { $Parts.Insert($Parts.Count - 1, (New-Tlv 'a1' $Elements)) }
$tsaHex = [Convert]::ToHexString($tsaCert.RawData).ToLowerInvariant()
$caHex = [Convert]::ToHexString($caCert.RawData).ToLowerInvariant()
$OID_TEST_OTHER = '060388371e'                                    # 2.999.30
$OTHER_CERTIFICATE = New-Tlv 'a3' $OID_TEST_OTHER, '0400'         # [3] other { 2.999.30, OCTET STRING '' }
# [1] other { id-ri-ocsp-response, OCSPResponse { successful } }. Deliberately incomplete: without
# responseBytes, which RFC 5940, Section 3 requires; ers-verify does not decode the content.
$OTHER_REVOCATION = New-Tlv 'a1' '06082b06010505071002', '30030a0100'
$SIGNED_DATA_NOTE = 'note: signature value unchanged (the rewritten fields are not signed)'

function Write-SignedDataToken([string]$Name, [byte[]]$Bytes, [string]$Kind, [string]$Rules, [string]$Vectors) {
    Write-Artefact $Name $Bytes -Facts @("kind: $Kind", $SIGNED_DATA_NOTE) -Rules $Rules -Vectors $Vectors
}
# The certificates and crls fields in reverse DER order.
$sortedCerts = [string[]]@($tsaHex, $caHex); [Array]::Sort($sortedCerts, [StringComparer]::Ordinal)
$reversedCerts = [string[]]@($sortedCerts[1], $sortedCerts[0])
Write-SignedDataToken 'token-certificates-unsorted.der' (Edit-SignedData $tokenMain { param($p) $p[3] = New-Tlv 'a0' $reversedCerts }) `
    'token-main.der with certificates cert-tsa.der, cert-tsa-ca.der in reverse DER order' 'K1 (G-30, certificates)' 'ind-unsorted-certificates'
$embeddedReversed = [string[]]@($EMBEDDED_AT_GENTIME[1], $EMBEDDED_AT_GENTIME[0])
Write-SignedDataToken 'token-crls-unsorted.der' (Edit-SignedData $tokenMain { param($p) Add-CrlsField $p @($embeddedReversed | ForEach-Object { Get-ArtefactHex $_ }) }) `
    "token-main.der with crls $($embeddedReversed -join ', ') in this order (reverse DER order)" 'K1 (G-30, crls)' 'ind-unsorted-crls'
# SignedData.version.
foreach ($v in @(
        @{ Name = 'token-signed-data-version-1.der'; Version = '020101'; Kind = 'token-main.der with SignedData.version 1'; Vectors = 'err-signed-data-version-1' },
        @{ Name = 'token-signed-data-version-5.der'; Version = '020105'; Kind = 'token-main.der with SignedData.version 5'; Vectors = 'err-signed-data-version-5' })) {
    $version = $v.Version
    Write-SignedDataToken $v.Name (Edit-SignedData $tokenMain { param($p) $p[0] = $version }) $v.Kind 'K1 (G-13)' $v.Vectors
}
# Other alternatives with version 3 (wrong) and 5 (right); unknown, malformed and
# unsupported alternatives with the version that would fit them.
foreach ($v in @(
        @{ Name = 'token-other-revocation-version-3.der'; Version = '020103'; Crls = @($OTHER_REVOCATION)
            Kind = 'crls = [1] other { id-ri-ocsp-response, OCSPResponse { successful } without responseBytes (incomplete) }, SignedData.version 3'; Vectors = 'ind-signed-data-version-3-other-revocation' },
        @{ Name = 'token-other-revocation-version-5.der'; Version = '020105'; Crls = @($OTHER_REVOCATION)
            Kind = 'crls = [1] other { id-ri-ocsp-response, OCSPResponse { successful } without responseBytes (incomplete) }, SignedData.version 5'
            Vectors = 'ind-signed-data-version-5-other-revocation, rev-key-compromise-other-revocation, ind-renewal-other-revocation' },
        @{ Name = 'token-other-certificate-version-3.der'; Version = '020103'; Cert = $OTHER_CERTIFICATE
            Kind = 'certificates + [3] other { 2.999.30, OCTET STRING empty }, SignedData.version 3'; Vectors = 'ind-signed-data-version-3-other-certificate' },
        @{ Name = 'token-other-certificate-version-5.der'; Version = '020105'; Cert = $OTHER_CERTIFICATE
            Kind = 'certificates + [3] other { 2.999.30, OCTET STRING empty }, SignedData.version 5'; Vectors = 'ind-other-certificate-choice' },
        @{ Name = 'token-certificate-choice-unknown-tag.der'; Version = '020105'; Cert = (New-Tlv 'a4' '0400')
            Kind = 'certificates + [4] { OCTET STRING empty } (no alternative), SignedData.version 5'; Vectors = 'ind-certificate-choice-unknown-tag' },
        @{ Name = 'token-certificate-choice-unknown-tag-version-1.der'; Version = '020101'; Cert = (New-Tlv 'a4' '0400')
            Kind = 'certificates + [4] { OCTET STRING empty } (no alternative), SignedData.version 1'; Vectors = 'err-signed-data-version-1-unknown-certificate-choice' },
        @{ Name = 'token-certificate-choice-other-malformed.der'; Version = '020105'; Cert = (New-Tlv 'a3' $OID_TEST_OTHER)
            Kind = 'certificates + [3] { 2.999.30 } (other without otherCert), SignedData.version 5'; Vectors = 'ind-certificate-choice-other-malformed' },
        @{ Name = 'token-certificate-choice-v2-attribute-certificate.der'; Version = '020104'; Cert = (New-Tlv 'a2' '020101')
            Kind = 'certificates + [2] v2AttrCert with content INTEGER 1 (no AttributeCertificate), SignedData.version 4'
            Vectors = 'ind-certificate-choice-attribute-certificate-malformed' },
        @{ Name = 'token-crl-choice-unknown-tag.der'; Version = '020105'; Crls = @(New-Tlv 'a2' '0400')
            Kind = 'crls = [2] { OCTET STRING empty } (no alternative), SignedData.version 5'; Vectors = 'ind-crl-choice-unknown-tag' },
        @{ Name = 'token-crl-choice-other-malformed.der'; Version = '020105'; Crls = @(New-Tlv 'a1' '06082b06010505071002')
            Kind = 'crls = [1] { id-ri-ocsp-response } (other without otherRevInfo), SignedData.version 5'; Vectors = 'ind-crl-choice-other-malformed' })) {
    $c = $v
    $bytes = Edit-SignedData $tokenMain {
        param($p)
        $p[0] = $c.Version
        if ($c['Cert']) { $p[3] = New-SortedSet 'a0' @($tsaHex, $caHex, $c.Cert) }
        if ($c['Crls']) { Add-CrlsField $p $c.Crls }
    }
    Write-SignedDataToken $v.Name $bytes "token-main.der with $($v.Kind)" 'K1 (G-13, G-14)' $v.Vectors
}
# SignerInfo.version against the signer identifier; a sid with an unknown tag.
$mainSigner = @(Get-TokenSigners $tokenMain)[0]
$skiSigner = @(Get-TokenSigners $skiToken)[0]
if (-not $mainSigner.Substring(8).StartsWith('02010130')) { throw 'token-main.der: unexpected SignerInfo start' }
if (-not $skiSigner.Substring(8).StartsWith('02010380')) { throw 'token-sid-ski.der: unexpected SignerInfo start' }
Write-SignedDataToken 'token-signer-version-3-issuer-serial.der' (Set-TokenSigners $tokenMain @($mainSigner.Substring(0, 8) + '020103' + $mainSigner.Substring(14))) `
    'token-main.der with SignerInfo.version 3 (sid issuerAndSerialNumber)' 'K1 (G-16)' 'err-signer-version-3-issuer-serial'
Write-SignedDataToken 'token-signer-version-1-ski.der' (Set-TokenSigners $skiToken @($skiSigner.Substring(0, 8) + '020101' + $skiSigner.Substring(14))) `
    'token-sid-ski.der with SignerInfo.version 1 (sid subjectKeyIdentifier)' 'K1 (G-16)' 'err-signer-version-1-ski'
Write-SignedDataToken 'token-sid-unknown-tag.der' (Set-TokenSigners $tokenMain @($mainSigner.Substring(0, 14) + 'a1' + $mainSigner.Substring(16))) `
    'token-main.der with the sid issuerAndSerialNumber retagged [1] (no alternative of SignerIdentifier)' 'K1 (G-16, sid)' 'err-sid-unknown-tag'
# SignerInfo.digestAlgorithm (SHA-256) not in digestAlgorithms.
Write-SignedDataToken 'token-signer-digest-not-listed.der' (Edit-SignedData $tokenMain {
        param($p)
        if (-not $p[1].Contains('608648016503040201')) { throw 'digestAlgorithms without SHA-256' }
        $p[1] = $p[1].Replace('608648016503040201', '608648016503040202')
    }) 'token-main.der with digestAlgorithms = { SHA-384 } (signer digest SHA-256)' 'K1 (G-17)' 'ok-signer-digest-not-listed'
Write-SignedDataToken 'token-digest-algorithms-empty.der' (Edit-SignedData $tokenMain { param($p) $p[1] = '3100' }) `
    'token-main.der with digestAlgorithms empty (RFC 5652, Section 5.1: "including zero")' 'K1 (G-17)' 'ok-digest-algorithms-empty'
# An other alternative with OCTET STRING content; a version 2 attribute
# certificate (RFC 5755) alone and with an other alternative.
$ocspOctetString = New-Tlv 'a1' '06082b06010505071002', '0400'
Write-SignedDataToken 'token-other-revocation-octet-string.der' (Edit-SignedData $tokenMain { param($p) $p[0] = '020105'; Add-CrlsField $p @($ocspOctetString) }) `
    'token-main.der with crls = [1] other { id-ri-ocsp-response, OCTET STRING empty } (no OCSPResponse), SignedData.version 5' `
    'K1 (G-13, G-14)' 'ind-crl-choice-other-octet-string'
function ConvertTo-AsciiHex([string]$Text) { [Convert]::ToHexString([Text.Encoding]::ASCII.GetBytes($Text)).ToLowerInvariant() }
# The AC issuer (RFC 5755, Section 4.5): an end entity with its own key, issued by x1; an AC
# issuer must not also be a PKC issuer.
$AC_ISSUER_NAME = 'CN=pqc-ers Test AC Issuer, O=pqc-ers Test PKI'
$acIssuerKey = Import-TestKey $testKeys.'ac-issuer'
$acIssuerCert = New-TestCertificate -Subject $AC_ISSUER_NAME -Key $acIssuerKey `
    -IssuerName $caCert.SubjectName -IssuerKey $caKey -IssuerCert $caCert `
    -NotBefore '2026-02-01T00:00:00Z' -NotAfter '2031-02-01T00:00:00Z' -Serial ([byte[]](0x10, 0x30)) `
    -Extensions @((New-KeyUsage 'DigitalSignature'))
Write-Artefact 'cert-ac-issuer.der' $acIssuerCert.RawData -Facts @(
    'kind: certificate, AC issuer (RFC 5755, Section 4.5; end entity, not a CA), issued by cert-tsa-ca.der',
    "subject: $AC_ISSUER_NAME", 'serialNumber: 1030', 'validity: 2026-02-01T00:00:00Z .. 2031-02-01T00:00:00Z',
    'key: RSA-2048 (test-keys.json: ac-issuer); signature: sha256WithRSAEncryption',
    'extensions: subjectKeyIdentifier; authorityKeyIdentifier; keyUsage critical digitalSignature') `
    -Rules 'K1 (G-14)' -Vectors 'none (signs the attribute certificate in token-v2-attribute-certificate-*.der)'
# AttributeCertificateInfo v2 (RFC 5755, Section 4.1): holder { baseCertificateID = issuer and
# serial of x0 }, issuer v2Form { issuerName = subject of cert-ac-issuer.der }, serial 1001,
# validity 2026-02-01 to 2027-12-31, one role attribute (2.5.4.72) with roleName URI
# urn:test:role. Signed by the key of cert-ac-issuer.der with sha256WithRSAEncryption.
$acHolder = New-Tlv '30' (New-Tlv 'a0' (New-Tlv '30' (New-Tlv 'a4' ([Convert]::ToHexString($tsaCert.IssuerName.RawData).ToLowerInvariant()))),
    (New-Tlv '02' $tsaCert.SerialNumber.ToLowerInvariant()))
$acIssuer = New-Tlv 'a0' (New-Tlv '30' (New-Tlv 'a4' ([Convert]::ToHexString($acIssuerCert.SubjectName.RawData).ToLowerInvariant())))
$acValidity = New-Tlv '30' (New-Tlv '18' (ConvertTo-AsciiHex '20260201000000Z')), (New-Tlv '18' (ConvertTo-AsciiHex '20271231235959Z'))
$acRole = New-Tlv '30' '0603550448', (New-Tlv '31' (New-Tlv '30' (New-Tlv 'a1' (New-Tlv '86' (ConvertTo-AsciiHex 'urn:test:role')))))
$acInfo = New-Tlv '30' '020101', $acHolder, $acIssuer, $ALG_SHA256_RSA, '020203e9', $acValidity, (New-Tlv '30' $acRole)
$acSignature = [Convert]::ToHexString($acIssuerKey.SignData([Convert]::FromHexString($acInfo), $HASH_SHA256, $PKCS1)).ToLowerInvariant()
$V2_ATTRIBUTE_CERTIFICATE = New-Tlv 'a2' $acInfo, $ALG_SHA256_RSA, (New-Tlv '03' '00', $acSignature)
foreach ($v in @(
        @{ Name = 'token-v2-attribute-certificate-version-4.der'; Version = '020104'; Certs = @($V2_ATTRIBUTE_CERTIFICATE)
            Kind = 'certificates + [2] v2AttrCert, SignedData.version 4'; Vectors = 'ind-certificate-choice-v2-attribute-certificate' },
        @{ Name = 'token-v2-attribute-certificate-version-3.der'; Version = '020103'; Certs = @($V2_ATTRIBUTE_CERTIFICATE)
            Kind = 'certificates + [2] v2AttrCert, SignedData.version 3'; Vectors = 'ind-signed-data-version-3-v2-attribute-certificate' },
        @{ Name = 'token-v2-attribute-certificate-other-version-5.der'; Version = '020105'; Certs = @($V2_ATTRIBUTE_CERTIFICATE, $OTHER_CERTIFICATE)
            Kind = 'certificates + [2] v2AttrCert + [3] other { 2.999.30, OCTET STRING empty }, SignedData.version 5'
            Vectors = 'ind-certificate-choice-v2-attribute-certificate-other' },
        @{ Name = 'token-v2-attribute-certificate-other-version-4.der'; Version = '020104'; Certs = @($V2_ATTRIBUTE_CERTIFICATE, $OTHER_CERTIFICATE)
            Kind = 'certificates + [2] v2AttrCert + [3] other { 2.999.30, OCTET STRING empty }, SignedData.version 4'
            Vectors = 'ind-signed-data-version-4-v2-attribute-certificate-other' })) {
    $c = $v
    $bytes = Edit-SignedData $tokenMain { param($p) $p[0] = $c.Version; $p[3] = New-SortedSet 'a0' (@($tsaHex, $caHex) + $c.Certs) }
    Write-SignedDataToken $v.Name $bytes "token-main.der with $($v.Kind)" 'K1 (G-13, G-14)' $v.Vectors
}

$pathStandard = @{ TrustAnchor = 'cert-root-ca.der'; Path = @('cert-tsa.der', 'cert-tsa-ca.der') }
Write-TspVector 'ind-unsorted-certificates' -Case 'ind-unsorted-certificates' -Rule 'K1 (G-30)' -Expect 'Indeterminate' `
    -Reasons 'UnsortedSignedDataSet field=certificates' @pathStandard `
    -Comment 'certificates is not in DER order. The field is not signed and decodes, so the verification continues;',
        'strict DER is not met, so the result is not positive (decode_evidence_record: NonCanonicalDer).' `
    -Record (New-TspRecord -Token 'token-certificates-unsorted.der')
Write-TspVector 'ind-unsorted-crls' -Case 'ind-unsorted-crls' -Rule 'K1 (G-30), W5' -Expect 'Indeterminate' `
    -Reasons 'UnsortedSignedDataSet field=crls' @pathStandard -Embedded $embeddedReversed -EmbeddedFor $EMBEDDED_FOR_AT_GENTIME `
    -Revocation 'Good crl=crl-ca-current.der gen=crl-ca-at-gentime.der; Good crl=crl-root-current.der gen=crl-root-at-gentime.der' `
    -Comment 'As ok-archived-at-gen-time with the two embedded CRLs in reverse DER order.' `
    -Record (New-TspRecord -Token 'token-crls-unsorted.der')
Write-TspVector 'err-signed-data-version-1' -Case 'err-signed-data-version-1' -Rule 'K1 (G-13)' -Expect 'SignedDataVersion' `
    -Detail 'found=1 expected=3' -Comment 'SignedData.version 1; RFC 5652, Section 5.1 requires 3 for id-ct-TSTInfo.' `
    -Record (New-TspRecord -Token 'token-signed-data-version-1.der')
Write-TspVector 'err-signed-data-version-5' -Case 'err-signed-data-version-5' -Rule 'K1 (G-13)' -Expect 'SignedDataVersion' `
    -Detail 'found=5 expected=3' -Comment 'SignedData.version 5 without an other alternative; RFC 5652, Section 5.1 requires 3.' `
    -Record (New-TspRecord -Token 'token-signed-data-version-5.der')
Write-TspVector 'ind-signed-data-version-3-other-revocation' -Case 'ind-signed-data-version-3-other-revocation' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=crls index=0' @pathStandard `
    -Comment 'crls holds an other alternative (incomplete OCSP response) and SignedData.version 3. The content is not',
        'evaluated, so it proves no version requirement: the version is not established, not wrong.' `
    -Record (New-TspRecord -Token 'token-other-revocation-version-3.der')
Write-TspVector 'ind-signed-data-version-5-other-revocation' -Case 'ind-signed-data-version-5-other-revocation' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=crls index=0' @pathStandard `
    -Comment 'crls holds an other alternative (incomplete OCSP response) and SignedData.version 5. ers-verify',
        'decodes OtherRevocationInfoFormat but not its content, so the result is not positive.' `
    -Record (New-TspRecord -Token 'token-other-revocation-version-5.der')
Write-TspVector 'ind-signed-data-version-3-other-certificate' -Case 'ind-signed-data-version-3-other-certificate' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=certificates index=2' @pathStandard `
    -Comment 'certificates holds an other alternative and SignedData.version 3: not evaluated, so no version requirement.' `
    -Record (New-TspRecord -Token 'token-other-certificate-version-3.der')
Write-TspVector 'ind-other-certificate-choice' -Case 'ind-other-certificate-choice' -Rule 'K1 (G-13, G-14)' -Expect 'Indeterminate' `
    -Reasons 'SignedDataChoiceNotSupported field=certificates index=2' @pathStandard `
    -Comment 'certificates holds an other alternative (decoded as OtherCertificateFormat, content not evaluated) and version 5.' `
    -Record (New-TspRecord -Token 'token-other-certificate-version-5.der')
Write-TspVector 'ind-certificate-choice-unknown-tag' -Case 'ind-certificate-choice-unknown-tag' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceMalformed field=certificates index=2' @pathStandard `
    -Comment 'certificates holds an element tagged [4], no alternative of CertificateChoices, and SignedData.version is 5.',
        'The element is no evidence for an other alternative, so the version is not established.' `
    -Record (New-TspRecord -Token 'token-certificate-choice-unknown-tag.der')
Write-TspVector 'err-signed-data-version-1-unknown-certificate-choice' -Case 'err-signed-data-version-1-unknown-certificate-choice' `
    -Rule 'K1 (G-13, G-14)' -Expect 'SignedDataVersion' -Detail 'found=1 expected=3' `
    -Comment 'As ind-certificate-choice-unknown-tag with version 1: no alternative can lower the version below 3.' `
    -Record (New-TspRecord -Token 'token-certificate-choice-unknown-tag-version-1.der')
Write-TspVector 'ind-certificate-choice-other-malformed' -Case 'ind-certificate-choice-other-malformed' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceMalformed field=certificates index=2' @pathStandard `
    -Comment 'certificates holds [3] other with an OID but no otherCert, and SignedData.version is 5. The other',
        'alternative does not decode, so it is no evidence for version 5.' `
    -Record (New-TspRecord -Token 'token-certificate-choice-other-malformed.der')
Write-TspVector 'ind-certificate-choice-attribute-certificate-malformed' -Case 'ind-certificate-choice-attribute-certificate-malformed' `
    -Rule 'K1 (G-13, G-14)' -Expect 'Indeterminate' -Reasons 'SignedDataChoiceMalformed field=certificates index=2' @pathStandard `
    -Comment 'certificates holds [2] with content INTEGER 1, no AttributeCertificate, and SignedData.version 4.',
        'The element is no evidence for a v2AttrCert, so the version is not established.' `
    -Record (New-TspRecord -Token 'token-certificate-choice-v2-attribute-certificate.der')
Write-TspVector 'ind-crl-choice-unknown-tag' -Case 'ind-crl-choice-unknown-tag' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceMalformed field=crls index=0' @pathStandard `
    -Comment 'crls holds an element tagged [2], no alternative of RevocationInfoChoice, and SignedData.version is 5.' `
    -Record (New-TspRecord -Token 'token-crl-choice-unknown-tag.der')
Write-TspVector 'ind-crl-choice-other-malformed' -Case 'ind-crl-choice-other-malformed' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceMalformed field=crls index=0' @pathStandard `
    -Comment 'crls holds [1] other with an OID but no otherRevInfo, and SignedData.version is 5: no evidence for version 5.' `
    -Record (New-TspRecord -Token 'token-crl-choice-other-malformed.der')
Write-TspVector 'err-signer-version-3-issuer-serial' -Case 'err-signer-version-3-issuer-serial' -Rule 'K1 (G-16)' -Expect 'MalformedDer' `
    -Comment 'SignerInfo.version 3 with issuerAndSerialNumber: RFC 5652, Section 5.3 requires 1. Bouncy Castle refuses the',
        'SignerInfo when decoding the token.' `
    -Record (New-TspRecord -Token 'token-signer-version-3-issuer-serial.der')
Write-TspVector 'err-signer-version-1-ski' -Case 'err-signer-version-1-ski' -Rule 'K1 (G-16)' -Expect 'MalformedDer' `
    -Comment 'SignerInfo.version 1 with subjectKeyIdentifier: RFC 5652, Section 5.3 requires 3.' `
    -Record (New-TspRecord -Token 'token-signer-version-1-ski.der')
Write-TspVector 'err-sid-unknown-tag' -Case 'err-sid-unknown-tag' -Rule 'K1 (G-16)' -Expect 'MalformedDer' `
    -Comment 'The sid is tagged [1], no alternative of SignerIdentifier: the token does not decode.' `
    -Record (New-TspRecord -Token 'token-sid-unknown-tag.der')
Write-TspVector 'ok-signer-digest-not-listed' -Case 'ok-signer-digest-not-listed' -Rule 'K1 (G-17)' -Expect 'ok' @pathStandard `
    -TrEsor @("${TR_DIGEST_NOT_LISTED}2.16.840.1.101.3.4.2.1") `
    -Comment 'digestAlgorithms lists SHA-384 only, the signer uses SHA-256. RFC 5652 allows it; TR-ESOR-ERS A3.4-8 c',
        'does not, so the report names it as a hint.' `
    -Record (New-TspRecord -Token 'token-signer-digest-not-listed.der')
Write-TspVector 'ok-digest-algorithms-empty' -Case 'ok-digest-algorithms-empty' -Rule 'K1 (G-17)' -Expect 'ok' @pathStandard `
    -TrEsor @("${TR_DIGEST_NOT_LISTED}2.16.840.1.101.3.4.2.1") `
    -Comment 'digestAlgorithms is empty ("any number of elements ... including zero", RFC 5652, Section 5.1).' `
    -Record (New-TspRecord -Token 'token-digest-algorithms-empty.der')
Write-TspVector 'ind-crl-choice-other-octet-string' -Case 'ind-crl-choice-other-octet-string' -Rule 'K1 (G-13, G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=crls index=0' @pathStandard `
    -Comment 'crls holds [1] other { id-ri-ocsp-response, OCTET STRING } and SignedData.version 5. The content is no',
        'OCSPResponse; ers-verify does not decode it, as for a valid one.' `
    -Record (New-TspRecord -Token 'token-other-revocation-octet-string.der')
Write-TspVector 'ind-certificate-choice-v2-attribute-certificate' -Case 'ind-certificate-choice-v2-attribute-certificate' `
    -Rule 'K1 (G-13, G-14)' -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=certificates index=2' @pathStandard `
    -Comment 'certificates holds a version 2 attribute certificate ([2]) issued by cert-ac-issuer.der, and',
        'SignedData.version 4. ers-verify does not evaluate attribute certificates.' `
    -Record (New-TspRecord -Token 'token-v2-attribute-certificate-version-4.der')
Write-TspVector 'ind-signed-data-version-3-v2-attribute-certificate' -Case 'ind-signed-data-version-3-v2-attribute-certificate' `
    -Rule 'K1 (G-13, G-14)' -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=certificates index=2' @pathStandard `
    -Comment 'As ind-certificate-choice-v2-attribute-certificate with SignedData.version 3: the unevaluated v2AttrCert',
        'proves no version requirement.' `
    -Record (New-TspRecord -Token 'token-v2-attribute-certificate-version-3.der')
Write-TspVector 'ind-certificate-choice-v2-attribute-certificate-other' -Case 'ind-certificate-choice-v2-attribute-certificate-other' `
    -Rule 'K1 (G-13, G-14)' -Expect 'Indeterminate' `
    -Reasons 'SignedDataChoiceNotSupported field=certificates index=2; SignedDataChoiceNotSupported field=certificates index=3' @pathStandard `
    -Comment 'certificates holds a v2AttrCert and an other alternative; SignedData.version 5.' `
    -Record (New-TspRecord -Token 'token-v2-attribute-certificate-other-version-5.der')
Write-TspVector 'ind-signed-data-version-4-v2-attribute-certificate-other' -Case 'ind-signed-data-version-4-v2-attribute-certificate-other' `
    -Rule 'K1 (G-13, G-14)' -Expect 'Indeterminate' `
    -Reasons 'SignedDataChoiceNotSupported field=certificates index=2; SignedDataChoiceNotSupported field=certificates index=3' @pathStandard `
    -Comment 'As ind-certificate-choice-v2-attribute-certificate-other with SignedData.version 4: no version requirement proven.' `
    -Record (New-TspRecord -Token 'token-v2-attribute-certificate-other-version-4.der')
Write-TspVector 'rev-key-compromise-other-revocation' -Case 'rev-key-compromise-other-revocation' -Rule 'G5, K1 (G-14)' `
    -Expect 'CertificateRevoked' -Detail 'index=0' -Reasons 'SignedDataChoiceNotSupported field=crls index=0' `
    -Comment 'As rev-key-compromise with token-other-revocation-version-5.der: the revocation of x0 on the built path is',
        'proven, so Revoked takes precedence over the reason for the unevaluated other alternative.' `
    -Current @('crl-ca-current-revoked-tsa-key-compromise.der', 'crl-root-current.der') `
    -Revocation "Revoked KeyCompromise date=$REVOCATION_DATE crl=crl-ca-current-revoked-tsa-key-compromise.der; Good crl=crl-root-current.der" `
    -Record (New-TspRecord -Token 'token-other-revocation-version-5.der')
$atsOtherRevocation = New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-other-revocation-version-5.der')
Write-TspVector 'ind-renewal-other-revocation' -Revocation 'none' -Case 'ind-renewal-other-revocation' -Rule 'S2, K1 (G-14)' `
    -Expect 'Indeterminate' -Reasons 'SignedDataChoiceNotSupported field=crls index=0; RenewalNotSupported chains=1 timestamps=2' `
    -Comment 'As ind-renewal with token-other-revocation-version-5.der as the second archive time-stamp: the reason of',
        'step 1 is kept when S2 ends the verification.' `
    -Record (New-Record -Chains (New-Chain $atsMain, $atsOtherRevocation))

# ---------------------------------------------------------------------------
# TR-ESOR hints (the embedded CRL hints follow from each vector in
# Write-TspVector). New artefacts follow all earlier ones.
# ---------------------------------------------------------------------------
# A signingTime attribute (signed, so the token is signed again) and unsigned attributes.
$SIGNING_TIME = '2026-06-01T12:00:00Z'
Write-VariantToken 'token-signing-time.der' -TokenArgs @{ SigningTime = $SIGNING_TIME } `
    -FactArgs @{ SignedAttrs = "contentType, signingTime $SIGNING_TIME (UTCTime), messageDigest, signingCertificateV2 (certHash SHA-256 of cert-tsa.der, issuerSerial)" } `
    -Rules 'K2 (G-10, an attribute outside the TR-ESOR profile)' -Vectors 'ok-signing-time'
if (-not $mainSigner.StartsWith('3082') -or -not $mainSigner.Substring(8).StartsWith('02010130')) { throw 'token-main.der: unexpected SignerInfo header' }
$unsignedAttributes = New-Tlv 'a1' (New-Attribute '060488371e03' '0500')   # [1] { 2.999.30.3: NULL }
Write-SignedDataToken 'token-unsigned-attributes.der' (Set-TokenSigners $tokenMain @(New-Tlv '30' $mainSigner.Substring(8), $unsignedAttributes)) `
    'token-main.der with unsignedAttrs = { 2.999.30.3: NULL } after the signature' 'K2 (G-10, unsigned attributes)' 'ok-unsigned-attributes'

Write-TspVector 'ok-crypto-infos' -Case 'ok-crypto-infos' -Rule 'S1 (G-03)' -Expect 'ok' -TrEsor @('CryptoInfosPresent') `
    -Comment 'token-main.der; the record carries cryptoInfos (one attribute 1.2.3.6). RFC 4998 allows it; TR-ESOR-ERS',
        'A3.3-1 b says it should be absent, so the report names it as a hint.' `
    -Record (New-Record -Algs @($ALG_SHA256) -CryptoInfos (New-Tlv 'a0' (New-Attribute '06032a0306' '020101')) `
        -Chains (New-Chain (New-Ats -NoAlg -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der'))))
Write-TspVector 'ok-ats-attributes' -Case 'ok-ats-attributes' -Rule 'S1 (G-04)' -Expect 'ok' -TrEsor @('ArchiveTimeStampAttributesPresent') `
    -Comment 'token-main.der; the archive time-stamp carries attributes (one attribute 1.2.3.4). TR-ESOR-ERS A3.3-4 b',
        'says they should be absent.' `
    -Record (New-Record -Algs @($ALG_SHA256) -Chains (New-Chain (New-Ats -NoAlg -Attributes (New-Tlv '31' $attrA) -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der'))))
Write-TspVector 'ok-signing-time' -Case 'ok-signing-time' -Rule 'K2 (G-10)' -Expect 'ok' `
    -TrEsor @('SignedAttributeNotInProfile oid=1.2.840.113549.1.9.5') `
    -Comment 'The token carries signingTime, which TR-ESOR-ERS (Note 8 of A3.4) does not want besides content-type,',
        'message-digest and signingCertificateV2.' `
    -Record (New-TspRecord -Token 'token-signing-time.der')
Write-TspVector 'ok-unsigned-attributes' -Case 'ok-unsigned-attributes' -Rule 'K2 (G-10)' -Expect 'ok' -TrEsor @('UnsignedAttributesPresent') `
    -Comment 'The signer carries unsigned attributes, which TR-ESOR-ERS A3.4-8 f says should not be used.' `
    -Record (New-TspRecord -Token 'token-unsigned-attributes.der')

# The embedded CRL hints with an embedded CRL that does not cover every reason; the cryptoInfos
# and attributes hints also under S2 and S3 (TR-ESOR-ERS A3.6-4 requires a warning before the abort).
$tsaOnlyCrls = Set-TokenCrls ([Convert]::FromHexString((Get-ArtefactHex 'token-certificates-tsa-only.der'))) @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der')
Write-Artefact 'token-certificates-tsa-only-crls-at-gentime.der' $tsaOnlyCrls `
    -Facts @('kind: token-certificates-tsa-only.der with crl-ca-at-gentime.der and crl-root-at-gentime.der in the unsigned crls field of SignedData',
        $SIGNED_DATA_NOTE) `
    -Rules 'W1, W5 (G-09/G-22: embedded CRLs, path over cert-tsa-ca-cdp-reasons.der)' -Vectors 'ind-embedded-crl-reasons-not-covered'
Write-TspVector 'ind-embedded-crl-reasons-not-covered' -Case 'ind-embedded-crl-reasons-not-covered' -Rule 'W1, W5 (G-09, G-22)' `
    -Expect 'Indeterminate' -Reasons 'RevocationReasonsNotCovered index=1' `
    -Comment 'As ind-crl-reasons-not-covered with the CRLs of issuance embedded: the embedded root CRL is usable for x1',
        'but covers only the reasons of its distribution point, so the hint names the missing reasons, not missing data.' `
    -Extra @('cert-tsa-ca-cdp-reasons.der') -Path @('cert-tsa.der', 'cert-tsa-ca-cdp-reasons.der') -TrustAnchor 'cert-root-ca.der' `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only-crls-at-gentime.der') `
    -Embedded $EMBEDDED_AT_GENTIME -EmbeddedFor @{ 'crl-ca-at-gentime.der' = '0'; 'crl-root-at-gentime.der' = '1 some' } `
    -Revocation 'NotEvaluated; Unknown RevocationReasonsNotCovered index=1 crl=crl-root-current.der gen=crl-root-at-gentime.der'
$atsAttributes = New-Ats -NoAlg -Attributes (New-Tlv '31' $attrA) -Lists $lists5 -Token (Get-ArtefactHex 'token-main.der')
$cryptoInfos = New-Tlv 'a0' (New-Attribute '06032a0306' '020101')
Write-TspVector 'ind-renewal-crypto-infos' -Revocation 'none' -Case 'ind-renewal-crypto-infos' -Rule 'S2 (G-03)' -Expect 'Indeterminate' `
    -Reasons 'RenewalNotSupported chains=1 timestamps=2' -TrEsor @('CryptoInfosPresent') `
    -Comment 'As ind-renewal with cryptoInfos: the hint is given although S2 ends the verification.' `
    -Record (New-Record -CryptoInfos $cryptoInfos -Chains (New-Chain $atsMain, $atsMain))
Write-TspVector 'ind-renewal-second-ats-attributes' -Revocation 'none' -Case 'ind-renewal-second-ats-attributes' -Rule 'S2 (G-04)' `
    -Expect 'Indeterminate' -Reasons 'RenewalNotSupported chains=1 timestamps=2' -TrEsor @('ArchiveTimeStampAttributesPresent') `
    -Comment 'As ind-renewal; only the second archive time-stamp carries attributes, and every one is examined.' `
    -Record (New-Record -Chains (New-Chain $atsMain, $atsAttributes))
Write-TspVector 'ind-encryption-info-crypto-infos' -Revocation 'none' -Case 'ind-encryption-info-crypto-infos' -Rule 'S3 (G-03)' `
    -Expect 'Indeterminate' -Reasons 'EncryptionInfoNotSupported' -TrEsor @('CryptoInfosPresent') `
    -Comment 'As ind-encryption-info with cryptoInfos: the hint is given although S3 ends the verification.' `
    -Record (New-Record -CryptoInfos $cryptoInfos -EncryptionInfo $encryptionInfo -Chains (New-Chain $atsMain))
Write-TspVector 'ind-encryption-info-ats-attributes' -Revocation 'none' -Case 'ind-encryption-info-ats-attributes' -Rule 'S3 (G-04)' `
    -Expect 'Indeterminate' -Reasons 'EncryptionInfoNotSupported' -TrEsor @('ArchiveTimeStampAttributesPresent') `
    -Comment 'As ind-encryption-info with attributes in the archive time-stamp.' `
    -Record (New-Record -EncryptionInfo $encryptionInfo -Chains (New-Chain $atsAttributes))

# ---------------------------------------------------------------------------
# RSASSA-PSS, SHA-1 and SHA-224 and RFC 8933 (signature hash
# = signer digest). Hash identifiers carry NULL parameters as in RFC 4055, Section 2.1, unless
# stated. New tokens follow all earlier ones; the assembled ones use the TSTInfo serial 0701.
$OID_PSS = '06092a864886f70d01010a'      # id-RSASSA-PSS 1.2.840.113549.1.1.10
$OID_MGF1 = '06092a864886f70d010108'     # id-mgf1 1.2.840.113549.1.1.8
$OID_UNKNOWN_HASH_3 = '060488371403'     # 2.999.20.3 (example arc)
$OID_UNKNOWN_MGF = '060488371404'        # 2.999.20.4 (example arc)
$PSS_HASH_OID = @{ SHA1 = '06052b0e03021a'; SHA224 = '0609608648016503040204'; SHA256 = $OID_SHA256; SHA384 = $OID_SHA384
    SHA512 = '0609608648016503040203' }
$PSS_HASH_OID['SHA3-256'] = '0609608648016503040208'   # 2.16.840.1.101.3.4.2.8, parameters absent (RFC 9688)
$PSS_HASH_LEN = @{ SHA1 = 20; SHA224 = 28; SHA256 = 32; SHA384 = 48; SHA512 = 64; 'SHA3-256' = 32 }
$ALG_SHA224_RSA = '300d06092a864886f70d01010e0500'   # sha224WithRSAEncryption, NULL
$ALG_RSA_ENCRYPTION = '300d06092a864886f70d0101010500'

# saltLength as a DER INTEGER (0 to 255).
function New-SaltHex([int]$Salt) {
    if ($Salt -lt 0 -or $Salt -gt 255) { throw "Salt $Salt outside 0..255" }
    New-Tlv '02' $(if ($Salt -ge 0x80) { '00{0:x2}' -f $Salt } else { '{0:x2}' -f $Salt })
}
function New-HashId([string]$Hash, [switch]$Absent) {
    if ($Absent) { New-Tlv '30' $PSS_HASH_OID[$Hash] } else { New-Tlv '30' $PSS_HASH_OID[$Hash], '0500' }
}
# id-RSASSA-PSS with RSASSA-PSS-params made of the given fields (hex TLVs, in order).
function New-PssAlgId([string[]]$Fields) { New-Tlv '30' $OID_PSS, (New-Tlv '30' (-join $Fields)) }
# The DER fields of RSASSA-PSS-params (RFC 4055, Section 3.1): a field with its DEFAULT value
# (SHA-1, MGF1 with SHA-1, salt 20) is omitted, the trailer field always.
function New-PssFields([string]$Hash, [string]$MgfHash = $Hash, [int]$Salt = $PSS_HASH_LEN[$Hash], [switch]$Absent) {
    $fields = @()
    if ($Hash -ne 'SHA1') { $fields += New-Tlv 'a0' (New-HashId $Hash -Absent:$Absent) }
    if ($MgfHash -ne 'SHA1') { $fields += New-Tlv 'a1' (New-Tlv '30' $OID_MGF1, (New-HashId $MgfHash -Absent:$Absent)) }
    if ($Salt -ne 20) { $fields += New-Tlv 'a2' (New-SaltHex $Salt) }
    , $fields
}
function Get-Hex([byte[]]$Bytes) { [Convert]::ToHexString($Bytes).ToLowerInvariant() }

# RSASSA-PSS signatures (RFC 8017, Section 8.1) under Key: message hash Hash, MGF1 over
# MgfHash, a salt of Salt octets. The salt is random, so each signature was made once with the
# pinned OpenSSL and is embedded below under its name; every run checks it with OpenSSL
# against the public key and the signed data (and, in the profile's form, also with .NET). A
# missing or failing value is replaced by a new signature, and the run fails at the end of this
# section, listing the values to embed.
$PSS_SIGNATURES = @{
    'cert-tsa-pss-sha224.der' = 'i/1cPQlCY3EUf5/dpfbX/1wWHuUvd1P1/Hdyjc6/nGMTbxTEunJTeGcNQDjWOTmO45exPEsdEbQvG9exv/3AzdzcNDfeZSIYy7iJ3mwxCgmmij3Y9iiKWqN+Um+7f+Tejku59lUGoEZ7BEVTMOKUxexxJukInlBFwHtFNQI8/BQWdDqb44Fz43kc3tRlVs3c4pWclu33AL3Zyd7bAiDC3/Ni+sbO6aUmJQsv4Hud15zcwKpbRHygRztR34CU7OtgsVZGrW922Ql49oSq296QOPmG/4N+2DtFmK2j9exaU4k4enJTXozupZy5BnaQmzommZkau+Mkn446AWbNlpegWQ=='
    'cert-tsa-pss-salt-20.der' = 'CyGhEcteUFiNeCgDrZYDMYLFVVVgSR6ei/4SlMVw6/lBqaIlg/QNPUebmdWJx1UJSQVO4AmutUkm25ikQYEoZOFXOaIOdxpbhJOTOoPNzzLNRjOvxVKPdiLgpV8STpvfjiFeWG9lCZDDvrc5cBinSHxnprsWqGQoJvEfR0xm9csEfNbNUPLg5KoK3+GA+wwwcYSa92Oo6g2jQtsPZP3rXSC3rrMrEvg7QQu/aQ/Lhk+afQdGCNaa7ZdipGVFDrV6+Ixvf35yrw1OKrM2gIz6P+svPS314MqM7hnfnb0AWixuXVQWIbbvUITQm2IWKti41fPS1kX7eFTSwjfu1iBxmg=='
    'cert-tsa-ca-pss-sha224.der' = 'dFKM5DqDt3DdtroFhul0QofB7fqpNz6MLDv9vTPf01jLAwGYoC61rCLxVlGqZAeKNG6aahmfBB1jP12A197fSIWQr77uy96NN5cGSx6GibpPMKqE3sU7Sq63G3yFYooTEJkV+ED2AHqP73zB+q20tMSR6rhfx0AZYILbyKHZI+/zfl8qMM2y8Nzfkx5+N3dlGF8IOFTHvNF1cRpF/wF4kSngKFehEuw/gP9iLGu8IDj3xgAmsJNlNDgzqC50iHiPEVyD2G8Vwvr8NuFvu2ivz3z/KMOBTdUcc3s/PVlE97KYzI2duov4gj3rYrg0uTI3bhuI7YJcV0aRFuBJvQOhqA=='
    'cert-tsa-ca-pss.der' = 'ii0EYxtfNs32y/sWKXCNh/syNycMz5xfS79lJbCoEN0rwbeTx44XjLkuoXqP2pbVHnqBziwGA4I00J0gCd+TTcdsZ1mOZVaPrMxvynKLv1+eJ91H6FFvv1Lw7+aFKOajZGNyVrv8ourX/k8YJEhVQBPW6yWVeX5LZWjtzo2kEcVWOwUjqsMtznWbIsP+zRX0nlWW1B99XNN4h3eTBAB16TWDTK1MtBAAW39IqqM0eFN95MK1E3WH0w4RRiwEbrcDq0LBnDuveetV6aCLAPBYxs7a8IdaPIMIiqpu1OJ4XeE4PApQwf0CVxD46lQeGxaQvBjR5YuY4U3xWztzX8IbkA=='
    'cert-root-ca-pss-key.der' = 'm5uY+Vwk+9XZlIk1zLS0LyD0U8jm6JVIbQny2Li0DbelNEvvXMkUlUVUz1ZDZpsH8e8d0rRf1/ziWQUIzle7BwzgqVhhbO7CwyAzG3riWX+scmpkkEnbqpHzb+KpYMYtaHwPSW4cXWl4wIXYK6sx77JkIVEopT/Eig7g0slULn9Gz8gfXdKOUw/CJomfZaz2G447pxZTxOXQHVYOXSz9ohCwhjlYextiGJGyq6xybQayf9tsbwEO3A4lG1U7WXC0MQDI+E1WbaWPwCVT3el2qIH9iNoUMjqtirO/glkEWK1vGyHzj+DTBeCWGu336nL4m9p5Bvf7ymzBdxSh4QrMcw=='
    'crl-ca-current-pss.der' = 'c8H6ujY/XVLZ82LX7zGNYXWS3DJgndrIBGZj2U4Bfp55QKKqZI4H8ormHa8tg5qSrs0TfRQ6mJMXGsOARtom9O+WPRsxaRpvwrm907onnBUFqyh9FVMSlGLgkOLsSw6PnK4OxZXEp6nF/1K8f5cbPGq++aUQc9p8VXErcVAg3yAe7b8lSRfW/W7qtcTqsSQ0Yke7oGlwbA8EMjBpuAvxU+dtqVL03u2oZP0KDahpkP3T9+c5WN+75DIkfzMsnE9WNxYkZbNKLE11+jYd5lGzXqejM/ybsV18yThBNXqr5h8ScleXpQQ1BaTssCfJHOCWQ0qVc5wRinKrivR6IAldag=='
    'crl-ca-current-pss-sha224.der' = 'YFEviDoT5OAytf45LPkqovf7L/ymjTSb8A6/7Pxp9hGsCHzmwQwvte1mJjybSdYTDD9aKnWLs6hwK2QGZtfhxoA3owV+GY37OMZsA6Dn1IGrjuqKMVFrzLM5lwFFMzZswfnfaldp8RgBMBRLGXveWCL0ccRj/bxGgCt2wC0PQsHy460E5hHtYjmFc/1dCuzBfqkvwUOTC2zbc8pDe7cskJS7bqH7oyQZ3lI/HBSy4qznFl2J1Hvkavt84oF2aZLE/tIaaEoaW9v/zHd+5hPQQr7Q49y4zya+7Q6k7Yp+KdSmi9x7E42VBOrIFzmWwGNpyeWjX0Zo6FxKpP8Nz5oXIQ=='
    'token-pss-sha256' = 'N5AWszrfHdTzXCjswXbuAF5cTu8eixtKNAPDneM9wHDUBW7bNnNVKi5TcY0BDndsMPhmUiyIV1cGWC4LKf3VoL3gl2x0UPuOrvX++UY1c0Yo7qYs8LTR0WetyzHNz+kySEwNuBzrdGF0rXG/3phOyturHEPMIB5C+w2ubmGyJnxX9YExIpXAlbqaB1RHsSzXoc7GthKhmN1ZH3mU72ba8GK3rS/k6CBQ/ZIvQJOxwduptqG1k+4ltPHXAqrC6zqOf5mZzJOmClgZK4J2XbRrpID02g1wEt6Y+JL/6SuiN4cvRkbwLZjQsCbOa2mB1Sd/6lKcezWT9al3L1P9k/Xf+A=='
    'token-pss-sha384' = 'eZOK1G39bJIcKF2en/XyL0uTuLsk4EJ3k932amu4ITetvWcX+0lzd6Gj2LZKugQJiEKsukUNX1fv50VNr1u0y2L0c+2b5QAbvu1FhbQdziDSJRhd5LshGhyyjjKq7lZikXtnHzKGQmjB2Pc/Ve9Joeyej6U3VE0l4eRJ6nm+EqZcNAYE96nN6Tmx19+FD9qFtClKjkHYk/dzZ+ucEkAFD8WIsEs+5kD9TFVho6KS66yxc26DXVoy58XH4E+/cJAGLoHMI+pEW5OyDH8LfDJROfEbXGIF28s5kePOmVIoMMITXlWcfHz06KiEMzL3tO0NkL98S59wnXySxbJEZd31Aw=='
    'token-pss-sha512' = 'eo1866O0pTCBVs86fedXhqWZVDvbP3twAqYBSTvLQxu0SfUP0yNQNImeJpDEB7k0MJpqjooT3riIFvYxlEFE+4pSlQXTZ2L9sBcsEfwVBXQfkmLEJM+S3CSC15i0DnF/JgMk7x3jmFx/uMmIYHB8H2b3iRcETlQdyi98B67Gj8otjoRWWlcsCQ8C/4pvbJitCIMucV8AioBu23VPjKnYolBFkcwzepc1L3DFL9m07MnUjQfdA693D3Xuy6Jb4xp6Pv31KKdenwKE6z2Hc7sOHM/kv95ao8On/tlO7+WIy/gwA4rS7S1AD96MnwU0rwYJr+QsfQlGdeOClOjhrZf14Q=='
    'token-pss-sha224' = 'WrL+u1bX2GtRLNSySaSwjgdQr/wisEUIQJ3JxadL2gAQ9GbKqt6l0aooa+YkqWDIilajD1kMYOUp6WNDgCFqpwq1Ma3wyETdE3M9gojLt8B6rPHZ82kV0pAd/AflVqWISk47RbpkwU3yw+1ub4rnHS7yLqVXw/pVaf0bbvHb67ie4Hu8XtEN5cTV6QmkkTdfb3i7o4LSwoCuXlUMNc7GxD/uzfyQVra16koXbD4VYdTdYUJ/LfASMtXXFRLuE6U4oHpAaoLz+Lk7olAGDU6Gap6NG7ApvLli7I4pewATXmOS74wlaqPELW0eagt6DAxsI9HQw6iwAI6evFmsQzsJUg=='
    'token-pss-sha1' = 'kXrbO2Kw/mr6318kGvo/1KE+lBacI1nyiSYVN3a6VxqjJK4WCCS8HT2hHraqyFWGeZLbWVbaOvUm+Bq/fgNWfv87kmLqg/+jUaJrknRWW60LW+NqKAqvy1SDnRtEtyDmLDhGQ3W988K61mAwUzuEP3/mP4NNDXvdrwCiwe+obliVFtHLjz6MaxaSkX5YcJ/FUyR+WvSE7gAqBrqZR6Tm1oOP+dqEQ4tXrZ2UlbV87K9vMoi6jeOjkxHQEPkSkfS/hIj2iVMsZoqoxg/2HBnoSbv8GORxhBOBRhWz10Lirt/J6LL3Fnqw6MTAa2uexnTbFk3h4LVuUBK7IpQGnzObsg=='
    'token-pss-salt-20' = 'MZPttCuBFLlmBd5jFv2FOey7zEkwFW81OcQjva314MYDfNxdXGmKzKO7UzkMTRq7pGvqMIrxrVHe4AutwZC8zs/sjgJScOymmkoSnA+bucs//7BU6ysEmO1wZ5KD9UhcWsI/YnctRSrsD9xnM45mZB6aYQlfllvnaXoGX+c7h7AicFs358HSjnqiCeEBvsN1Q2CN8j7kx4AFqKT11Wzn7DhlX9vEjUhS1AIlDN9yN5aCR9ysjivAdyr+RK/R3ipNx0UVrPZ7jgWHd0mUHlW1P40wjYCeUSa0gHLfpbb90MqsYenMb6Hu5AaU9A0RRyEdlwuMbjdJyiQ8BUPYGCc0pQ=='
    'token-pss-mgf1-sha512' = 'cjcDPgDhOnmpMwrhrWJz9UeVaFB25+hgo5cO4X7iBqSKJVne6Iinck/5/dpaTgmD6E1WM3kMPZlrIv+K/wfBzd8Qs2yOurpea8zLBRCAobqBoAp1OBRTL+E7Dij9GizcmJfZKGICOBHuakyC7BstcCwR0GB7ZcRZleG31YyvP+uxT+noziYXojsr9Ng8wxF7iV1THuv4rorBspkFtQ7/b/gzQdOlEpUv+i9fWY65nv94aEMF5l3shHs6v4r0F3FF1omJgAJ43qvsPfvINVx0w2gubHBMPDeVM6KJ7LmNfLU5KPnXrFNOovo3Agbis9LhHLDDdzUiGPiEfPn9/d81ng=='
    'token-pss-sha256-digest-sha384' = 'UIvyssRcg+vSgK5NjpstB7vnQHpqj5GenJca/MRN56g/6Uj3+4Af3UZLF91mK75lekBKjsEDELfUVonKNMbH5UctRYQJdZG0H5G9iqkOlirufs5p3im3KsuwpUVQshMeIfKxgV7KsWtoWwlZnNXxC4X8PyKSAxrHPf9SeeZ1MnGMVBANhw4Tavkyfr/CyDzA3wRJA1OV1TXDHNWVSw22KX6/D4C3ajM7XDL4DtSyG4F8Uw+KEFHpyecn/JWsTdkNCF6Q5HYvdaWditFjy4F0VYmq8orLaKmx6fPuf/2MCPMnPEnjLguzQQA3EYz01+HCWxlSUlGQhE60ALdkZ97NtQ=='
    'token-tsa-pss-key' = 'AQvsTEkPwFsMVsoI2CKbnt5UspFXJa2paGRx5kR5+ULLX+XlihuJjCqLIi7DAzrEuaVSRybXRzHDhk15/zpl6PJ1TBOip/3mjAE/N9RBcjQoWYgOAZ9NtKEx+OXMgq+DRLC6VXPXzXkSNr5DZkw9x4SDJL6poEiF+VAD8SF61RNitcx8XUMe3uiQ8PH1v5HKa3wADvF3nLtLOmlsihff87HQgPEh4sQkFpNlvgANj3nFbYeFtbDL2N+URGHNeIO3v6lj5fyGiwn0TrwjmH9C5qubat6ttXevegTZ5v00DMOBexDizFBGbbLXvidGDyj/0QrgTPO+oO9OIgrDXeZdQQ=='
    'token-tsa-pss-key-parameters' = 'jHl7ol5Btw1/CyN4tp2Fjl738+5Q8UdSIbOOSpaS8IBmjA1Fvl0+i0dv+mCrhJyFcQlZX7SM5frEaTAqEtaQ/qU/MuZk6haSIQayUQfc8GK3qctoGf4dZA2g5ysYrh5p+wMYsua1uXkm5AM8uhxiR3/O74AHiGridog3zTH8o3pny4bVhm39le0jU9MfvGAgm15Lce6YaHV3EjjYZ0zDfpF7ILqD7Ybz9kE2Bg5Y0k9XrkB1oCbOsLuY6NAaKlv0QwlpNw6Iofc2C1JvU6zKNwU13HMUWx+xHIUpxoA6lpcz+MbAkuKecvhs7yVwZkTcnV/sDGVl3QZt9hARVSIVMQ=='
    'token-pss-salt-31' = 'aYwAqZl8hhw8PbKbT9okIS+DK6g5wJquH6BphtGcmBZ4jUT/hvOk/UtS+fWrNBDxNjMDaemJcEJP4YcKmlZzluLN/REybytwqwtjD1QXoE5rZvA1vgTzFyW3w0OULBMQzyhB9tz5Br/RD6ikkYzHVbvY7lZGJqXa3El3GYvfuvDVaTjZuVTZAZAep+kjxFfg7cEvnslUPsLI8XEivmgQN8/8ODyNCzjS8Z2mYtoO105WDSEu0QP1djmkd0iV2/tAbAf4Fw8G+c0CxnVUSDDhwIMv29sl8U64BWlS29WocTbfsfF15H8i8c/iX69fjVK+rPQEemwu1vj7Q6qG6+lq4Q=='
    'token-pss-salt-222' = 'OxzvU4DUYo9q7//JM1Rxx621HZazh9kpAKA94xG/NP7+T7EomVjXCOwX9RDwmlZQYZ31W8XyWEC0wh6C+XqFJH2MgB5ZR3+m/R6Ek5fj5Z9qIP0ftX7kCtFJ895IViyA2gNZ4Gz43Woc0KKiz5dUOGN+9HORYcqzw9+3eGjdG15j43FttNz1IJf9kd5Yoduf9a+nM7OfaCbuaC58kQpSyGrQtuboOvhnT54HhfStzqPbbpSLc508GpkBkEy/yvtrPrxKEpsn89i5F//WOAhr7WSRoNg0ldd8oIROvetQFW1w+eJSZAl1GoQYscls7IKDOQ67eu0Jd318ZVeTwDZflQ=='
    'token-pss-sha3-256-digest-sha256' = 'Fm+WPwdPaLrzh1TAX16D3VWUOBJPsMoWWVvptIKFhsVnd+UXj2mZ1v4RmtFhfbJFCogfZE5UY1y5X/e4sRswGzCbGaAND1Ues0wJu6DSyBBq7B1y9oa9auppg6jjf/PhFIiWg9lYsuyCyWzhp5dG2om1A8bt4IhmTuVRKQekw9ZrPk0MmrXYoQmQl6T2xzTMD1pYva+RddqDlzdjH2bvNYX9dGvNaSXH9EcKntPzIw/kE+b5rrklflTj7kYgRTYbV6Zxf21aXbcqBjANby1ilkztERZAMVwGkBb8/G5zIrGJSYuvLZ5O+muzkadgoWA6C2mbfpUUVkUaB4RA1G6+8A=='
}
$pssNew = [System.Collections.Generic.List[string]]::new()
function Get-PssSignature([string]$Name, [byte[]]$Data, $Key, [string]$Hash, [string]$MgfHash = $Hash, [int]$Salt = $PSS_HASH_LEN[$Hash]) {
    $options = @('-rawin', '-digest', $Hash.ToLowerInvariant(), '-pkeyopt', 'rsa_padding_mode:pss',
        '-pkeyopt', "rsa_pss_saltlen:$Salt", '-pkeyopt', "rsa_mgf1_md:$($MgfHash.ToLowerInvariant())")
    $signature = $null
    if ($PSS_SIGNATURES.ContainsKey($Name)) {
        $embedded = [Convert]::FromBase64String($PSS_SIGNATURES[$Name])
        $valid = Invoke-OpenSsl (@('pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', 'key.der') + $options +
            @('-in', 'data', '-sigfile', 'signature')) -Check `
            -Inputs @{ 'key.der' = $Key.ExportSubjectPublicKeyInfo(); 'data' = $Data; 'signature' = $embedded }
        if ($valid) { $signature = $embedded }
    }
    if (-not $signature) {
        $signature = Invoke-OpenSsl (@('pkeyutl', '-sign', '-keyform', 'DER', '-inkey', 'key.der') + $options +
            @('-in', 'data', '-out', 'signature')) -Output 'signature' `
            -Inputs @{ 'key.der' = $Key.ExportPkcs8PrivateKey(); 'data' = $Data }
        $pssNew.Add("    '$Name' = '$([Convert]::ToBase64String($signature))'")
    }
    if ($Hash -in @('SHA256', 'SHA384', 'SHA512') -and $MgfHash -eq $Hash -and $Salt -eq $PSS_HASH_LEN[$Hash] -and
        -not $Key.VerifyData($Data, $signature, [Security.Cryptography.HashAlgorithmName]::new($Hash),
            [Security.Cryptography.RSASignaturePadding]::Pss)) {
        throw "The RSASSA-PSS signature $Name does not verify with .NET"
    }
    Write-Output -NoEnumerate $signature
}
# RSASSA-PKCS1-v1_5 under Key with the pinned OpenSSL (for SHA-224, which .NET lacks).
function Get-OpenSslPkcs1Signature([byte[]]$Data, $Key, [string]$Hash) {
    Invoke-OpenSsl @('pkeyutl', '-sign', '-keyform', 'DER', '-inkey', 'key.der', '-rawin', '-digest', $Hash.ToLowerInvariant(),
        '-in', 'data', '-out', 'signature') -Output 'signature' -Inputs @{ 'key.der' = $Key.ExportPkcs8PrivateKey(); 'data' = $Data }
}
function Get-OpenSslDigestHex([byte[]]$Data, [string]$Hash) {
    Get-Hex (Invoke-OpenSsl @('dgst', "-$($Hash.ToLowerInvariant())", '-binary', '-out', 'digest', 'data') -Output 'digest' -Inputs @{ 'data' = $Data })
}

# Signed X.509 structures (certificate or CRL) with another signature: split into tbs,
# signatureAlgorithm and signatureValue (hex); edit the TBS, replacing the unique occurrence of
# each Old by New (pairs, Old first; the TBS length follows); sign the TBS again.
function Split-Signed([byte[]]$Der) {
    $reader = [System.Formats.Asn1.AsnReader]::new($Der, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
    $parts = @(1..3 | ForEach-Object { Get-Hex $reader.ReadEncodedValue().ToArray() })
    $reader.ThrowIfNotEmpty()
    , $parts
}
function Edit-Tbs([string]$Tbs, [string[]]$Pairs) {
    $reader = [System.Formats.Asn1.AsnReader]::new([Convert]::FromHexString($Tbs), [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
    $content = ''
    while ($reader.HasData) { $content += Get-Hex $reader.ReadEncodedValue().ToArray() }
    for ($i = 0; $i -lt $Pairs.Count; $i += 2) {
        $null = Get-Offset $content $Pairs[$i]
        $content = $content.Replace($Pairs[$i], $Pairs[$i + 1])
    }
    New-Tlv '30' $content
}
function Join-Signed([string]$Tbs, [string]$AlgHex, [byte[]]$Signature) {
    Write-Output -NoEnumerate ([Convert]::FromHexString((New-Tlv '30' $Tbs, $AlgHex, (New-Tlv '03' ('00' + (Get-Hex $Signature))))))
}
# A structure from .NET (sha256WithRSAEncryption) signed again by Key with RSASSA-PSS in the
# DER form of New-PssFields; -Pairs edits the TBS further.
function ConvertTo-PssSigned([string]$Name, [byte[]]$Der, $Key, [string]$Hash, [int]$Salt = $PSS_HASH_LEN[$Hash], [string[]]$Pairs = @()) {
    $tbs = (Split-Signed $Der)[0]
    $alg = New-PssAlgId (New-PssFields $Hash -Salt $Salt)
    $tbs = Edit-Tbs $tbs (@($ALG_SHA256_RSA, $alg) + $Pairs)
    Join-Signed $tbs $alg (Get-PssSignature $Name ([Convert]::FromHexString($tbs)) $Key $Hash -Salt $Salt)
}
# The subjectPublicKeyInfo of Key with the algorithm AlgHex in place of rsaEncryption: the pair
# (old, new) for Edit-Tbs.
function Get-SpkiPair($Key, [string]$AlgHex) {
    $spki = $Key.ExportSubjectPublicKeyInfo()
    $reader = [System.Formats.Asn1.AsnReader]::new($spki, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
    if ((Get-Hex $reader.ReadEncodedValue().ToArray()) -ne $ALG_RSA_ENCRYPTION) { throw 'Expected an rsaEncryption key' }
    @((Get-Hex $spki), (New-Tlv '30' $AlgHex, (Get-Hex $reader.ReadEncodedValue().ToArray())))
}
function Import-Certificate7a([byte[]]$Der) { [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificate($Der) }

# Certificates. x0 variants issued by the TSA CA (key and extensions of cert-tsa.der), x1
# variants issued by the root CA (key, name and extensions of cert-tsa-ca.der).
$PSS_PROFILE_FACT = 'id-RSASSA-PSS (SHA-256, MGF1 SHA-256, salt 32; NULL hash parameters)'
$tsaPssSha224 = ConvertTo-PssSigned 'cert-tsa-pss-sha224.der' (New-TsaVariant -Serial ([byte[]](0x10, 0x70))).RawData $caKey SHA224
Write-Artefact 'cert-tsa-pss-sha224.der' $tsaPssSha224 `
    -Facts (Get-CertFacts 'certificate, x0 variant with the key of cert-tsa.der, issued by cert-tsa-ca.der' $TSA_NAME '1070' $x0Validity `
        'RSA-2048 (key of cert-tsa.der); signature: id-RSASSA-PSS (SHA-224, MGF1 SHA-224, salt 28), signed with OpenSSL; signature embedded in generate.ps1' $X0_STANDARD) `
    -Rules 'Z1, P1 (RSASSA-PSS with SHA-224, which Bouncy Castle verifies: the profile refuses the built path)' -Vectors 'ind-path-rsassa-pss-sha224'
Write-VariantToken 'token-tsa-pss-sha224.der' -TokenArgs @{ SignerCert = (Import-Certificate7a $tsaPssSha224) } `
    -FactArgs @{ SignerFile = 'cert-tsa-pss-sha224.der'; Certificates = 'cert-tsa-pss-sha224.der, cert-tsa-ca.der' } `
    -Rules 'Z1, P1 (RSASSA-PSS with SHA-224 in the path)' -Vectors 'ind-path-rsassa-pss-sha224'
$tsaPssSalt20 = ConvertTo-PssSigned 'cert-tsa-pss-salt-20.der' (New-TsaVariant -Serial ([byte[]](0x10, 0x71))).RawData $caKey SHA256 -Salt 20
Write-Artefact 'cert-tsa-pss-salt-20.der' $tsaPssSalt20 `
    -Facts (Get-CertFacts 'certificate, x0 variant with the key of cert-tsa.der, issued by cert-tsa-ca.der' $TSA_NAME '1071' $x0Validity `
        'RSA-2048 (key of cert-tsa.der); signature: id-RSASSA-PSS (SHA-256, MGF1 SHA-256, salt 20 by DEFAULT), signed with OpenSSL; signature embedded in generate.ps1' $X0_STANDARD) `
    -Rules 'Z1, P1 (RSASSA-PSS with a salt shorter than the hash, which Bouncy Castle does not serve: no hint)' -Vectors 'ind-path-rsassa-pss-salt-20'
Write-VariantToken 'token-tsa-pss-salt-20.der' -TokenArgs @{ SignerCert = (Import-Certificate7a $tsaPssSalt20) } `
    -FactArgs @{ SignerFile = 'cert-tsa-pss-salt-20.der'; Certificates = 'cert-tsa-pss-salt-20.der, cert-tsa-ca.der' } `
    -Rules 'Z1, P1 (RSASSA-PSS with salt 20 in the path)' -Vectors 'ind-path-rsassa-pss-salt-20'
$x1Validity = '2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z'
$caPssSha224 = ConvertTo-PssSigned 'cert-tsa-ca-pss-sha224.der' (New-CaVariant -Serial ([byte[]](0x10, 0x72))).RawData $rootKey SHA224
Write-Artefact 'cert-tsa-ca-pss-sha224.der' $caPssSha224 `
    -Facts (Get-CertFacts 'certificate, x1 variant with the key of cert-tsa-ca.der, issued by cert-root-ca.der' $CA_NAME '1072' $x1Validity `
        'RSA-2048 (key of cert-tsa-ca.der); signature: id-RSASSA-PSS (SHA-224, MGF1 SHA-224, salt 28), signed with OpenSSL; signature embedded in generate.ps1' $X1_STANDARD) `
    -Rules 'Z1, P1 (competing x1: Bouncy Castle verifies it, the profile refuses the built path)' `
    -Vectors 'ind-path-competing-pss-sha224-first, ok-path-competing-pss-sha224-second'
$caPss = ConvertTo-PssSigned 'cert-tsa-ca-pss.der' (New-CaVariant -Serial ([byte[]](0x10, 0x73))).RawData $rootKey SHA256
Write-Artefact 'cert-tsa-ca-pss.der' $caPss `
    -Facts (Get-CertFacts 'certificate, x1 variant with the key of cert-tsa-ca.der, issued by cert-root-ca.der' $CA_NAME '1073' $x1Validity `
        "RSA-2048 (key of cert-tsa-ca.der); signature: $PSS_PROFILE_FACT, signed with OpenSSL; signature embedded in generate.ps1" $X1_STANDARD) `
    -Rules 'Z1 (x1 signed with RSASSA-PSS in the profile''s form)' `
    -Vectors 'ok-path-x1-rsassa-pss, ind-path-competing-pss-sha224-first, ind-path-anchor-key-rsassa-pss'
# Competing x1: the candidates are sorted by their DER encoding, and the path builder tries
# them in that order.
function Test-DerBefore([byte[]]$A, [byte[]]$B) {
    for ($i = 0; $i -lt [Math]::Min($A.Length, $B.Length); $i++) { if ($A[$i] -ne $B[$i]) { return $A[$i] -lt $B[$i] } }
    $A.Length -lt $B.Length
}
if (-not (Test-DerBefore $caPssSha224 $caPss) -or -not (Test-DerBefore $caCert.RawData $caPssSha224)) {
    throw 'The x1 candidates must sort as cert-tsa-ca.der, cert-tsa-ca-pss-sha224.der, cert-tsa-ca-pss.der'
}
# Trust anchor with the key of cert-root-ca.der limited to RSASSA-PSS (subjectPublicKeyInfo
# id-RSASSA-PSS with parameters, RFC 4055, Section 3.3), self-signed with RSASSA-PSS.
$rootPssKeyAlg = New-PssAlgId (New-PssFields SHA256)
$rootPssKeySource = New-TestCertificate -Subject $ROOT_NAME -Key $rootKey `
    -IssuerName (New-Object "$X509.X500DistinguishedName" -ArgumentList $ROOT_NAME) -IssuerKey $rootKey `
    -NotBefore '2026-01-01T00:00:00Z' -NotAfter '2046-01-01T00:00:00Z' -Serial ([byte[]](0x10, 0x74)) `
    -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $false, 0, $true),
        (New-KeyUsage 'KeyCertSign, CrlSign'))
$rootPssKey = ConvertTo-PssSigned 'cert-root-ca-pss-key.der' $rootPssKeySource.RawData $rootKey SHA256 -Pairs (Get-SpkiPair $rootKey $rootPssKeyAlg)
Write-Artefact 'cert-root-ca-pss-key.der' $rootPssKey -Facts @(
    'kind: certificate, self-signed, trust anchor; name, key and extensions of cert-root-ca.der',
    "subject: $ROOT_NAME", 'serialNumber: 1074', 'validity: 2026-01-01T00:00:00Z .. 2046-01-01T00:00:00Z',
    "key: RSA-2048 (key of cert-root-ca.der) under id-RSASSA-PSS with the parameters of $PSS_PROFILE_FACT (RFC 4055, Section 3.3)",
    "signature: $PSS_PROFILE_FACT, signed with OpenSSL; signature embedded in generate.ps1",
    'extensions: subjectKeyIdentifier; basicConstraints critical cA; keyUsage critical keyCertSign, cRLSign') `
    -Rules 'Z1, P1 (RSASSA-PSS key of the trust anchor)' -Vectors 'ind-path-anchor-key-rsassa-pss'
# x0 with a key limited to RSASSA-PSS, without and with parameters, signed by the TSA CA with
# sha256WithRSAEncryption (deterministic, with .NET).
$tsaPssKeys = @{}
foreach ($v in @(
        @{ File = 'cert-tsa-pss-key.der'; Serial = 0x75; Alg = (New-Tlv '30' $OID_PSS); Fact = 'id-RSASSA-PSS without parameters' },
        @{ File = 'cert-tsa-pss-key-parameters.der'; Serial = 0x76; Alg = (New-PssAlgId (New-PssFields SHA256))
            Fact = "id-RSASSA-PSS with the parameters of $PSS_PROFILE_FACT" })) {
    $tbs = Edit-Tbs (Split-Signed (New-TsaVariant -Serial ([byte[]](0x10, $v.Serial))).RawData)[0] (Get-SpkiPair $tsaKey $v.Alg)
    $der = Join-Signed $tbs $ALG_SHA256_RSA $caKey.SignData([Convert]::FromHexString($tbs), $HASH_SHA256, $PKCS1)
    $tsaPssKeys[$v.File] = Import-Certificate7a $der
    $vector = if ($v.Serial -eq 0x75) { 'ind-pss-key-id-rsassa-pss' } else { 'ind-pss-key-parameters' }
    Write-Artefact $v.File $der `
        -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME ('10{0:x2}' -f $v.Serial) $x0Validity `
            "RSA-2048 (key of cert-tsa.der) under $($v.Fact); signature: sha256WithRSAEncryption" $X0_STANDARD) `
        -Rules 'K3, P1 (RSASSA-PSS key of x0)' -Vectors $vector
}

# CRLs of the TSA CA for x0, current at T_ref (as crl-ca-current.der), signed with RSASSA-PSS.
foreach ($v in @(
        @{ File = 'crl-ca-current-pss.der'; Number = 701; Hash = 'SHA256'; Fact = $PSS_PROFILE_FACT
            Rules = 'W1 (CRL signed with RSASSA-PSS in the profile''s form)'; Vectors = 'ok-crl-rsassa-pss' },
        @{ File = 'crl-ca-current-pss-sha224.der'; Number = 702; Hash = 'SHA224'; Fact = 'id-RSASSA-PSS (SHA-224, MGF1 SHA-224, salt 28)'
            Rules = 'W1, P1 (CRL signature outside the profile)'; Vectors = 'ind-crl-rsassa-pss-sha224, ok-crl-rsassa-pss-sha224-replaced' })) {
    $crl = ConvertTo-PssSigned $v.File (New-TestCrl $caCert $caKey $v.Number '2027-01-10T00:00:00Z' '2027-01-20T00:00:00Z' @()) $caKey $v.Hash
    Write-Artefact $v.File $crl -Facts @('kind: CRL v2, issued by cert-tsa-ca.der', "crlNumber: $($v.Number)",
        'thisUpdate: 2027-01-10T00:00:00Z', 'nextUpdate: 2027-01-20T00:00:00Z', 'revokedCertificates: none',
        "extensions: authorityKeyIdentifier, cRLNumber; signature: $($v.Fact), signed with OpenSSL; signature embedded in generate.ps1") `
        -Rules $v.Rules -Vectors $v.Vectors
}

# Tokens assembled from TLVs over one TSTInfo, signed with the key of x0. The signed
# attributes carry messageDigest under the signer's digest algorithm (-Digest).
$TST_7A = New-TstInfo -ImprintHex $t5.Root -SerialHex '0701' -NonceHex '1b0100000000c701'
$DIGEST_ALG = @{ SHA1 = $ALG_SHA1; SHA224 = $ALG_SHA224; SHA256 = $ALG_SHA256; SHA384 = $ALG_SHA384; SHA512 = $ALG_SHA512 }
$DIGEST_NAME = @{ SHA1 = 'SHA-1'; SHA224 = 'SHA-224'; SHA256 = 'SHA-256'; SHA384 = 'SHA-384'; SHA512 = 'SHA-512' }
# -EssUnsupported: the ESSCertIDv2 names the unknown hash 2.999.20.2, so its certHash binds
# nothing (X2); x0 is selected by issuerSerial.
function Get-Attributes7a([string]$Digest, $SignerCert = $tsaCert, [switch]$EssUnsupported) {
    $digestHex = if ($Digest -eq 'SHA224') { Get-OpenSslDigestHex $TST_7A SHA224 } else { Get-HashHex $TST_7A $Digest }
    $attrs = Get-StandardAttributes $TST_7A $SignerCert -DigestHex $digestHex
    if ($EssUnsupported) {
        $attrs = @($attrs[0], $attrs[1],
            (New-Attribute $ATTR_SIGNING_CERTIFICATE_V2 (Get-SigningCertificateV2 $SignerCert -AlgHex (New-Tlv '30' '060488371402'))))
    }
    , $attrs
}
function Write-Token7a {
    param([string]$Name, [string]$Digest, [string]$SignatureAlgHex, [string]$SignatureAlgorithm, [byte[]]$Signature,
        [string]$Rules, [string]$Vectors, [string[]]$Notes = @(), $SignerCert = $tsaCert, [string]$SignerFile = 'cert-tsa.der',
        [switch]$EssUnsupported, $CaCert = $caCert, [string]$CaFile = 'cert-tsa-ca.der')
    $attrs = Get-Attributes7a $Digest $SignerCert -EssUnsupported:$EssUnsupported
    $essHash = if ($EssUnsupported) { 'hashAlgorithm 2.999.20.2 (unknown), certHash SHA-256' } else { 'certHash SHA-256' }
    Write-Artefact $Name (New-AssembledToken -TstInfo $TST_7A -SignedAttrs $attrs -SignerCert $SignerCert -CaCert $CaCert `
            -DigestAlgHex $DIGEST_ALG[$Digest] -SignatureAlgHex $SignatureAlgHex -SignatureHex (Get-Hex $Signature) -EmptySignature:($Signature.Length -eq 0)) `
        -Facts (Get-TokenFacts -Imprint $imprint5 -Serial '0701' -Nonce '1b0100000000c701' -SignerDigest "$($DIGEST_NAME[$Digest]) without parameters" `
            -SignatureAlgorithm $SignatureAlgorithm -SignerFile $SignerFile -Certificates "$SignerFile, $CaFile" `
            -SignedAttrs "contentType, messageDigest ($($DIGEST_NAME[$Digest])), signingCertificateV2 ($essHash of $SignerFile, issuerSerial)" `
            -Notes (@('assembled from TLVs: SignedData version 3, digestAlgorithms = the signer''s digestAlgorithm, signature over the DER SET OF signedAttrs') + $Notes)) `
        -Rules $Rules -Vectors $Vectors
}
function Get-AttributeSetBytes7a([string]$Digest, $SignerCert = $tsaCert) {
    Write-Output -NoEnumerate ([Convert]::FromHexString((Get-AttributeSet (Get-Attributes7a $Digest $SignerCert))))
}
$set256 = Get-AttributeSetBytes7a SHA256
$set384 = Get-AttributeSetBytes7a SHA384
$pss256 = Get-PssSignature 'token-pss-sha256' $set256 $tsaKey SHA256
$pss384 = Get-PssSignature 'token-pss-sha384' $set384 $tsaKey SHA384
$pss512 = Get-PssSignature 'token-pss-sha512' (Get-AttributeSetBytes7a SHA512) $tsaKey SHA512
$pss224 = Get-PssSignature 'token-pss-sha224' (Get-AttributeSetBytes7a SHA224) $tsaKey SHA224
$pss1 = Get-PssSignature 'token-pss-sha1' (Get-AttributeSetBytes7a SHA1) $tsaKey SHA1
$pssSalt20 = Get-PssSignature 'token-pss-salt-20' $set256 $tsaKey SHA256 -Salt 20
$pssMgf512 = Get-PssSignature 'token-pss-mgf1-sha512' $set256 $tsaKey SHA256 -MgfHash SHA512
$pssOver384 = Get-PssSignature 'token-pss-sha256-digest-sha384' $set384 $tsaKey SHA256
$pssSalt31 = Get-PssSignature 'token-pss-salt-31' $set256 $tsaKey SHA256 -Salt 31
$pssSalt222 = Get-PssSignature 'token-pss-salt-222' $set256 $tsaKey SHA256 -Salt 222
$pssSha3Over256 = Get-PssSignature 'token-pss-sha3-256-digest-sha256' $set256 $tsaKey 'SHA3-256'

$PSS_SHA256 = New-PssAlgId (New-PssFields SHA256)
$PSS_SHA256_FIELDS = New-PssFields SHA256
$mgf1Sha256 = New-Tlv 'a1' (New-Tlv '30' $OID_MGF1, (New-HashId SHA256))
$salt32 = New-Tlv 'a2' '020120'
$PSS_NOTE = 'signatureAlgorithm id-RSASSA-PSS with RSASSA-PSS-params'
$PSS_PROFILE_NOTE = '(SHA-256, MGF1 SHA-256, salt 32; NULL hash parameters)'
foreach ($v in @(
        @{ Name = 'token-pss-sha256.der'; Digest = 'SHA256'; Alg = $PSS_SHA256; Signature = $pss256; What = $PSS_PROFILE_NOTE
            Rules = 'K3 (RSASSA-PSS in the profile''s form)'; Vectors = 'ok-pss-sha256' },
        @{ Name = 'token-pss-sha384.der'; Digest = 'SHA384'; Alg = (New-PssAlgId (New-PssFields SHA384)); Signature = $pss384
            What = '(SHA-384, MGF1 SHA-384, salt 48; NULL hash parameters)'; Rules = 'K3 (RSASSA-PSS in the profile''s form)'; Vectors = 'ok-pss-sha384' },
        @{ Name = 'token-pss-sha512.der'; Digest = 'SHA512'; Alg = (New-PssAlgId (New-PssFields SHA512)); Signature = $pss512
            What = '(SHA-512, MGF1 SHA-512, salt 64; NULL hash parameters)'; Rules = 'K3 (RSASSA-PSS in the profile''s form)'; Vectors = 'ok-pss-sha512' },
        @{ Name = 'token-pss-hash-parameters-absent.der'; Digest = 'SHA256'; Alg = (New-PssAlgId (New-PssFields SHA256 -Absent)); Signature = $pss256
            What = '(SHA-256, MGF1 SHA-256, salt 32; hash parameters absent, also inside MGF1)'
            Rules = 'K3 (RFC 4055, Section 2.1: absent and NULL hash parameters are equivalent)'; Vectors = 'ok-pss-hash-parameters-absent' },
        @{ Name = 'token-pss-trailer-field-explicit.der'; Digest = 'SHA256'; Alg = (New-PssAlgId ($PSS_SHA256_FIELDS + @('a303020101'))); Signature = $pss256
            What = '(SHA-256, MGF1 SHA-256, salt 32, trailerField [3] 1 encoded although it is the DEFAULT)'
            Rules = 'K3, P1 (DEFAULT value encoded: stricter archive rule)'; Vectors = 'ind-pss-trailer-field-explicit' },
        @{ Name = 'token-pss-salt-20.der'; Digest = 'SHA256'; Alg = (New-PssAlgId (New-PssFields SHA256 -Salt 20)); Signature = $pssSalt20
            What = '(SHA-256, MGF1 SHA-256, saltLength absent: 20 by DEFAULT); signed with salt 20'
            Rules = 'K3, P1 (salt not the hash length)'; Vectors = 'ind-pss-salt-20' },
        @{ Name = 'token-pss-salt-20-explicit.der'; Digest = 'SHA256'; Alg = (New-PssAlgId @((New-Tlv 'a0' (New-HashId SHA256)), $mgf1Sha256, 'a203020114')); Signature = $pssSalt20
            What = '(SHA-256, MGF1 SHA-256, saltLength [2] 20 encoded although it is the DEFAULT); signed with salt 20'
            Rules = 'K3, P1 (salt 20, encoded DEFAULT value)'; Vectors = 'ind-pss-salt-20-explicit' },
        @{ Name = 'token-pss-mgf1-sha512.der'; Digest = 'SHA256'; Alg = (New-PssAlgId (New-PssFields SHA256 -MgfHash SHA512)); Signature = $pssMgf512
            What = '(SHA-256, MGF1 SHA-512, salt 32)'; Rules = 'K3, P1 (MGF1 over another hash)'; Vectors = 'ind-pss-mgf1-sha512' },
        @{ Name = 'token-pss-sha224.der'; Digest = 'SHA224'; Alg = (New-PssAlgId (New-PssFields SHA224)); Signature = $pss224
            What = '(SHA-224, MGF1 SHA-224, salt 28)'; Rules = 'K3, P1 (SHA-224, G-28)'; Vectors = 'ind-pss-sha224' },
        @{ Name = 'token-pss-sha1.der'; Digest = 'SHA1'; Alg = (New-PssAlgId (New-PssFields SHA1)); Signature = $pss1
            What = 'with every field absent (SHA-1, MGF1 SHA-1, salt 20 by DEFAULT)'; Rules = 'K3, P1 (SHA-1, G-28)'; Vectors = 'ind-pss-sha1' },
        @{ Name = 'token-pss-hash-unknown.der'; Digest = 'SHA256'; Signature = $pss256
            Alg = (New-PssAlgId @((New-Tlv 'a0' (New-Tlv '30' $OID_UNKNOWN_HASH_3)), (New-Tlv 'a1' (New-Tlv '30' $OID_MGF1, (New-Tlv '30' $OID_UNKNOWN_HASH_3))), $salt32))
            What = '(hash 2.999.20.3, MGF1 2.999.20.3, salt 32); the signature is the one of token-pss-sha256.der'
            Rules = 'K3, P1 (RSASSA-PSS hash outside RFC 4055: no comparison with the signer digest)'; Vectors = 'ind-pss-hash-unknown' },
        @{ Name = 'token-pss-mgf-unknown.der'; Digest = 'SHA256'; Signature = $pss256
            Alg = (New-PssAlgId @((New-Tlv 'a0' (New-HashId SHA256)), (New-Tlv 'a1' (New-Tlv '30' $OID_UNKNOWN_MGF, (New-HashId SHA256))), $salt32))
            What = '(SHA-256, mask generation function 2.999.20.4 with a SHA-256 identifier, salt 32); the signature is the one of token-pss-sha256.der'
            Rules = 'K3, P1 (mask generation function other than MGF1)'; Vectors = 'ind-pss-mgf-unknown' },
        @{ Name = 'token-pss-trailer-field-2.der'; Digest = 'SHA256'; Alg = (New-PssAlgId ($PSS_SHA256_FIELDS + @('a303020102'))); Signature = $pss256
            What = '(SHA-256, MGF1 SHA-256, salt 32, trailerField [3] 2); the signature is the one of token-pss-sha256.der'
            Rules = 'K3 (trailerField "MUST be 1", RFC 4055, Section 3.1: AlgorithmParameters)'; Vectors = 'err-pss-trailer-field-2' },
        @{ Name = 'token-pss-parameters-absent.der'; Digest = 'SHA256'; Alg = (New-Tlv '30' $OID_PSS); Signature = $pss256
            What = 'absent; the signature is the one of token-pss-sha256.der'
            Rules = 'K3 (parameters "MUST be present" for a signature value: AlgorithmParameters)'; Vectors = 'err-pss-parameters-absent' },
        @{ Name = 'token-pss-parameters-null.der'; Digest = 'SHA256'; Alg = (New-Tlv '30' $OID_PSS, '0500'); Signature = $pss256
            What = 'NULL instead of RSASSA-PSS-params; the signature is the one of token-pss-sha256.der'
            Rules = 'K3 (AlgorithmParameters)'; Vectors = 'err-pss-parameters-null' },
        @{ Name = 'token-pss-salt-negative.der'; Digest = 'SHA256'; Alg = (New-PssAlgId @((New-Tlv 'a0' (New-HashId SHA256)), $mgf1Sha256, 'a2030201ff')); Signature = $pss256
            What = '(SHA-256, MGF1 SHA-256, saltLength -1); the signature is the one of token-pss-sha256.der'
            Rules = 'K3 (negative salt length: AlgorithmParameters)'; Vectors = 'err-pss-salt-negative' },
        @{ Name = 'token-pss-mgf1-hash-malformed.der'; Digest = 'SHA256'; Signature = $pss256
            Alg = (New-PssAlgId @((New-Tlv 'a0' (New-HashId SHA256)), (New-Tlv 'a1' (New-Tlv '30' $OID_MGF1, (New-Tlv '30' $OID_SHA256, '020100'))), $salt32))
            What = '(SHA-256, MGF1 with the hash identifier SHA-256 and INTEGER 0 as its parameters, salt 32); the signature is the one of token-pss-sha256.der'
            Rules = 'K3 (hash parameters neither absent nor NULL inside MGF1: AlgorithmParameters)'; Vectors = 'err-pss-mgf1-hash-malformed' },
        @{ Name = 'token-pss-duplicate-field.der'; Digest = 'SHA256'; Alg = (New-PssAlgId ($PSS_SHA256_FIELDS + @($salt32))); Signature = $pss256
            What = '(SHA-256, MGF1 SHA-256, saltLength [2] 32 twice); the signature is the one of token-pss-sha256.der'
            Rules = 'K3 (repeated field: AlgorithmParameters)'; Vectors = 'err-pss-duplicate-field' },
        @{ Name = 'token-pss-digest-sha384.der'; Digest = 'SHA384'; Alg = $PSS_SHA256; Signature = $pssOver384
            What = "$PSS_PROFILE_NOTE; signed over the signed attributes with SHA-256 although digestAlgorithm is SHA-384"
            Rules = 'K3 (RFC 8933, Section 3; RFC 4056, Section 3: SignatureDigestMismatch)'; Vectors = 'err-pss-digest-algorithm-mismatch' },
        @{ Name = 'token-pss-signature-modified.der'; Digest = 'SHA256'; Alg = $PSS_SHA256; Signature = (Switch-LastBit $pss256)
            What = "$PSS_PROFILE_NOTE; the lowest bit of the last octet of the signature of token-pss-sha256.der flipped"
            Rules = 'K3 (TsaSignatureInvalid)'; Vectors = 'err-pss-signature' },
        @{ Name = 'token-pss-signature-truncated.der'; Digest = 'SHA256'; Alg = $PSS_SHA256; Signature = ([byte[]]$pss256[0..254])
            What = "$PSS_PROFILE_NOTE; the signature of token-pss-sha256.der without its last octet (255 octets)"
            Rules = 'K3 (RFC 8017, Section 8.1.2: TsaSignatureInvalid)'; Vectors = 'err-pss-signature-length' },
        @{ Name = 'token-pss-salt-31-signature-length.der'; Digest = 'SHA256'; Alg = (New-PssAlgId (New-PssFields SHA256 -Salt 31))
            Signature = ([byte[]]$pssSalt31[0..254])
            What = '(SHA-256, MGF1 SHA-256, salt 31); a signature with salt 31 without its last octet (255 octets)'
            Rules = 'K3, P1, X2 (RFC 8017, Section 8.1.2: length before admission)'; Vectors = 'err-pss-salt-31-signature-length' },
        @{ Name = 'token-pss-salt-222.der'; Digest = 'SHA256'; Alg = (New-PssAlgId (New-PssFields SHA256 -Salt 222)); Signature = $pssSalt222
            What = '(SHA-256, MGF1 SHA-256, salt 222, the largest that fits RSA-2048: emLen 256 - hLen 32 - 2); signed with salt 222'
            Rules = 'K3, P1 (RFC 8017, Section 9.1.1: the salt fits)'; Vectors = 'ind-pss-salt-222' },
        @{ Name = 'token-pss-salt-223.der'; Digest = 'SHA256'; Signature = $pss256
            Alg = (New-PssAlgId @((New-Tlv 'a0' (New-HashId SHA256)), $mgf1Sha256, (New-Tlv 'a2' (New-SaltHex 223))))
            What = '(SHA-256, MGF1 SHA-256, salt 223, one more than fits RSA-2048); the signature is the one of token-pss-sha256.der'
            Rules = 'K3, P1, X2 (RFC 8017, Section 9.1.2, step 3: TsaSignatureInvalid)'; Vectors = 'err-pss-salt-223' },
        @{ Name = 'token-pss-salt-oversized.der'; Digest = 'SHA256'; Signature = $pss256
            Alg = (New-PssAlgId @((New-Tlv 'a0' (New-HashId SHA256)), $mgf1Sha256, (New-Tlv 'a2' (New-Tlv '02' '010000000000000000'))))
            What = '(SHA-256, MGF1 SHA-256, salt 2^64 as a nine-octet INTEGER); the signature is the one of token-pss-sha256.der'
            Rules = 'K3, P1, X2 (RFC 8017, Section 9.1.2, step 3: TsaSignatureInvalid)'; Vectors = 'err-pss-salt-oversized' },
        @{ Name = 'token-pss-hash-unknown-salt-223.der'; Digest = 'SHA256'; Signature = $pss256
            Alg = (New-PssAlgId @((New-Tlv 'a0' (New-Tlv '30' $OID_UNKNOWN_HASH_3)), (New-Tlv 'a1' (New-Tlv '30' $OID_MGF1, (New-Tlv '30' $OID_UNKNOWN_HASH_3))), (New-Tlv 'a2' (New-SaltHex 223))))
            What = '(hash 2.999.20.3, MGF1 2.999.20.3, salt 223); the signature is the one of token-pss-sha256.der'
            Rules = 'K3, P1 (without a known hash only sLen + 2 <= emLen is judged: 225 <= 256)'; Vectors = 'ind-pss-hash-unknown-salt-223' },
        @{ Name = 'token-pss-sha3-256-digest-mismatch.der'; Digest = 'SHA256'; Alg = (New-PssAlgId (New-PssFields 'SHA3-256' -Absent)); Signature = $pssSha3Over256
            What = '(SHA3-256, MGF1 SHA3-256, salt 32; hash parameters absent, RFC 9688); signed over the signed attributes with SHA3-256 although digestAlgorithm is SHA-256'
            Rules = 'K3 (RFC 8933, Section 3: SignatureDigestMismatch; SHA3-256 is a known hash)'; Vectors = 'err-pss-sha3-256-digest-mismatch' })) {
    Write-Token7a $v.Name $v.Digest $v.Alg "id-RSASSA-PSS $($v.What)" $v.Signature -Rules $v.Rules -Vectors $v.Vectors `
        -Notes @("$PSS_NOTE $($v.What)")
}
# x0 with an RSASSA-PSS key (P1), signer in the profile's form.
foreach ($file in @('cert-tsa-pss-key.der', 'cert-tsa-pss-key-parameters.der')) {
    $cert = $tsaPssKeys[$file]
    $base = $file.Substring(0, $file.Length - 4)
    $signature = Get-PssSignature "token-$($base.Substring(5))" (Get-AttributeSetBytes7a SHA256 $cert) $tsaKey SHA256
    $vector = if ($file -eq 'cert-tsa-pss-key.der') { 'ind-pss-key-id-rsassa-pss' } else { 'ind-pss-key-parameters' }
    Write-Token7a "token-$($base.Substring(5)).der" SHA256 $PSS_SHA256 "id-RSASSA-PSS $PSS_PROFILE_NOTE" $signature `
        -SignerCert $cert -SignerFile $file -Rules 'K3, P1 (RSASSA-PSS key of x0)' -Vectors $vector
}
# SHA-1 and SHA-224 as signer digest and in sha*WithRSAEncryption (P1); RFC 8933 with
# PKCS #1 v1.5. Deterministic signatures: SHA-1 with .NET, SHA-224 with OpenSSL.
$set1 = Get-AttributeSetBytes7a SHA1
$pkcs1Sha1 = $tsaKey.SignData($set1, [Security.Cryptography.HashAlgorithmName]::SHA1, $PKCS1)
$pkcs1Sha224 = Get-OpenSslPkcs1Signature (Get-AttributeSetBytes7a SHA224) $tsaKey SHA224
foreach ($v in @(
        @{ Name = 'token-signer-digest-sha1.der'; Digest = 'SHA1'; Alg = $RSA_NULL_PARAMS; What = 'rsaEncryption with NULL parameters'; Signature = $pkcs1Sha1
            Rules = 'K3, P1 (SHA-1 signer digest, G-28)'; Vectors = 'ind-signer-digest-sha1' },
        @{ Name = 'token-sha1-with-rsa.der'; Digest = 'SHA1'; Alg = $ALG_SHA1_RSA; What = 'sha1WithRSAEncryption with NULL parameters'; Signature = $pkcs1Sha1
            Rules = 'K3, P1 (sha1WithRSAEncryption, G-28)'; Vectors = 'ind-sha1-with-rsa' },
        @{ Name = 'token-signer-digest-sha224.der'; Digest = 'SHA224'; Alg = $RSA_NULL_PARAMS; What = 'rsaEncryption with NULL parameters'; Signature = $pkcs1Sha224
            Rules = 'K3, P1 (SHA-224 signer digest, G-28)'; Vectors = 'ind-signer-digest-sha224' },
        @{ Name = 'token-sha224-with-rsa.der'; Digest = 'SHA224'; Alg = $ALG_SHA224_RSA; What = 'sha224WithRSAEncryption with NULL parameters'; Signature = $pkcs1Sha224
            Rules = 'K3, P1 (sha224WithRSAEncryption, G-28)'; Vectors = 'ind-sha224-with-rsa' },
        @{ Name = 'token-sha256-with-rsa-digest-sha384.der'; Digest = 'SHA384'; Alg = $ALG_SHA256_RSA; What = 'sha256WithRSAEncryption with NULL parameters'
            Signature = $tsaKey.SignData($set384, $HASH_SHA256, $PKCS1)
            Rules = 'K3 (RFC 8933, Section 3: SignatureDigestMismatch)'; Vectors = 'err-sha256-with-rsa-digest-mismatch' },
        @{ Name = 'token-sha1-with-rsa-digest-sha256.der'; Digest = 'SHA256'; Alg = $ALG_SHA1_RSA; What = 'sha1WithRSAEncryption with NULL parameters'
            Signature = $tsaKey.SignData($set256, [Security.Cryptography.HashAlgorithmName]::SHA1, $PKCS1)
            Rules = 'K3 (RFC 8933, Section 3: SignatureDigestMismatch before P1)'; Vectors = 'err-sha1-with-rsa-digest-mismatch' },
        @{ Name = 'token-sha1-with-rsa-signature-length.der'; Digest = 'SHA1'; Alg = $ALG_SHA1_RSA; Signature = ([byte[]]$pkcs1Sha1[0..254])
            What = 'sha1WithRSAEncryption with NULL parameters; the signature of token-sha1-with-rsa.der without its last octet (255 octets)'
            Rules = 'K3, P1, X2 (RFC 8017, Section 8.2.2: length before admission)'; Vectors = 'err-sha1-with-rsa-signature-length' },
        @{ Name = 'token-sha224-with-rsa-signature-length.der'; Digest = 'SHA224'; Alg = $ALG_SHA224_RSA; Signature = ([byte[]]$pkcs1Sha224[0..254])
            What = 'sha224WithRSAEncryption with NULL parameters; the signature of token-sha224-with-rsa.der without its last octet (255 octets)'
            Rules = 'K3, P1, X2 (RFC 8017, Section 8.2.2: length before admission)'; Vectors = 'err-sha224-with-rsa-signature-length' })) {
    Write-Token7a $v.Name $v.Digest $v.Alg $v.What $v.Signature -Rules $v.Rules -Vectors $v.Vectors
}
# s = n: the signature value is the modulus of cert-tsa.der (256 octets), out of range by
# RFC 8017, Section 5.2.2 (RSAVP1, step 1), under algorithms the profile does not admit; bound
# by the SHA-256 certHash, or unbound (X2).
$modulusN = $tsaKey.ExportParameters($false).Modulus
if ($modulusN.Length -ne 256 -or $modulusN[0] -eq 0) { throw 'cert-tsa.der must have a 2048-bit modulus of 256 octets' }
$pssSalt31Alg = New-PssAlgId (New-PssFields SHA256 -Salt 31)
foreach ($v in @(
        @{ Base = 'sha1-with-rsa'; Digest = 'SHA1'; Alg = $ALG_SHA1_RSA; What = 'sha1WithRSAEncryption with NULL parameters' },
        @{ Base = 'sha224-with-rsa'; Digest = 'SHA224'; Alg = $ALG_SHA224_RSA; What = 'sha224WithRSAEncryption with NULL parameters' },
        @{ Base = 'pss-salt-31'; Digest = 'SHA256'; Alg = $pssSalt31Alg; What = 'id-RSASSA-PSS (SHA-256, MGF1 SHA-256, salt 31)' })) {
    foreach ($unbound in @($false, $true)) {
        $vector = if ($unbound) { "ind-$($v.Base)-signature-out-of-range-ess-unsupported" } else { "err-$($v.Base)-signature-out-of-range" }
        Write-Token7a "token-$($vector.Substring(4)).der" $v.Digest $v.Alg "$($v.What); signature value s = n, the modulus of cert-tsa.der" `
            $modulusN -EssUnsupported:$unbound -Vectors $vector `
            -Rules $(if ($unbound) { 'K3, P1, X2 (RFC 8017, Section 5.2.2: s = n; ESS hash unsupported, x0 not bound)' } else { 'K3, P1, X2 (RFC 8017, Section 5.2.2: s = n, before admission)' })
    }
}
if ($pssNew.Count) {
    foreach ($line in $pssNew) { [Console]::Error.WriteLine($line) }
    throw "$($pssNew.Count) new RSASSA-PSS signatures were made (above): embed them in `$PSS_SIGNATURES"
}

# Vectors for RSASSA-PSS, SHA-1, SHA-224 and RFC 8933.
$PSS_OID = '1.2.840.113549.1.1.10'
foreach ($v in @(
        @{ Name = 'ok-pss-sha256'; Expect = 'ok'; Rule = 'K3 (RSASSA-PSS)'
            Comment = 'SignerInfo with RSASSA-PSS in the profile''s form: SHA-256, MGF1 SHA-256, salt 32, NULL hash parameters.' },
        @{ Name = 'ok-pss-sha384'; Expect = 'ok'; Rule = 'K3 (RSASSA-PSS)'
            Comment = 'RSASSA-PSS with SHA-384, MGF1 SHA-384, salt 48; signer digest SHA-384.' },
        @{ Name = 'ok-pss-sha512'; Expect = 'ok'; Rule = 'K3 (RSASSA-PSS)'
            Comment = 'RSASSA-PSS with SHA-512, MGF1 SHA-512, salt 64; signer digest SHA-512.' },
        @{ Name = 'ok-pss-hash-parameters-absent'; Expect = 'ok'; Rule = 'K3 (RSASSA-PSS)'
            Comment = 'As ok-pss-sha256 with the hash identifiers without parameters, also inside MGF1 (RFC 4055, Section 2.1).' },
        @{ Name = 'ind-pss-trailer-field-explicit'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'trailerField [3] 1 encoded although it is the DEFAULT, which DER forbids. The parameters are not signed, so',
            'the encoding proves nothing wrong: not supported (stricter archive rule), never positive.' },
        @{ Name = 'ind-pss-salt-20'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with SHA-256 and the DEFAULT salt of 20 octets, not the hash length: not supported.' },
        @{ Name = 'ind-pss-salt-20-explicit'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'As ind-pss-salt-20 with saltLength [2] 20 encoded (a DEFAULT value): not supported, not invalid.' },
        @{ Name = 'ind-pss-mgf1-sha512'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with SHA-256 and MGF1 over SHA-512: not supported.' },
        @{ Name = 'ind-pss-sha224'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'; Reasons = "Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=$PSS_OID"
            Comment = 'Signer digest SHA-224 and RSASSA-PSS with SHA-224 (real signature): both not supported.' },
        @{ Name = 'ind-pss-sha1'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'; Reasons = "Unsupported oid=1.3.14.3.2.26; Unsupported oid=$PSS_OID"
            Comment = 'Signer digest SHA-1 and RSASSA-PSS with every field at its DEFAULT (SHA-1): both not supported.' },
        @{ Name = 'ind-pss-hash-unknown'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS names the unknown hash 2.999.20.3: not compared with the signer digest (RFC 8933), not supported.' },
        @{ Name = 'ind-pss-mgf-unknown'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with the unknown mask generation function 2.999.20.4: not supported.' },
        @{ Name = 'err-pss-trailer-field-2'; Expect = 'AlgorithmParameters'; Detail = "oid=$PSS_OID"; Rule = 'K3'
            Comment = 'trailerField 2: RFC 4055, Section 3.1, says it "MUST be 1".' },
        @{ Name = 'err-pss-parameters-absent'; Expect = 'AlgorithmParameters'; Detail = "oid=$PSS_OID"; Rule = 'K3'
            Comment = 'id-RSASSA-PSS without parameters, which "MUST be present" for a signature value (RFC 4055, Section 3.1).' },
        @{ Name = 'err-pss-parameters-null'; Expect = 'AlgorithmParameters'; Detail = "oid=$PSS_OID"; Rule = 'K3'
            Comment = 'id-RSASSA-PSS with NULL instead of RSASSA-PSS-params.' },
        @{ Name = 'err-pss-salt-negative'; Expect = 'AlgorithmParameters'; Detail = "oid=$PSS_OID"; Rule = 'K3'
            Comment = 'saltLength -1: no salt length.' },
        @{ Name = 'err-pss-mgf1-hash-malformed'; Expect = 'AlgorithmParameters'; Detail = "oid=$PSS_OID"; Rule = 'K3'
            Comment = 'The hash identifier inside MGF1 has INTEGER 0 as its parameters, neither absent nor NULL (RFC 4055, Section 2.1).' },
        @{ Name = 'err-pss-duplicate-field'; Expect = 'AlgorithmParameters'; Detail = "oid=$PSS_OID"; Rule = 'K3'
            Comment = 'saltLength twice: not RSASSA-PSS-params.' },
        @{ Name = 'err-pss-digest-algorithm-mismatch'; Expect = 'SignatureDigestMismatch'; Rule = 'K3 (RFC 8933)'
            Detail = 'signature_hash=2.16.840.1.101.3.4.2.1 digest=2.16.840.1.101.3.4.2.2'
            Comment = 'RSASSA-PSS with SHA-256, signer digest SHA-384: with signed attributes the hashes must be the same',
            '(RFC 8933, Section 3; RFC 4056, Section 3). The signature itself is valid, and Bouncy Castle accepts it.' },
        @{ Name = 'err-sha256-with-rsa-digest-mismatch'; Expect = 'SignatureDigestMismatch'; Rule = 'K3 (RFC 8933)'
            Detail = 'signature_hash=2.16.840.1.101.3.4.2.1 digest=2.16.840.1.101.3.4.2.2'
            Comment = 'sha256WithRSAEncryption with signer digest SHA-384 (valid signature over the signed attributes).' },
        @{ Name = 'err-sha1-with-rsa-digest-mismatch'; Expect = 'SignatureDigestMismatch'; Rule = 'K3 (RFC 8933)'
            Detail = 'signature_hash=1.3.14.3.2.26 digest=2.16.840.1.101.3.4.2.1'
            Comment = 'sha1WithRSAEncryption with signer digest SHA-256: both hashes are known, so the structural rule applies',
            'before P1 of SHA-1.' },
        @{ Name = 'err-pss-signature'; Expect = 'TsaSignatureInvalid'; Rule = 'K3'
            Comment = 'RSASSA-PSS in the profile''s form with one bit of the signature flipped.' },
        @{ Name = 'err-pss-signature-length'; Expect = 'TsaSignatureInvalid'; Rule = 'K3'
            Comment = 'RSASSA-PSS signature of 255 octets for a 2048-bit key: invalid by RFC 8017, Section 8.1.2, step 1.' },
        @{ Name = 'ind-pss-key-id-rsassa-pss'; Expect = 'Indeterminate'; Rule = 'K3, P1, X1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'x0 has a key limited to RSASSA-PSS (id-RSASSA-PSS without parameters): not supported, so the signature is',
            'not verified.' },
        @{ Name = 'ind-pss-key-parameters'; Expect = 'Indeterminate'; Rule = 'K3, P1, X1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'As ind-pss-key-id-rsassa-pss with the parameters of the profile''s form in the key: the usage decides first.' },
        @{ Name = 'ind-signer-digest-sha1'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'; Reasons = 'Unsupported oid=1.3.14.3.2.26'
            Comment = 'Signer digest SHA-1 with rsaEncryption (real signature): not supported (P2 before Phase 1c step 7a).' },
        @{ Name = 'ind-sha1-with-rsa'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'
            Reasons = "Unsupported oid=1.3.14.3.2.26; Unsupported oid=$OID_SHA1_WITH_RSA"
            Comment = 'sha1WithRSAEncryption with signer digest SHA-1: both not supported.' },
        @{ Name = 'ind-signer-digest-sha224'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'; Reasons = 'Unsupported oid=2.16.840.1.101.3.4.2.4'
            Comment = 'Signer digest SHA-224 with rsaEncryption (real signature): not supported.' },
        @{ Name = 'ind-sha224-with-rsa'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'
            Reasons = 'Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=1.2.840.113549.1.1.14'
            Comment = 'sha224WithRSAEncryption with signer digest SHA-224: both not supported.' },
        @{ Name = 'err-pss-salt-31-signature-length'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with salt 31 (not supported) and a signature of 255 octets for a 2048-bit key: the length check',
            'needs no admission of the algorithm, and the SHA-256 certHash binds x0 (X2), so the signature is invalid.' },
        @{ Name = 'err-sha1-with-rsa-signature-length'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'
            Reasons = "Unsupported oid=1.3.14.3.2.26; Unsupported oid=$OID_SHA1_WITH_RSA"
            Comment = 'As ind-sha1-with-rsa with a signature of 255 octets: invalid although SHA-1 is not supported.' },
        @{ Name = 'err-sha224-with-rsa-signature-length'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'
            Reasons = 'Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=1.2.840.113549.1.1.14'
            Comment = 'As ind-sha224-with-rsa with a signature of 255 octets: invalid although SHA-224 is not supported.' },
        @{ Name = 'ind-pss-salt-222'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with SHA-256 and salt 222, the largest that fits RSA-2048 (RFC 8017, Section 9.1.1): not supported.' },
        @{ Name = 'err-pss-salt-223'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with SHA-256 and salt 223 for RSA-2048: emLen 256 < hLen 32 + sLen 223 + 2, so no signature can verify',
            '(RFC 8017, Section 9.1.2, step 3: "inconsistent"); the SHA-256 certHash binds x0 (X2).' },
        @{ Name = 'err-pss-salt-oversized'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with SHA-256 and the salt length 2^64: it fits no modulus, as salt 223 in err-pss-salt-223.' },
        @{ Name = 'ind-pss-hash-unknown-salt-223'; Expect = 'Indeterminate'; Rule = 'K3, P1'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'As err-pss-salt-223 with the unknown hash 2.999.20.3: without hLen only sLen + 2 <= emLen is judged, which',
            'salt 223 meets (225 <= 256), and the algorithm is not supported.' },
        @{ Name = 'err-pss-sha3-256-digest-mismatch'; Expect = 'SignatureDigestMismatch'; Rule = 'K3 (RFC 8933)'
            Detail = 'signature_hash=2.16.840.1.101.3.4.2.8 digest=2.16.840.1.101.3.4.2.1'
            Comment = 'RSASSA-PSS with SHA3-256 (not admitted by the profile, but a known hash), signer digest SHA-256: the hashes',
            'differ, which RFC 8933, Section 3, forbids with signed attributes.' },
        @{ Name = 'err-sha1-with-rsa-signature-out-of-range'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'
            Reasons = "Unsupported oid=1.3.14.3.2.26; Unsupported oid=$OID_SHA1_WITH_RSA"
            Comment = 'As ind-sha1-with-rsa with the signature value s = n: out of range (RFC 8017, Section 5.2.2, RSAVP1 step 1)',
            'although SHA-1 is not supported; the SHA-256 certHash binds x0 (X2).' },
        @{ Name = 'err-sha224-with-rsa-signature-out-of-range'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'
            Reasons = 'Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=1.2.840.113549.1.1.14'
            Comment = 'As ind-sha224-with-rsa with the signature value s = n: out of range although SHA-224 is not supported.' },
        @{ Name = 'err-pss-salt-31-signature-out-of-range'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'; Reasons = "Unsupported oid=$PSS_OID"
            Comment = 'RSASSA-PSS with salt 31 (not supported) and the signature value s = n: out of range.' },
        @{ Name = 'ind-sha1-with-rsa-signature-out-of-range-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, P1, X2'
            Reasons = "Unsupported oid=1.3.14.3.2.26; Unsupported oid=2.999.20.2; Unsupported oid=$OID_SHA1_WITH_RSA; X0NotBound TsaSignatureInvalid"
            Comment = 'As err-sha1-with-rsa-signature-out-of-range, but the ESSCertIDv2 uses the unknown hash 2.999.20.2: x0 is selected',
            'by issuerSerial only, so the out-of-range signature is not invalid (X2).' },
        @{ Name = 'ind-sha224-with-rsa-signature-out-of-range-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, P1, X2'
            Reasons = 'Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=2.999.20.2; Unsupported oid=1.2.840.113549.1.1.14; X0NotBound TsaSignatureInvalid'
            Comment = 'As err-sha224-with-rsa-signature-out-of-range with the ESS hash 2.999.20.2: x0 is not bound (X2).' },
        @{ Name = 'ind-pss-salt-31-signature-out-of-range-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, P1, X2'
            Reasons = "Unsupported oid=2.999.20.2; Unsupported oid=$PSS_OID; X0NotBound TsaSignatureInvalid"
            Comment = 'As err-pss-salt-31-signature-out-of-range with the ESS hash 2.999.20.2: x0 is not bound (X2).' })) {
    $token = switch ($v.Name) {
        'ok-pss-sha256' { 'token-pss-sha256.der' } 'ok-pss-sha384' { 'token-pss-sha384.der' } 'ok-pss-sha512' { 'token-pss-sha512.der' }
        'err-pss-digest-algorithm-mismatch' { 'token-pss-digest-sha384.der' } 'err-pss-signature' { 'token-pss-signature-modified.der' }
        'err-pss-signature-length' { 'token-pss-signature-truncated.der' }
        'err-sha256-with-rsa-digest-mismatch' { 'token-sha256-with-rsa-digest-sha384.der' }
        'err-sha1-with-rsa-digest-mismatch' { 'token-sha1-with-rsa-digest-sha256.der' }
        'ind-pss-key-id-rsassa-pss' { 'token-tsa-pss-key.der' } 'ind-pss-key-parameters' { 'token-tsa-pss-key-parameters.der' }
        default { "token-$($v.Name -replace '^(ok|ind|err)-', '').der" }
    }
    $vectorArgs = @{ Case = $v.Name; Rule = $v.Rule; Expect = $v.Expect; Comment = $v.Comment; Record = (New-TspRecord -Token $token) }
    if ($v['Reasons']) { $vectorArgs.Reasons = $v.Reasons }
    if ($v['Detail']) { $vectorArgs.Detail = $v.Detail }
    Write-TspVector $v.Name @vectorArgs
}
Write-TspVector 'ind-path-rsassa-pss-sha224' -Revocation 'none' -Case 'ind-path-rsassa-pss-sha224' -Rule 'Z1, P1' -Expect 'Indeterminate' `
    -Reasons "PathAlgorithmRejected Unsupported oid=$PSS_OID" `
    -Comment 'x0 is signed with RSASSA-PSS over SHA-224. Bouncy Castle verifies it; the profile refuses the built path.' `
    -Record (New-TspRecord -Token 'token-tsa-pss-sha224.der')
Write-TspVector 'ind-path-rsassa-pss-salt-20' -Revocation 'none' -Case 'ind-path-rsassa-pss-salt-20' -Rule 'Z1, P1' -Expect 'Indeterminate' `
    -Reasons 'PathAlgorithmRejected' `
    -Comment 'x0 is signed with RSASSA-PSS over SHA-256 with salt 20. Bouncy Castle serves only the salt of the hash length',
        '(AlgorithmMismatch), also in the diagnostic run, so there is no hint.' `
    -Record (New-TspRecord -Token 'token-tsa-pss-salt-20.der')
Write-TspVector 'ok-path-x1-rsassa-pss' -Case 'ok-path-x1-rsassa-pss' -Rule 'Z1 (RSASSA-PSS)' -Expect 'ok' `
    -Comment 'x1 is signed by the root with RSASSA-PSS in the profile''s form (NULL hash parameters, as OpenSSL writes them).' `
    -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca-pss.der') `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra @('cert-tsa-ca-pss.der')
Write-TspVector 'ok-path-competing-pss-sha224-second' -Case 'ok-path-competing-pss-sha224-second' -Rule 'Z1, P1' -Expect 'ok' `
    -Comment 'Two x1 candidates: cert-tsa-ca.der sorts first and is chosen; cert-tsa-ca-pss-sha224.der is not examined.' `
    -TrustAnchor 'cert-root-ca.der' -Path @('cert-tsa.der', 'cert-tsa-ca.der') -Extra @('cert-tsa-ca-pss-sha224.der')
Write-TspVector 'ind-path-competing-pss-sha224-first' -Revocation 'none' -Case 'ind-path-competing-pss-sha224-first' -Rule 'Z1, P1' `
    -Expect 'Indeterminate' -Reasons "PathAlgorithmRejected Unsupported oid=$PSS_OID" `
    -Comment 'Two x1 candidates: cert-tsa-ca-pss-sha224.der sorts before cert-tsa-ca-pss.der. Bouncy Castle builds the path over',
        'the first; the profile refuses it, and the path over the second is not tried (fail-closed, docs/vertrauensmodell.md,',
        'Section 7.3).' `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra @('cert-tsa-ca-pss-sha224.der', 'cert-tsa-ca-pss.der')
Write-TspVector 'ind-path-anchor-key-rsassa-pss' -Revocation 'none' -Case 'ind-path-anchor-key-rsassa-pss' -Rule 'Z1, P1' `
    -Expect 'Indeterminate' -Reasons "PathAlgorithmRejected Unsupported oid=$PSS_OID" `
    -Comment 'The trust anchor has a key limited to RSASSA-PSS; x1 is signed with RSASSA-PSS in the profile''s form. The path',
        'verifies, but the profile does not support the key of the anchor.' `
    -Anchors @("cert-root-ca-pss-key.der policy=$TSA_POLICY") `
    -Record (New-TspRecord -Token 'token-certificates-tsa-only.der') -Extra @('cert-tsa-ca-pss.der')
Write-TspVector 'ok-crl-rsassa-pss' -Case 'ok-crl-rsassa-pss' -Rule 'W1 (RSASSA-PSS)' -Expect 'ok' `
    -Comment 'The current CRL for x0 is signed with RSASSA-PSS in the profile''s form.' `
    -Current @('crl-ca-current-pss.der', 'crl-root-current.der') -Revocation "Good crl=crl-ca-current-pss.der; $GOOD_ROOT"
Write-TspVector 'ind-crl-rsassa-pss-sha224' -Case 'ind-crl-rsassa-pss-sha224' -Rule 'W1, P1' -Expect 'Indeterminate' `
    -Reasons 'RevocationDataUnverifiable index=0' `
    -Comment 'The only current CRL for x0 is signed with RSASSA-PSS over SHA-224: the profile refuses it before Bouncy Castle,',
        'which would verify it.' `
    -Current @('crl-ca-current-pss-sha224.der', 'crl-root-current.der') `
    -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=crl-ca-current-pss-sha224.der:SignatureNotVerified; $GOOD_ROOT"
Write-TspVector 'ok-crl-rsassa-pss-sha224-replaced' -Case 'ok-crl-rsassa-pss-sha224-replaced' -Rule 'W1, P1' -Expect 'ok' `
    -Comment 'As ind-crl-rsassa-pss-sha224 with crl-ca-current.der as a usable replacement.' `
    -Current @('crl-ca-current-pss-sha224.der', 'crl-ca-current.der', 'crl-root-current.der') `
    -Revocation "Good crl=crl-ca-current.der rejected=crl-ca-current-pss-sha224.der:SignatureNotVerified; $GOOD_ROOT"

# ---------------------------------------------------------------------------
# ECDSA on P-256 and P-384. Every ECDSA signature is deterministic:
# the pinned OpenSSL signs with nonce-type:1 (RFC 6979, see the self-test above), and every
# signature is verified again with OpenSSL and, except under SHA-224, with .NET. The EC keys are
# in test-keys.json. .NET builds certificates and CRLs (sha256WithRSAEncryption); under an EC
# issuer they are signed again with ECDSA. New artefacts follow all earlier ones; assembled
# tokens reuse the TSTInfo of the RSASSA-PSS tokens (serial 0701).
$OID_EC_PUBLIC_KEY = '06072a8648ce3d0201'   # id-ecPublicKey 1.2.840.10045.2.1
$ECDSA_ALG = @{
    SHA1 = (New-Tlv '30' '06072a8648ce3d0401')       # ecdsa-with-SHA1 1.2.840.10045.4.1
    SHA224 = (New-Tlv '30' '06082a8648ce3d040301')   # ecdsa-with-SHA224 1.2.840.10045.4.3.1
    SHA256 = (New-Tlv '30' '06082a8648ce3d040302')   # ecdsa-with-SHA256 1.2.840.10045.4.3.2
    SHA384 = (New-Tlv '30' '06082a8648ce3d040303')   # ecdsa-with-SHA384 1.2.840.10045.4.3.3
    SHA512 = (New-Tlv '30' '06082a8648ce3d040304') } # ecdsa-with-SHA512 1.2.840.10045.4.3.4
function Get-EcdsaName([string]$Hash) { "ecdsa-with-$Hash without parameters" }
# P-256 (SP 800-186, Section 3.2.1.3): order n, field prime p and coefficient b (a = -3).
function ConvertFrom-Hex([string]$Hex) { [Numerics.BigInteger]::Parse("0$Hex", 'AllowHexSpecifier') }
$P256_N = ConvertFrom-Hex 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'
$P256_P = ConvertFrom-Hex 'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff'
$P256_B = ConvertFrom-Hex '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b'
# Minimal unsigned big-endian octets of a non-negative value, left-padded to Length octets.
function Get-UnsignedHex([Numerics.BigInteger]$Value, [int]$Length = 0) {
    (Get-Hex $Value.ToByteArray($true, $true)).PadLeft(2 * $Length, '0')
}
# A DER INTEGER (minimal two's complement) for Value.
function New-IntegerHex([Numerics.BigInteger]$Value) { New-Tlv '02' (Get-Hex $Value.ToByteArray($false, $true)) }

function Import-EcKey([string]$Name) {
    $key = [Security.Cryptography.ECDsa]::Create()
    $read = 0
    $key.ImportPkcs8PrivateKey([byte[]][Convert]::FromBase64String($testKeys.$Name), [ref]$read)
    $key
}
$ecP256 = Import-EcKey 'ec-p256'
$ecP384 = Import-EcKey 'ec-p384'
$ecP384Ca = Import-EcKey 'ec-p384-ca'
$ecP521 = Import-EcKey 'ec-p521'
$ecBp256 = Import-EcKey 'ec-bp256'

# ECDSA under Key over Data with Hash, deterministic (RFC 6979): the DER Ecdsa-Sig-Value.
function New-EcdsaSignature([byte[]]$Data, $Key, [string]$Hash) {
    $options = @('-rawin', '-digest', $Hash.ToLowerInvariant())
    $signature = Invoke-OpenSsl (@('pkeyutl', '-sign', '-keyform', 'DER', '-inkey', 'key.der') + $options +
        @('-pkeyopt', 'nonce-type:1', '-in', 'data', '-out', 'signature')) -Output 'signature' `
        -Inputs @{ 'key.der' = $Key.ExportPkcs8PrivateKey(); 'data' = $Data }
    Assert-EcdsaSignature $Data $Key $Hash $signature
    Write-Output -NoEnumerate $signature
}
# Check a valid ECDSA signature with OpenSSL and, except under SHA-224, with .NET.
function Assert-EcdsaSignature([byte[]]$Data, $Key, [string]$Hash, [byte[]]$Signature) {
    $valid = Invoke-OpenSsl @('pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', 'key.der', '-rawin', '-digest',
        $Hash.ToLowerInvariant(), '-in', 'data', '-sigfile', 'signature') -Check `
        -Inputs @{ 'key.der' = $Key.ExportSubjectPublicKeyInfo(); 'data' = $Data; 'signature' = $Signature }
    if (-not $valid) { throw "An ECDSA signature ($Hash) does not verify with OpenSSL" }
    if ($Hash -ne 'SHA224' -and -not $Key.VerifyData($Data, $Signature, [Security.Cryptography.HashAlgorithmName]::new($Hash),
            [Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)) {
        throw "An ECDSA signature ($Hash) does not verify with .NET"
    }
}
# (r, s) of a DER Ecdsa-Sig-Value.
function Split-EcdsaSignature([byte[]]$Der) {
    $value = [System.Formats.Asn1.AsnReader]::new($Der, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
    $r = $value.ReadInteger(); $s = $value.ReadInteger(); $value.ThrowIfNotEmpty()
    , @($r, $s)
}
function Join-EcdsaSignature([string]$RHex, [string]$SHex) { Write-Output -NoEnumerate ([Convert]::FromHexString((New-Tlv '30' $RHex, $SHex))) }

# Certificate for the EC key Key (SubjectPublicKeyInfo as .NET writes it: namedCurve,
# uncompressed point) under IssuerCert, signed with sha256WithRSAEncryption by the RSA key
# SignerKey: the issuer's key for an RSA issuer, a placeholder before ConvertTo-EcdsaSigned.
function New-EcCertificate {
    param([string]$Subject, $Key, $IssuerCert, $SignerKey, [string]$NotBefore, [string]$NotAfter, [byte[]]$Serial, [object[]]$Extensions)
    $publicKey = [Security.Cryptography.X509Certificates.PublicKey]::new($Key)
    $req = New-Object "$X509.CertificateRequest" -ArgumentList ([Security.Cryptography.X509Certificates.X500DistinguishedName]::new($Subject)), $publicKey, $HASH_SHA256
    $req.CertificateExtensions.Add((New-Object "$X509.X509SubjectKeyIdentifierExtension" -ArgumentList $publicKey, $false))
    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($IssuerCert, $true, $false))
    foreach ($e in $Extensions) { $req.CertificateExtensions.Add($e) }
    $generator = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($SignerKey, $PKCS1)
    Write-Output -NoEnumerate $req.Create($IssuerCert.SubjectName, $generator, (Get-Utc $NotBefore), (Get-Utc $NotAfter), $Serial).RawData
}
# A structure from .NET (sha256WithRSAEncryption) signed again by the EC key Key with
# ecdsa-with-Hash; -Pairs edits the TBS further.
function ConvertTo-EcdsaSigned([byte[]]$Der, $Key, [string]$Hash, [string[]]$Pairs = @()) {
    $tbs = Edit-Tbs (Split-Signed $Der)[0] (@($ALG_SHA256_RSA, $ECDSA_ALG[$Hash]) + $Pairs)
    Join-Signed $tbs $ECDSA_ALG[$Hash] (New-EcdsaSignature ([Convert]::FromHexString($tbs)) $Key $Hash)
}
# A certificate from .NET with its TBS edited by -Pairs, signed again by the RSA key SignerKey.
function ConvertTo-RsaSigned([byte[]]$Der, $SignerKey, [string[]]$Pairs) {
    $tbs = Edit-Tbs (Split-Signed $Der)[0] $Pairs
    Join-Signed $tbs $ALG_SHA256_RSA $SignerKey.SignData([Convert]::FromHexString($tbs), $HASH_SHA256, $PKCS1)
}

# x0 variants under the TSA CA (sha256WithRSAEncryption) with the extensions of cert-tsa.der.
function Get-X0Extensions([string]$Cdp = 'http://pqc-ers-test.invalid/tsa-ca.crl') {
    @((New-KeyUsage 'DigitalSignature'), (New-Object "$X509.X509EnhancedKeyUsageExtension" -ArgumentList $ekuOids, $true),
        (New-CrlDistributionPoint $Cdp))
}
function New-EcTsaCertificate($Key, [int]$Serial, $IssuerCert = $caCert, $SignerKey = $caKey, [string]$Cdp = 'http://pqc-ers-test.invalid/tsa-ca.crl') {
    New-EcCertificate -Subject $TSA_NAME -Key $Key -IssuerCert $IssuerCert -SignerKey $SignerKey -NotBefore '2026-02-01T00:00:00Z' `
        -NotAfter '2031-02-01T00:00:00Z' -Serial ([byte[]](0x10, $Serial)) -Extensions (Get-X0Extensions $Cdp)
}
$ecCerts = @{}
foreach ($v in @(
        @{ File = 'cert-tsa-p256.der'; Key = $ecP256; Serial = 0x80; Fact = 'EC P-256 (test-keys.json: ec-p256), namedCurve, uncompressed point'
            Rules = 'K3 (ECDSA key of x0 on P-256)'; Vectors = 'ok-ecdsa-p256-sha256, ok-ecdsa-p256-sha384, ok-ecdsa-p256-sha512, ok-ecdsa-signature-leading-zero, err-ecdsa-*, ind-ecdsa-sha224, ind-ecdsa-sha1, ind-ecdsa-signature-r-equals-n-ess-unsupported' },
        @{ File = 'cert-tsa-p384.der'; Key = $ecP384; Serial = 0x81; Fact = 'EC P-384 (test-keys.json: ec-p384), namedCurve, uncompressed point'
            Rules = 'K3 (ECDSA key of x0 on P-384)'; Vectors = 'ok-ecdsa-p384-sha256, ok-ecdsa-p384-sha384, ok-ecdsa-p384-sha512' },
        @{ File = 'cert-tsa-p521.der'; Key = $ecP521; Serial = 0x83; Fact = 'EC P-521 (test-keys.json: ec-p521), namedCurve secp521r1, uncompressed point'
            Rules = 'K3, P1 (curve outside the profile, E7)'; Vectors = 'ind-ecdsa-p521' },
        @{ File = 'cert-tsa-bp256.der'; Key = $ecBp256; Serial = 0x84; Fact = 'EC brainpoolP256r1 (test-keys.json: ec-bp256), namedCurve, uncompressed point'
            Rules = 'K3, P1 (curve outside the profile, E7)'; Vectors = 'ind-ecdsa-brainpool256' })) {
    $der = New-EcTsaCertificate $v.Key $v.Serial
    $ecCerts[$v.File] = Import-Certificate7a $der
    Write-Artefact $v.File $der -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME ('10{0:x2}' -f $v.Serial) $x0Validity `
            "$($v.Fact); signature: sha256WithRSAEncryption" $X0_STANDARD) -Rules $v.Rules -Vectors $v.Vectors
}

# x0 variants with the key of cert-tsa-p256.der in another subjectPublicKeyInfo (the
# subjectKeyIdentifier stays the one of the uncompressed point).
$p256Spki = Get-Hex $ecP256.ExportSubjectPublicKeyInfo()
$p256Alg = '301306072a8648ce3d020106082a8648ce3d030107'   # id-ecPublicKey, namedCurve secp256r1
$q = $ecP256.ExportParameters($false).Q
$p256X = ConvertFrom-Hex (Get-Hex $q.X); $p256Y = ConvertFrom-Hex (Get-Hex $q.Y)
function Test-OnP256([Numerics.BigInteger]$X, [Numerics.BigInteger]$Y) {
    $rhs = ([Numerics.BigInteger]::ModPow($X, 3, $P256_P) - $X * 3 + $P256_B) % $P256_P
    if ($rhs -lt 0) { $rhs += $P256_P }
    [Numerics.BigInteger]::ModPow($Y, 2, $P256_P) -eq $rhs
}
if ($p256Spki -ne (New-Tlv '30' $p256Alg, (New-Tlv '03' ('0004' + (Get-UnsignedHex $p256X 32) + (Get-UnsignedHex $p256Y 32)))) -or
    -not (Test-OnP256 $p256X $p256Y)) {
    throw 'The key ec-p256 must be a P-256 point in the uncompressed form, on the curve'
}
$yOdd = -not $p256Y.IsEven
$xHex = Get-UnsignedHex $p256X 32; $yHex = Get-UnsignedHex $p256Y 32
# Not on the curve: y + 1.
$yOff = ($p256Y + 1) % $P256_P
if (Test-OnP256 $p256X $yOff) { throw 'y + 1 must not be on the curve' }
# Compressed with an x that has no y: the first x from 1 whose right-hand side is no square
# modulo p (Euler's criterion).
$xNone = [Numerics.BigInteger]::One
while ($true) {
    $rhs = ([Numerics.BigInteger]::ModPow($xNone, 3, $P256_P) - $xNone * 3 + $P256_B) % $P256_P
    if ($rhs -lt 0) { $rhs += $P256_P }
    if ([Numerics.BigInteger]::ModPow($rhs, ($P256_P - 1) / 2, $P256_P) -eq $P256_P - 1) { break }
    $xNone += 1
}
# specifiedCurve: the explicit parameters of P-256 as the pinned OpenSSL writes them.
$p256Explicit = Get-Hex (Invoke-OpenSsl @('ecparam', '-name', 'prime256v1', '-param_enc', 'explicit', '-outform', 'DER', '-out', 'params.der') -Output 'params.der')
function New-P256Spki([string]$Alg, [string]$Point) { New-Tlv '30' $Alg, (New-Tlv '03' ('00' + $Point)) }
$uncompressed = "04$xHex$yHex"
foreach ($v in @(
        @{ File = 'cert-tsa-p256-compressed.der'; Serial = 0x82; Spki = (New-P256Spki $p256Alg "$(if ($yOdd) { '03' } else { '02' })$xHex")
            Fact = 'compressed point (RFC 5480, Section 2.2: MAY)'; Rules = 'K3 (compressed EC point, E6)'; Vectors = 'ok-ecdsa-key-compressed' },
        @{ File = 'cert-tsa-ec-parameters-absent.der'; Serial = 0x85; Spki = (New-P256Spki (New-Tlv '30' $OID_EC_PUBLIC_KEY) $uncompressed)
            Fact = 'id-ecPublicKey without parameters'; Rules = 'K3, X1 (namedCurve missing, RFC 5480, Section 2.1.1)'; Vectors = 'ind-ecdsa-key-parameters-absent' },
        @{ File = 'cert-tsa-ec-implicit-curve.der'; Serial = 0x86; Spki = (New-P256Spki (New-Tlv '30' $OID_EC_PUBLIC_KEY, '0500') $uncompressed)
            Fact = 'id-ecPublicKey with implicitCurve (NULL)'; Rules = 'K3, X1 (implicitCurve, RFC 5480, Section 2.1.1)'; Vectors = 'ind-ecdsa-key-implicit-curve' },
        @{ File = 'cert-tsa-ec-specified-curve.der'; Serial = 0x87; Spki = (New-P256Spki (New-Tlv '30' $OID_EC_PUBLIC_KEY, $p256Explicit) $uncompressed)
            Fact = 'id-ecPublicKey with specifiedCurve (the explicit parameters of P-256 from OpenSSL)'; Rules = 'K3, X1 (specifiedCurve, RFC 5480, Section 2.1.1)'
            Vectors = 'ind-ecdsa-key-specified-curve' },
        @{ File = 'cert-tsa-ec-not-on-curve.der'; Serial = 0x88; Spki = (New-P256Spki $p256Alg "04$xHex$(Get-UnsignedHex $yOff 32)")
            Fact = 'uncompressed point (x, y + 1), not on the curve'; Rules = 'K3, X1 (point not on the curve)'; Vectors = 'ind-ecdsa-key-not-on-curve' },
        @{ File = 'cert-tsa-ec-hybrid.der'; Serial = 0x89; Spki = (New-P256Spki $p256Alg "$(if ($yOdd) { '07' } else { '06' })$xHex$yHex")
            Fact = 'hybrid point (06 or 07, RFC 5480, Section 2.2: MUST NOT)'; Rules = 'K3, X1 (hybrid EC point)'; Vectors = 'ind-ecdsa-key-hybrid' },
        @{ File = 'cert-tsa-ec-compressed-invalid.der'; Serial = 0x8a; Spki = (New-P256Spki $p256Alg "02$(Get-UnsignedHex $xNone 32)")
            Fact = "compressed point with x = $xNone, for which no y exists"; Rules = 'K3, X1 (compressed EC point off the curve)'; Vectors = 'ind-ecdsa-key-compressed-invalid' })) {
    $der = ConvertTo-RsaSigned (New-EcTsaCertificate $ecP256 $v.Serial) $caKey @($p256Spki, $v.Spki)
    $ecCerts[$v.File] = Import-Certificate7a $der
    Write-Artefact $v.File $der -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME ('10{0:x2}' -f $v.Serial) $x0Validity `
            "EC P-256 (key of cert-tsa-p256.der), $($v.Fact); signature: sha256WithRSAEncryption" $X0_STANDARD) -Rules $v.Rules -Vectors $v.Vectors
}

# EC branch: TSA CAs with EC keys, issued by the root (sha256WithRSAEncryption), and x0 under them.
$CA_P384_NAME = 'CN=pqc-ers Test TSA CA P-384, O=pqc-ers Test PKI'
$CA_P521_NAME = 'CN=pqc-ers Test TSA CA P-521, O=pqc-ers Test PKI'
function New-EcCa([string]$Subject, $Key, [int]$Serial) {
    New-EcCertificate -Subject $Subject -Key $Key -IssuerCert $rootCert -SignerKey $rootKey -NotBefore '2026-01-01T00:00:00Z' `
        -NotAfter '2036-01-01T00:00:00Z' -Serial ([byte[]](0x10, $Serial)) -Extensions @(
        (New-Object "$X509.X509BasicConstraintsExtension" -ArgumentList $true, $true, 0, $true), (New-KeyUsage 'KeyCertSign, CrlSign'),
        (New-CrlDistributionPoint 'http://pqc-ers-test.invalid/root-ca.crl'))
}
$caP384Der = New-EcCa $CA_P384_NAME $ecP384Ca 0x8b
$caP384 = Import-Certificate7a $caP384Der
Write-Artefact 'cert-tsa-ca-p384.der' $caP384Der -Facts (Get-CertFacts 'certificate, x1 (EC TSA CA), issued by cert-root-ca.der' $CA_P384_NAME '108b' $x1Validity `
        'EC P-384 (test-keys.json: ec-p384-ca), namedCurve, uncompressed point; signature: sha256WithRSAEncryption' $X1_STANDARD) `
    -Rules 'Z1, W1 (index 1 of the EC branch)' -Vectors 'ok-path-ecdsa-p384, ok-path-competing-ecdsa-*, ind-path-ecdsa-sha224, *-crl-ecdsa-*'
$caP521Der = New-EcCa $CA_P521_NAME $ecP521 0x8e
$caP521 = Import-Certificate7a $caP521Der
Write-Artefact 'cert-tsa-ca-p521.der' $caP521Der -Facts (Get-CertFacts 'certificate, x1 (EC TSA CA), issued by cert-root-ca.der' $CA_P521_NAME '108e' $x1Validity `
        'EC P-521 (test-keys.json: ec-p521), namedCurve secp521r1, uncompressed point; signature: sha256WithRSAEncryption' $X1_STANDARD) `
    -Rules 'Z1, P1 (key of x1 on a curve outside the profile)' -Vectors 'ind-path-ecdsa-p521-ca'
foreach ($v in @(
        @{ File = 'cert-tsa-p256-ec-ca.der'; Serial = 0x8c; Issuer = $caP384; IssuerFile = 'cert-tsa-ca-p384.der'; IssuerKey = $ecP384Ca; Hash = 'SHA384'
            Cdp = 'http://pqc-ers-test.invalid/tsa-ca-p384.crl'; Rules = 'Z1, W1 (x0 signed with ECDSA)'
            Vectors = 'ok-path-ecdsa-p384, ok-path-competing-ecdsa-*, *-crl-ecdsa-*' },
        @{ File = 'cert-tsa-p256-ec-ca-sha224.der'; Serial = 0x8d; Issuer = $caP384; IssuerFile = 'cert-tsa-ca-p384.der'; IssuerKey = $ecP384Ca; Hash = 'SHA224'
            Cdp = 'http://pqc-ers-test.invalid/tsa-ca-p384.crl'; Rules = 'Z1, P1 (ecdsa-with-SHA224 in the path)'; Vectors = 'ind-path-ecdsa-sha224' },
        @{ File = 'cert-tsa-p256-p521-ca.der'; Serial = 0x8f; Issuer = $caP521; IssuerFile = 'cert-tsa-ca-p521.der'; IssuerKey = $ecP521; Hash = 'SHA512'
            Cdp = 'http://pqc-ers-test.invalid/tsa-ca-p521.crl'; Rules = 'Z1, P1 (issuer key on P-521)'; Vectors = 'ind-path-ecdsa-p521-ca' })) {
    $der = ConvertTo-EcdsaSigned (New-EcTsaCertificate $ecP256 $v.Serial -IssuerCert $v.Issuer -SignerKey $rootKey -Cdp $v.Cdp) $v.IssuerKey $v.Hash
    $ecCerts[$v.File] = Import-Certificate7a $der
    Write-Artefact $v.File $der -Facts (Get-CertFacts "certificate, x0 variant issued by $($v.IssuerFile)" $TSA_NAME ('10{0:x2}' -f $v.Serial) $x0Validity `
            "EC P-256 (key of cert-tsa-p256.der); signature: ecdsa-with-$($v.Hash), signed with OpenSSL (RFC 6979)" "$X0_STANDARD; cRLDistributionPoints $($v.Cdp)") `
        -Rules $v.Rules -Vectors $v.Vectors
}
# Competing x1 for cert-tsa-p256-ec-ca.der: the name and key of cert-tsa-ca-p384.der (and its
# subjectKeyIdentifier) with parameters that the profile and Bouncy Castle's policy refuse.
$p384CaSpki = Get-Hex $ecP384Ca.ExportSubjectPublicKeyInfo()
$reader = [System.Formats.Asn1.AsnReader]::new($ecP384Ca.ExportSubjectPublicKeyInfo(), [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
$null = $reader.ReadEncodedValue(); $p384CaKeyBits = Get-Hex $reader.ReadEncodedValue().ToArray(); $reader.ThrowIfNotEmpty()
$p384Explicit = Get-Hex (Invoke-OpenSsl @('ecparam', '-name', 'secp384r1', '-param_enc', 'explicit', '-outform', 'DER', '-out', 'params.der') -Output 'params.der')
foreach ($v in @(
        @{ File = 'cert-tsa-ca-p384-implicit-curve.der'; Serial = 0x90; Alg = (New-Tlv '30' $OID_EC_PUBLIC_KEY, '0500'); Fact = 'implicitCurve (NULL)'
            Vectors = 'ok-path-competing-ecdsa-implicit-curve-first' },
        @{ File = 'cert-tsa-ca-p384-specified-curve.der'; Serial = 0x91; Alg = (New-Tlv '30' $OID_EC_PUBLIC_KEY, $p384Explicit)
            Fact = 'specifiedCurve (the explicit parameters of P-384 from OpenSSL)'; Vectors = 'ok-path-competing-ecdsa-specified-curve-second' })) {
    $der = ConvertTo-RsaSigned (New-EcCa $CA_P384_NAME $ecP384Ca $v.Serial) $rootKey @($p384CaSpki, (New-Tlv '30' $v.Alg, $p384CaKeyBits))
    Write-Artefact $v.File $der -Facts (Get-CertFacts 'certificate, competing x1 variant of cert-tsa-ca-p384.der, issued by cert-root-ca.der' $CA_P384_NAME ('10{0:x2}' -f $v.Serial) $x1Validity `
            "EC P-384 (key of cert-tsa-ca-p384.der) under id-ecPublicKey with $($v.Fact); signature: sha256WithRSAEncryption" $X1_STANDARD) `
        -Rules 'Z1 (competing x1 that the profile and the verifier policy refuse: the search goes on)' -Vectors $v.Vectors
}
$caP384ImplicitDer = $artefacts['cert-tsa-ca-p384-implicit-curve.der']; $caP384SpecifiedDer = $artefacts['cert-tsa-ca-p384-specified-curve.der']
if (-not (Test-DerBefore $caP384ImplicitDer $caP384Der) -or -not (Test-DerBefore $caP384Der $caP384SpecifiedDer)) {
    throw 'The x1 candidates must sort as cert-tsa-ca-p384-implicit-curve.der, cert-tsa-ca-p384.der, cert-tsa-ca-p384-specified-curve.der'
}

# CRLs of cert-tsa-ca-p384.der for x0, current at T_ref, signed with ECDSA.
function New-EcCaCrl([int]$Number, [string]$Hash) {
    $builder = New-Object "$X509.CertificateRevocationListBuilder"
    $akid = [Security.Cryptography.X509Certificates.X509AuthorityKeyIdentifierExtension]::CreateFromCertificate($caP384, $true, $false)
    $generator = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($rootKey, $PKCS1)
    $der = $builder.Build($caP384.SubjectName, $generator, [Numerics.BigInteger]$Number, (Get-Utc '2027-01-20T00:00:00Z'), $HASH_SHA256, $akid,
        [Nullable[DateTimeOffset]](Get-Utc '2027-01-10T00:00:00Z'))
    ConvertTo-EcdsaSigned $der $ecP384Ca $Hash
}
$crlP384 = New-EcCaCrl 7101 SHA384
$crlP384Sha224 = New-EcCaCrl 7102 SHA224
$crlParts = Split-Signed (New-EcCaCrl 7103 SHA384)
$crlSignature = (Split-EcdsaSignature ([Convert]::FromHexString($crlParts[2].Substring(6))))
if ($crlParts[2].Substring(0, 6) -notmatch '^03..00$') { throw 'Unexpected CRL signature BIT STRING' }
$crlModified = Join-Signed $crlParts[0] $crlParts[1] (Join-EcdsaSignature (New-IntegerHex $crlSignature[0]) (New-IntegerHex ([Numerics.BigInteger]::op_ExclusiveOr($crlSignature[1], 1))))
foreach ($v in @(
        @{ File = 'crl-ca-p384-current.der'; Bytes = $crlP384; Number = 7101; Fact = 'ecdsa-with-SHA384'
            Rules = 'W1 (CRL signed with ECDSA)'; Vectors = 'ok-path-ecdsa-p384, ok-path-competing-ecdsa-*, ok-crl-ecdsa-sha224-replaced' },
        @{ File = 'crl-ca-p384-current-sha224.der'; Bytes = $crlP384Sha224; Number = 7102; Fact = 'ecdsa-with-SHA224'
            Rules = 'W1, P1 (CRL signature outside the profile)'; Vectors = 'ind-crl-ecdsa-sha224, ok-crl-ecdsa-sha224-replaced' },
        @{ File = 'crl-ca-p384-current-modified.der'; Bytes = $crlModified; Number = 7103; Fact = 'ecdsa-with-SHA384 with the lowest bit of s flipped'
            Rules = 'W1 (CRL signature invalid)'; Vectors = 'ind-crl-ecdsa-signature-modified' })) {
    Write-Artefact $v.File $v.Bytes -Facts @('kind: CRL v2, issued by cert-tsa-ca-p384.der', "crlNumber: $($v.Number)",
        'thisUpdate: 2027-01-10T00:00:00Z', 'nextUpdate: 2027-01-20T00:00:00Z', 'revokedCertificates: none',
        "extensions: authorityKeyIdentifier, cRLNumber; signature: $($v.Fact), signed with OpenSSL (RFC 6979)") -Rules $v.Rules -Vectors $v.Vectors
}

# Tokens: signed attributes as for the RSASSA-PSS tokens for the signer certificate, signed with ECDSA.
$p256 = $ecCerts['cert-tsa-p256.der']
$ecdsaSignatures = @{}
foreach ($v in @(
        @{ Base = 'p256'; Cert = $p256; File = 'cert-tsa-p256.der'; Key = $ecP256 },
        @{ Base = 'p384'; Cert = $ecCerts['cert-tsa-p384.der']; File = 'cert-tsa-p384.der'; Key = $ecP384 })) {
    foreach ($hash in @('SHA256', 'SHA384', 'SHA512')) {
        $name = "$($v.Base)-$($hash.ToLowerInvariant())"
        $signature = New-EcdsaSignature (Get-AttributeSetBytes7a $hash $v.Cert) $v.Key $hash
        $ecdsaSignatures[$name] = $signature
        Write-Token7a "token-ecdsa-$name.der" $hash $ECDSA_ALG[$hash] "$(Get-EcdsaName $hash)" $signature -SignerCert $v.Cert -SignerFile $v.File `
            -Rules "K3 (ECDSA on $($v.Base.ToUpperInvariant() -replace 'P', 'P-'))" -Vectors "ok-ecdsa-$name"
    }
}
# Signature values of P-256 under SHA-256 in other forms. (r, n - s) is a valid signature too;
# for the first of SHA-256, SHA-384 and SHA-512 whose s lies below 2^255, n - s needs the
# leading 00 of a DER INTEGER and s does not.
$half = [Numerics.BigInteger]::Pow(2, 255)
$leading = $null
foreach ($hash in @('SHA256', 'SHA384', 'SHA512')) {
    $rs = Split-EcdsaSignature $ecdsaSignatures["p256-$($hash.ToLowerInvariant())"]
    if ($rs[1] -lt $half) { $leading = @{ Hash = $hash; R = $rs[0]; S = $rs[1] }; break }
}
if (-not $leading) { throw 'No P-256 signature with s below 2^255' }
$sHigh = $P256_N - $leading.S
$set = Get-AttributeSetBytes7a $leading.Hash $p256
$leadingZero = Join-EcdsaSignature (New-IntegerHex $leading.R) (New-IntegerHex $sHigh)
Assert-EcdsaSignature $set $ecP256 $leading.Hash $leadingZero
$rs256 = Split-EcdsaSignature $ecdsaSignatures['p256-sha256']
$r256 = New-IntegerHex $rs256[0]; $s256 = New-IntegerHex $rs256[1]
$sFlipped = [Numerics.BigInteger]::op_ExclusiveOr($rs256[1], 1)
if ($sFlipped -le 0 -or $sFlipped -ge $P256_N) { throw 's xor 1 must stay in [1, n - 1]' }
$nHex = New-IntegerHex $P256_N
$set224 = Get-AttributeSetBytes7a SHA224 $p256
$rs224 = Split-EcdsaSignature (New-EcdsaSignature $set224 $ecP256 SHA224)
$lh = $leading.Hash
foreach ($v in @(
        @{ Name = 'token-ecdsa-signature-leading-zero.der'; Digest = $lh; Signature = $leadingZero
            What = "(r, n - s) of the deterministic signature under $lh, whose s lies below 2^255: n - s needs the leading 00 of a DER INTEGER"
            Rules = 'K3 (necessary leading 00 in Ecdsa-Sig-Value)'; Vectors = 'ok-ecdsa-signature-leading-zero' },
        @{ Name = 'token-ecdsa-signature-leading-zero-missing.der'; Digest = $lh
            Signature = (Join-EcdsaSignature (New-IntegerHex $leading.R) (New-Tlv '02' (Get-UnsignedHex $sHigh 32)))
            What = 'as token-ecdsa-signature-leading-zero.der without the leading 00 of n - s: a negative INTEGER'
            Rules = 'K3, X2 (Ecdsa-Sig-Value with a negative s)'; Vectors = 'err-ecdsa-signature-leading-zero-missing' },
        @{ Name = 'token-ecdsa-signature-not-der.der'; Digest = $lh
            Signature = (Join-EcdsaSignature (New-IntegerHex $leading.R) (New-Tlv '02' ('00' + (Get-UnsignedHex $leading.S))))
            What = "the deterministic signature under $lh with a superfluous leading 00 before s (not DER)"
            Rules = 'K3, X2 (Ecdsa-Sig-Value not in DER)'; Vectors = 'err-ecdsa-signature-not-der' },
        @{ Name = 'token-ecdsa-signature-trailing-data.der'; Digest = 'SHA256'
            Signature = ([Convert]::FromHexString((Get-Hex $ecdsaSignatures['p256-sha256']) + '0500'))
            What = 'the signature of token-ecdsa-p256-sha256.der followed by NULL (05 00)'
            Rules = 'K3, X2 (data after Ecdsa-Sig-Value)'; Vectors = 'err-ecdsa-signature-trailing-data' },
        @{ Name = 'token-ecdsa-signature-p1363.der'; Digest = 'SHA256'
            Signature = ([Convert]::FromHexString((Get-UnsignedHex $rs256[0] 32) + (Get-UnsignedHex $rs256[1] 32)))
            What = 'the signature of token-ecdsa-p256-sha256.der as r || s (IEEE P1363, 64 octets) instead of DER'
            Rules = 'K3, X2 (no Ecdsa-Sig-Value)'; Vectors = 'err-ecdsa-signature-p1363' },
        @{ Name = 'token-ecdsa-signature-modified.der'; Digest = 'SHA256'; Signature = (Join-EcdsaSignature $r256 (New-IntegerHex $sFlipped))
            What = 'the signature of token-ecdsa-p256-sha256.der with the lowest bit of s flipped'
            Rules = 'K3 (ECDSA signature invalid)'; Vectors = 'err-ecdsa-signature-modified' },
        @{ Name = 'token-ecdsa-signature-s-zero.der'; Digest = 'SHA256'; Signature = (Join-EcdsaSignature $r256 '020100')
            What = 'r of token-ecdsa-p256-sha256.der and s = 0'; Rules = 'K3, X2 (s outside [1, n - 1])'; Vectors = 'err-ecdsa-signature-s-zero' },
        @{ Name = 'token-ecdsa-signature-r-equals-n.der'; Digest = 'SHA256'; Signature = (Join-EcdsaSignature $nHex $s256)
            What = 'r = n of P-256 and s of token-ecdsa-p256-sha256.der'; Rules = 'K3, X2 (r outside [1, n - 1])'; Vectors = 'err-ecdsa-signature-r-equals-n' },
        @{ Name = 'token-ecdsa-signature-s-equals-n.der'; Digest = 'SHA256'; Signature = (Join-EcdsaSignature $r256 $nHex)
            What = 'r of token-ecdsa-p256-sha256.der and s = n of P-256'; Rules = 'K3, X2 (s outside [1, n - 1])'; Vectors = 'err-ecdsa-signature-s-equals-n' })) {
    Write-Token7a $v.Name $v.Digest $ECDSA_ALG[$v.Digest] "$(Get-EcdsaName $v.Digest); $($v.What)" $v.Signature `
        -SignerCert $p256 -SignerFile 'cert-tsa-p256.der' -Rules $v.Rules -Vectors $v.Vectors
}
Write-Token7a 'token-ecdsa-signature-r-equals-n-ess-unsupported.der' SHA256 $ECDSA_ALG['SHA256'] "$(Get-EcdsaName SHA256); r = n of P-256" `
    (Join-EcdsaSignature $nHex $s256) -SignerCert $p256 -SignerFile 'cert-tsa-p256.der' -EssUnsupported `
    -Rules 'K3, X2 (r = n; ESS hash unsupported, x0 not bound)' -Vectors 'ind-ecdsa-signature-r-equals-n-ess-unsupported'
$set256 = Get-AttributeSetBytes7a SHA256 $p256
foreach ($v in @(
        @{ Name = 'token-ecdsa-sha224-signature-r-equals-n.der'; Digest = 'SHA224'; Alg = $ECDSA_ALG['SHA224']
            Signature = (Join-EcdsaSignature $nHex (New-IntegerHex $rs224[1])); What = "$(Get-EcdsaName SHA224); r = n of P-256"
            Rules = 'K3, P1, X2 (r = n, before admission)'; Vectors = 'err-ecdsa-sha224-signature-r-equals-n' },
        @{ Name = 'token-ecdsa-null-parameters.der'; Digest = 'SHA256'; Alg = (New-Tlv '30' '06082a8648ce3d040302', '0500')
            Signature = $ecdsaSignatures['p256-sha256']; What = 'ecdsa-with-SHA256 with NULL parameters; the signature of token-ecdsa-p256-sha256.der'
            Rules = 'K3 (parameters must be absent, RFC 5758, Section 3.2, E5)'; Vectors = 'err-ecdsa-null-parameters' },
        @{ Name = 'token-ecdsa-digest-mismatch.der'; Digest = 'SHA256'; Alg = $ECDSA_ALG['SHA384']
            Signature = (New-EcdsaSignature $set256 $ecP256 SHA384)
            What = "$(Get-EcdsaName SHA384); signed over the signed attributes with SHA-384 although digestAlgorithm is SHA-256"
            Rules = 'K3 (RFC 5753, Section 2.1.1; RFC 8933, Section 3: SignatureDigestMismatch)'; Vectors = 'err-ecdsa-digest-mismatch' },
        @{ Name = 'token-ecdsa-sha224.der'; Digest = 'SHA224'; Alg = $ECDSA_ALG['SHA224']
            Signature = (Join-EcdsaSignature (New-IntegerHex $rs224[0]) (New-IntegerHex $rs224[1])); What = (Get-EcdsaName SHA224)
            Rules = 'K3, P1 (ecdsa-with-SHA224, G-28)'; Vectors = 'ind-ecdsa-sha224' },
        @{ Name = 'token-ecdsa-sha1.der'; Digest = 'SHA1'; Alg = $ECDSA_ALG['SHA1']
            Signature = (New-EcdsaSignature (Get-AttributeSetBytes7a SHA1 $p256) $ecP256 SHA1); What = (Get-EcdsaName SHA1)
            Rules = 'K3, P1 (ecdsa-with-SHA1, G-28)'; Vectors = 'ind-ecdsa-sha1' })) {
    Write-Token7a $v.Name $v.Digest $v.Alg $v.What $v.Signature -SignerCert $p256 -SignerFile 'cert-tsa-p256.der' -Rules $v.Rules -Vectors $v.Vectors
}
# Tokens of the other x0 variants, each signed with its own key.
foreach ($v in @(
        @{ Name = 'token-ecdsa-p521.der'; File = 'cert-tsa-p521.der'; Key = $ecP521; Hash = 'SHA512'; Rules = 'K3, P1 (curve P-521)'; Vectors = 'ind-ecdsa-p521' },
        @{ Name = 'token-ecdsa-bp256.der'; File = 'cert-tsa-bp256.der'; Key = $ecBp256; Hash = 'SHA256'; Rules = 'K3, P1 (curve brainpoolP256r1)'; Vectors = 'ind-ecdsa-brainpool256' },
        @{ Name = 'token-ecdsa-key-compressed.der'; File = 'cert-tsa-p256-compressed.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3 (compressed EC point, E6)'; Vectors = 'ok-ecdsa-key-compressed' },
        @{ Name = 'token-ecdsa-key-parameters-absent.der'; File = 'cert-tsa-ec-parameters-absent.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3, X1'; Vectors = 'ind-ecdsa-key-parameters-absent' },
        @{ Name = 'token-ecdsa-key-implicit-curve.der'; File = 'cert-tsa-ec-implicit-curve.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3, X1'; Vectors = 'ind-ecdsa-key-implicit-curve' },
        @{ Name = 'token-ecdsa-key-specified-curve.der'; File = 'cert-tsa-ec-specified-curve.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3, X1'; Vectors = 'ind-ecdsa-key-specified-curve' },
        @{ Name = 'token-ecdsa-key-not-on-curve.der'; File = 'cert-tsa-ec-not-on-curve.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3, X1'; Vectors = 'ind-ecdsa-key-not-on-curve' },
        @{ Name = 'token-ecdsa-key-hybrid.der'; File = 'cert-tsa-ec-hybrid.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3, X1'; Vectors = 'ind-ecdsa-key-hybrid' },
        @{ Name = 'token-ecdsa-key-compressed-invalid.der'; File = 'cert-tsa-ec-compressed-invalid.der'; Key = $ecP256; Hash = 'SHA256'; Rules = 'K3, X1'; Vectors = 'ind-ecdsa-key-compressed-invalid' },
        @{ Name = 'token-ecdsa-ec-ca.der'; File = 'cert-tsa-p256-ec-ca.der'; Key = $ecP256; Hash = 'SHA256'; Ca = $caP384; CaFile = 'cert-tsa-ca-p384.der'
            Rules = 'Z1, W1 (EC branch)'; Vectors = 'ok-path-ecdsa-p384, ok-path-competing-ecdsa-*, *-crl-ecdsa-*' },
        @{ Name = 'token-ecdsa-ec-ca-sha224.der'; File = 'cert-tsa-p256-ec-ca-sha224.der'; Key = $ecP256; Hash = 'SHA256'; Ca = $caP384; CaFile = 'cert-tsa-ca-p384.der'
            Rules = 'Z1, P1 (ecdsa-with-SHA224 in the path)'; Vectors = 'ind-path-ecdsa-sha224' },
        @{ Name = 'token-ecdsa-p521-ca.der'; File = 'cert-tsa-p256-p521-ca.der'; Key = $ecP256; Hash = 'SHA256'; Ca = $caP521; CaFile = 'cert-tsa-ca-p521.der'
            Rules = 'Z1, P1 (issuer key on P-521)'; Vectors = 'ind-path-ecdsa-p521-ca' })) {
    $cert = $ecCerts[$v.File]
    $tokenArgs = @{ SignerCert = $cert; SignerFile = $v.File; Rules = $v.Rules; Vectors = $v.Vectors }
    if ($v['Ca']) { $tokenArgs.CaCert = $v.Ca; $tokenArgs.CaFile = $v.CaFile }
    Write-Token7a $v.Name $v.Hash $ECDSA_ALG[$v.Hash] (Get-EcdsaName $v.Hash) (New-EcdsaSignature (Get-AttributeSetBytes7a $v.Hash $cert) $v.Key $v.Hash) @tokenArgs
}
# RSASSA-PSS salt bound without a known hash (RFC 8017, Section 9.1.1): sLen + 2 > emLen.
Write-Token7a 'token-pss-hash-unknown-salt-255.der' SHA256 (New-PssAlgId @((New-Tlv 'a0' (New-Tlv '30' $OID_UNKNOWN_HASH_3)),
        (New-Tlv 'a1' (New-Tlv '30' $OID_MGF1, (New-Tlv '30' $OID_UNKNOWN_HASH_3))), (New-Tlv 'a2' (New-SaltHex 255)))) `
    'id-RSASSA-PSS (hash 2.999.20.3, MGF1 2.999.20.3, salt 255); the signature is the one of token-pss-sha256.der' $pss256 `
    -Rules 'K3, P1, X2 (sLen + 2 = 257 > emLen 256 whatever the hash)' -Vectors 'err-pss-hash-unknown-salt-255'

# ECDSA vectors.
$ECDSA_224 = '1.2.840.10045.4.3.1'
foreach ($v in @(
        @{ Name = 'ok-ecdsa-p256-sha256'; Expect = 'ok'; Rule = 'K3 (ECDSA)'; Comment = 'x0 with an EC key on P-256; SignerInfo with ecdsa-with-SHA256, signer digest SHA-256.' },
        @{ Name = 'ok-ecdsa-p256-sha384'; Expect = 'ok'; Rule = 'K3 (ECDSA)'; Comment = 'P-256 with ecdsa-with-SHA384, signer digest SHA-384.' },
        @{ Name = 'ok-ecdsa-p256-sha512'; Expect = 'ok'; Rule = 'K3 (ECDSA)'; Comment = 'P-256 with ecdsa-with-SHA512, signer digest SHA-512.' },
        @{ Name = 'ok-ecdsa-p384-sha256'; Expect = 'ok'; Rule = 'K3 (ECDSA)'; Comment = 'x0 with an EC key on P-384; ecdsa-with-SHA256, signer digest SHA-256.' },
        @{ Name = 'ok-ecdsa-p384-sha384'; Expect = 'ok'; Rule = 'K3 (ECDSA)'; Comment = 'P-384 with ecdsa-with-SHA384, signer digest SHA-384.' },
        @{ Name = 'ok-ecdsa-p384-sha512'; Expect = 'ok'; Rule = 'K3 (ECDSA)'; Comment = 'P-384 with ecdsa-with-SHA512, signer digest SHA-512.' },
        @{ Name = 'ok-ecdsa-key-compressed'; Expect = 'ok'; Rule = 'K3 (ECDSA, E6)'
            Comment = 'The key of x0 is a compressed point (RFC 5480, Section 2.2: MAY be supported); it is accepted.' },
        @{ Name = 'ok-ecdsa-signature-leading-zero'; Expect = 'ok'; Rule = 'K3 (ECDSA)'
            Comment = 'Ecdsa-Sig-Value whose s needs the leading 00 of a DER INTEGER (high bit set): valid.' },
        @{ Name = 'err-ecdsa-signature-leading-zero-missing'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'As ok-ecdsa-signature-leading-zero without that 00: s is a negative INTEGER, which no signature has.' },
        @{ Name = 'err-ecdsa-signature-not-der'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'Ecdsa-Sig-Value with a superfluous leading 00 before s: not DER (RFC 5753, Section 2.1.1).' },
        @{ Name = 'err-ecdsa-signature-trailing-data'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'A valid Ecdsa-Sig-Value followed by 05 00 in the signature value.' },
        @{ Name = 'err-ecdsa-signature-p1363'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'The signature value is r || s (IEEE P1363) instead of the DER Ecdsa-Sig-Value.' },
        @{ Name = 'err-ecdsa-signature-modified'; Expect = 'TsaSignatureInvalid'; Rule = 'K3'
            Comment = 'ECDSA signature with the lowest bit of s flipped: well-formed and in range, but invalid.' },
        @{ Name = 'err-ecdsa-signature-s-zero'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 's = 0: outside [1, n - 1] (FIPS 186-5, Section 6.4.2, step 1).' },
        @{ Name = 'err-ecdsa-signature-r-equals-n'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'r = n of P-256: outside [1, n - 1].' },
        @{ Name = 'err-ecdsa-signature-s-equals-n'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 's = n of P-256: outside [1, n - 1].' },
        @{ Name = 'err-ecdsa-sha224-signature-r-equals-n'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'
            Reasons = "Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=$ECDSA_224"
            Comment = 'ecdsa-with-SHA224 (not supported) with r = n: the form check needs no admission of the algorithm, and the',
            'SHA-256 certHash binds x0 (X2), so the signature is invalid.' },
        @{ Name = 'ind-ecdsa-signature-r-equals-n-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, X2'
            Reasons = 'Unsupported oid=2.999.20.2; X0NotBound TsaSignatureInvalid'
            Comment = 'As err-ecdsa-signature-r-equals-n, but the ESSCertIDv2 uses the unknown hash 2.999.20.2: x0 is selected',
            'by issuerSerial only, so the malformed signature is not invalid (X2).' },
        @{ Name = 'err-ecdsa-null-parameters'; Expect = 'AlgorithmParameters'; Detail = 'oid=1.2.840.10045.4.3.2'; Rule = 'K3 (E5)'
            Comment = 'ecdsa-with-SHA256 with NULL parameters: RFC 5758, Section 3.2, says the encoding "MUST omit the parameters field".' },
        @{ Name = 'err-ecdsa-digest-mismatch'; Expect = 'SignatureDigestMismatch'; Rule = 'K3 (RFC 5753, RFC 8933)'
            Detail = 'signature_hash=2.16.840.1.101.3.4.2.2 digest=2.16.840.1.101.3.4.2.1'
            Comment = 'ecdsa-with-SHA384 with signer digest SHA-256: RFC 5753, Section 2.1.1, requires the same hash (RFC 8933,',
            'Section 3). The signature itself is valid.' },
        @{ Name = 'ind-ecdsa-sha224'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'; Reasons = "Unsupported oid=2.16.840.1.101.3.4.2.4; Unsupported oid=$ECDSA_224"
            Comment = 'Signer digest SHA-224 and ecdsa-with-SHA224 (real signature): both not supported.' },
        @{ Name = 'ind-ecdsa-sha1'; Expect = 'Indeterminate'; Rule = 'K3, P1 (G-28)'; Reasons = 'Unsupported oid=1.3.14.3.2.26; Unsupported oid=1.2.840.10045.4.1'
            Comment = 'Signer digest SHA-1 and ecdsa-with-SHA1 (real signature): both not supported.' },
        @{ Name = 'ind-ecdsa-p521'; Expect = 'Indeterminate'; Rule = 'K3, P1 (E7)'; Reasons = 'Unsupported oid=1.3.132.0.35'; Token = 'token-ecdsa-p521.der'
            Comment = 'x0 has an EC key on P-521, outside the profile: not supported, named by its curve.' },
        @{ Name = 'ind-ecdsa-brainpool256'; Expect = 'Indeterminate'; Rule = 'K3, P1 (E7)'; Reasons = 'Unsupported oid=1.3.36.3.3.2.8.1.1.7'; Token = 'token-ecdsa-bp256.der'
            Comment = 'x0 has an EC key on brainpoolP256r1, outside the profile: not supported, named by its curve.' },
        @{ Name = 'ind-ecdsa-key-parameters-absent'; Expect = 'Indeterminate'; Rule = 'K3, X1'; Reasons = 'X0NotBound AlgorithmParameters oid=1.2.840.10045.2.1'
            Comment = 'The key of x0 is id-ecPublicKey without parameters; the namedCurve "MUST always be present" (RFC 5480,',
            'Section 2.1.1). A key that violates the profile is never used, so x0 is not bound.' },
        @{ Name = 'ind-ecdsa-key-implicit-curve'; Expect = 'Indeterminate'; Rule = 'K3, X1'; Reasons = 'X0NotBound AlgorithmParameters oid=1.2.840.10045.2.1'
            Comment = 'The key of x0 has implicitCurve (NULL), which "MUST NOT be used in PKIX" (RFC 5480, Section 2.1.1).' },
        @{ Name = 'ind-ecdsa-key-specified-curve'; Expect = 'Indeterminate'; Rule = 'K3, X1'; Reasons = 'X0NotBound AlgorithmParameters oid=1.2.840.10045.2.1'
            Comment = 'The key of x0 has specifiedCurve (explicit P-256 parameters), which "MUST NOT be used in PKIX".' },
        @{ Name = 'ind-ecdsa-key-not-on-curve'; Expect = 'Indeterminate'; Rule = 'K3, X1'; Reasons = 'X0NotBound MalformedDer offset=0'
            Comment = 'The key of x0 is a point (x, y + 1) that is not on P-256: not a key.' },
        @{ Name = 'ind-ecdsa-key-hybrid'; Expect = 'Indeterminate'; Rule = 'K3, X1'; Reasons = 'X0NotBound MalformedDer offset=0'
            Comment = 'The key of x0 is a hybrid point (06 or 07), which "MUST NOT be used" (RFC 5480, Section 2.2).' },
        @{ Name = 'ind-ecdsa-key-compressed-invalid'; Expect = 'Indeterminate'; Rule = 'K3, X1'; Reasons = 'X0NotBound MalformedDer offset=0'
            Comment = 'The key of x0 is a compressed point whose x has no y on P-256: not a key.' },
        @{ Name = 'err-pss-hash-unknown-salt-255'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, P1, X2'; Reasons = "Unsupported oid=$PSS_OID"
            Token = 'token-pss-hash-unknown-salt-255.der'
            Comment = 'RSASSA-PSS with the unknown hash 2.999.20.3 and salt 255 for RSA-2048: sLen + 2 = 257 > emLen = 256, so no',
            'signature can verify whatever the hash (RFC 8017, Section 9.1.1); the SHA-256 certHash binds x0 (X2).' })) {
    $token = if ($v['Token']) { $v.Token } else { "token-$($v.Name -replace '^(ok|ind|err)-', '').der" }
    $vectorArgs = @{ Case = $v.Name; Rule = $v.Rule; Expect = $v.Expect; Comment = $v.Comment; Record = (New-TspRecord -Token $token) }
    if ($v['Reasons']) { $vectorArgs.Reasons = $v.Reasons }
    if ($v['Detail']) { $vectorArgs.Detail = $v.Detail }
    Write-TspVector $v.Name @vectorArgs
}
$ecPath = @{ TrustAnchor = 'cert-root-ca.der'; Path = @('cert-tsa-p256-ec-ca.der', 'cert-tsa-ca-p384.der'); Record = (New-TspRecord -Token 'token-ecdsa-ec-ca.der') }
$GOOD_P384 = "Good crl=crl-ca-p384-current.der; $GOOD_ROOT"
Write-TspVector 'ok-path-ecdsa-p384' -Case 'ok-path-ecdsa-p384' -Rule 'Z1, W1 (ECDSA)' -Expect 'ok' @ecPath `
    -Comment 'x0 (P-256) is issued by an EC TSA CA (P-384) with ecdsa-with-SHA384; the CA''s current CRL is signed with',
        'ecdsa-with-SHA384.' `
    -Current @('crl-ca-p384-current.der', 'crl-root-current.der') -Revocation $GOOD_P384
Write-TspVector 'ind-path-ecdsa-sha224' -Revocation 'none' -Case 'ind-path-ecdsa-sha224' -Rule 'Z1, P1' -Expect 'Indeterminate' `
    -Reasons "PathAlgorithmRejected Unsupported oid=$ECDSA_224" `
    -Comment 'x0 is signed by the EC TSA CA with ecdsa-with-SHA224. The verifier policy refuses it; the diagnostic run names',
        'the algorithm.' `
    -Record (New-TspRecord -Token 'token-ecdsa-ec-ca-sha224.der')
Write-TspVector 'ind-path-ecdsa-p521-ca' -Revocation 'none' -Case 'ind-path-ecdsa-p521-ca' -Rule 'Z1, P1 (E7)' -Expect 'Indeterminate' `
    -Reasons 'PathAlgorithmRejected Unsupported oid=1.3.132.0.35' `
    -Comment 'x0 is signed by a TSA CA whose key lies on P-521: the verifier policy refuses the curve; the hint names it.' `
    -Record (New-TspRecord -Token 'token-ecdsa-p521-ca.der')
Write-TspVector 'ok-path-competing-ecdsa-implicit-curve-first' -Case 'ok-path-competing-ecdsa-implicit-curve-first' -Rule 'Z1, P1' -Expect 'ok' @ecPath `
    -Comment 'Two x1 candidates with the key of cert-tsa-ca-p384.der: cert-tsa-ca-p384-implicit-curve.der sorts first, but its',
        'key (implicitCurve) is refused by the verifier policy as by the profile, so the search goes on to cert-tsa-ca-p384.der.' `
    -Extra @('cert-tsa-ca-p384-implicit-curve.der') -Current @('crl-ca-p384-current.der', 'crl-root-current.der') -Revocation $GOOD_P384
Write-TspVector 'ok-path-competing-ecdsa-specified-curve-second' -Case 'ok-path-competing-ecdsa-specified-curve-second' -Rule 'Z1, P1' -Expect 'ok' @ecPath `
    -Comment 'Two x1 candidates with the key of cert-tsa-ca-p384.der: cert-tsa-ca-p384.der sorts first and is chosen;',
        'cert-tsa-ca-p384-specified-curve.der (specifiedCurve) is not needed.' `
    -Extra @('cert-tsa-ca-p384-specified-curve.der') -Current @('crl-ca-p384-current.der', 'crl-root-current.der') -Revocation $GOOD_P384
Write-TspVector 'ind-crl-ecdsa-sha224' -Case 'ind-crl-ecdsa-sha224' -Rule 'W1, P1' -Expect 'Indeterminate' @ecPath `
    -Reasons 'RevocationDataUnverifiable index=0' `
    -Comment 'The only current CRL for x0 is signed with ecdsa-with-SHA224: the profile refuses it.' `
    -Current @('crl-ca-p384-current-sha224.der', 'crl-root-current.der') `
    -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=crl-ca-p384-current-sha224.der:SignatureNotVerified; $GOOD_ROOT"
Write-TspVector 'ok-crl-ecdsa-sha224-replaced' -Case 'ok-crl-ecdsa-sha224-replaced' -Rule 'W1, P1' -Expect 'ok' @ecPath `
    -Comment 'As ind-crl-ecdsa-sha224 with crl-ca-p384-current.der (ecdsa-with-SHA384) as a usable replacement.' `
    -Current @('crl-ca-p384-current-sha224.der', 'crl-ca-p384-current.der', 'crl-root-current.der') `
    -Revocation "Good crl=crl-ca-p384-current.der rejected=crl-ca-p384-current-sha224.der:SignatureNotVerified; $GOOD_ROOT"
Write-TspVector 'ind-crl-ecdsa-signature-modified' -Case 'ind-crl-ecdsa-signature-modified' -Rule 'W1' -Expect 'Indeterminate' @ecPath `
    -Reasons 'RevocationDataUnverifiable index=0' `
    -Comment 'The only current CRL for x0 has an ECDSA signature with the lowest bit of s flipped: it does not verify.' `
    -Current @('crl-ca-p384-current-modified.der', 'crl-root-current.der') `
    -Revocation "Unknown RevocationDataUnverifiable index=0 rejected=crl-ca-p384-current-modified.der:SignatureNotVerified; $GOOD_ROOT"

# The form of an ECDSA signature value on a curve outside the profile (order
# unknown: DER, nothing trailing, r and s positive), and a signature algorithm of the other
# family than the key of x0. These tokens follow all earlier ones.
$p521Cert = $ecCerts['cert-tsa-p521.der']; $bp256Cert = $ecCerts['cert-tsa-bp256.der']
foreach ($v in @(
        @{ Curve = 'p521'; Cert = $p521Cert; File = 'cert-tsa-p521.der'; Key = $ecP521; Hash = 'SHA512'; Name = 'P-521' },
        @{ Curve = 'brainpool256'; Cert = $bp256Cert; File = 'cert-tsa-bp256.der'; Key = $ecBp256; Hash = 'SHA256'; Name = 'brainpoolP256r1' })) {
    $rs = Split-EcdsaSignature (New-EcdsaSignature (Get-AttributeSetBytes7a $v.Hash $v.Cert) $v.Key $v.Hash)
    $rZero = Join-EcdsaSignature '020100' (New-IntegerHex $rs[1])
    foreach ($form in @(
            @{ Suffix = 'empty-sequence'; Signature = ([byte[]](0x30, 0x00)); What = 'the signature value is an empty SEQUENCE (30 00)' },
            @{ Suffix = 'empty'; Signature = [byte[]]::new(0); What = 'the signature value is empty (zero octets)' },
            @{ Suffix = 'r-zero'; Signature = $rZero; What = "r = 0 and s of a deterministic signature under $($v.Hash)" })) {
        Write-Token7a "token-ecdsa-$($v.Curve)-signature-$($form.Suffix).der" $v.Hash $ECDSA_ALG[$v.Hash] "$(Get-EcdsaName $v.Hash); $($form.What)" `
            $form.Signature -SignerCert $v.Cert -SignerFile $v.File -Rules "K3, P1 (E7), X2 (Ecdsa-Sig-Value on $($v.Name), order not known)" `
            -Vectors "err-ecdsa-$($v.Curve)-signature-$($form.Suffix)"
    }
    if ($v.Curve -eq 'p521') {
        Write-Token7a 'token-ecdsa-p521-signature-r-zero-ess-unsupported.der' SHA512 $ECDSA_ALG['SHA512'] "$(Get-EcdsaName SHA512); r = 0" `
            $rZero -SignerCert $p521Cert -SignerFile 'cert-tsa-p521.der' -EssUnsupported `
            -Rules 'K3, P1 (E7), X2 (r = 0 on P-521; ESS hash unsupported, x0 not bound)' -Vectors 'ind-ecdsa-p521-signature-r-zero-ess-unsupported'
    }
}
$ecdsaRsaKey = New-EcdsaSignature (Get-AttributeSetBytes7a SHA256 $tsaCert) $ecP256 SHA256
$rsaEcKey = $tsaKey.SignData((Get-AttributeSetBytes7a SHA256 $p256), $HASH_SHA256, $PKCS1)
foreach ($v in @(
        @{ Name = 'token-ecdsa-signature-rsa-key.der'; Alg = $ECDSA_ALG['SHA256']; Signature = $ecdsaRsaKey; Cert = $tsaCert; File = 'cert-tsa.der'
            What = "$(Get-EcdsaName SHA256); a valid signature of the key of cert-tsa-p256.der, but x0 has an RSA key"
            Rules = 'K3, X2 (ECDSA signature, RSA key)'; Vectors = 'err-ecdsa-signature-rsa-key' },
        @{ Name = 'token-ecdsa-signature-rsa-key-ess-unsupported.der'; Alg = $ECDSA_ALG['SHA256']; Signature = $ecdsaRsaKey; Cert = $tsaCert; File = 'cert-tsa.der'
            Ess = $true; What = "$(Get-EcdsaName SHA256); the signature value of token-ecdsa-signature-rsa-key.der"
            Rules = 'K3, X2 (ECDSA signature, RSA key; ESS hash unsupported, x0 not bound)'; Vectors = 'ind-ecdsa-signature-rsa-key-ess-unsupported' },
        @{ Name = 'token-rsa-signature-ec-key.der'; Alg = $ALG_SHA256_RSA; Signature = $rsaEcKey; Cert = $p256; File = 'cert-tsa-p256.der'
            What = 'sha256WithRSAEncryption with NULL parameters; a valid signature of the key of cert-tsa.der, but x0 has an EC key'
            Rules = 'K3, X2 (RSA signature, EC key)'; Vectors = 'err-rsa-signature-ec-key' },
        @{ Name = 'token-rsa-signature-ec-key-ess-unsupported.der'; Alg = $ALG_SHA256_RSA; Signature = $rsaEcKey; Cert = $p256; File = 'cert-tsa-p256.der'
            Ess = $true; What = 'sha256WithRSAEncryption with NULL parameters; the signature value of token-rsa-signature-ec-key.der'
            Rules = 'K3, X2 (RSA signature, EC key; ESS hash unsupported, x0 not bound)'; Vectors = 'ind-rsa-signature-ec-key-ess-unsupported' },
        @{ Name = 'token-pss-signature-ec-key.der'; Alg = $PSS_SHA256; Signature = $pss256; Cert = $p256; File = 'cert-tsa-p256.der'
            What = "id-RSASSA-PSS $PSS_PROFILE_NOTE; the signature value of token-pss-sha256.der, but x0 has an EC key"
            Rules = 'K3, X2 (RSASSA-PSS signature, EC key)'; Vectors = 'err-pss-signature-ec-key' })) {
    Write-Token7a $v.Name SHA256 $v.Alg $v.What $v.Signature -SignerCert $v.Cert -SignerFile $v.File -EssUnsupported:([bool]$v['Ess']) `
        -Rules $v.Rules -Vectors $v.Vectors
}
foreach ($v in @(
        @{ Curve = 'p521'; Oid = '1.3.132.0.35'; Name = 'P-521' },
        @{ Curve = 'brainpool256'; Oid = '1.3.36.3.3.2.8.1.1.7'; Name = 'brainpoolP256r1' })) {
    foreach ($form in @(
            @{ Suffix = 'empty-sequence'; What = 'an empty SEQUENCE (30 00)' },
            @{ Suffix = 'empty'; What = 'empty (zero octets)' },
            @{ Suffix = 'r-zero'; What = 'an Ecdsa-Sig-Value with r = 0' })) {
        $name = "err-ecdsa-$($v.Curve)-signature-$($form.Suffix)"
        Write-TspVector $name -Case $name -Rule 'K3, P1 (E7), X2' -Expect 'TsaSignatureInvalid' -Reasons "Unsupported oid=$($v.Oid)" `
            -Comment "x0 has an EC key on $($v.Name), outside the profile; the signature value is $($form.What). Without the order",
                'of the curve the form check still requires DER, nothing trailing and r, s >= 1; the SHA-256 certHash binds x0 (X2).' `
            -Record (New-TspRecord -Token "token-$($name -replace '^err-', '').der")
    }
}
foreach ($v in @(
        @{ Name = 'ind-ecdsa-p521-signature-r-zero-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, P1 (E7), X2'
            Reasons = 'Unsupported oid=2.999.20.2; Unsupported oid=1.3.132.0.35; X0NotBound TsaSignatureInvalid'
            Comment = 'As err-ecdsa-p521-signature-r-zero, but the ESSCertIDv2 uses the unknown hash 2.999.20.2: x0 is not bound, so',
            'the malformed signature is not invalid (X2).' },
        @{ Name = 'err-ecdsa-signature-rsa-key'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'ecdsa-with-SHA256 for an x0 with an RSA key: no ECDSA signature verifies under an RSA key; the SHA-256',
            'certHash binds x0 (X2).' },
        @{ Name = 'ind-ecdsa-signature-rsa-key-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, X2'
            Reasons = 'Unsupported oid=2.999.20.2; X0NotBound TsaSignatureInvalid'
            Comment = 'As err-ecdsa-signature-rsa-key, but the ESSCertIDv2 uses the unknown hash 2.999.20.2: x0 is not bound (X2).' },
        @{ Name = 'err-rsa-signature-ec-key'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'sha256WithRSAEncryption for an x0 with an EC key (P-256): no RSA signature verifies under an EC key; the',
            'SHA-256 certHash binds x0 (X2).' },
        @{ Name = 'ind-rsa-signature-ec-key-ess-unsupported'; Expect = 'Indeterminate'; Rule = 'K3, X2'
            Reasons = 'Unsupported oid=2.999.20.2; X0NotBound TsaSignatureInvalid'
            Comment = 'As err-rsa-signature-ec-key, but the ESSCertIDv2 uses the unknown hash 2.999.20.2: x0 is not bound (X2).' },
        @{ Name = 'err-pss-signature-ec-key'; Expect = 'TsaSignatureInvalid'; Rule = 'K3, X2'
            Comment = 'RSASSA-PSS in the profile''s form for an x0 with an EC key (P-256): no RSA signature verifies under an EC key.' })) {
    $vectorArgs = @{ Case = $v.Name; Rule = $v.Rule; Expect = $v.Expect; Comment = $v.Comment
        Record = (New-TspRecord -Token "token-$($v.Name -replace '^(ok|ind|err)-', '').der") }
    if ($v['Reasons']) { $vectorArgs.Reasons = $v.Reasons }
    Write-TspVector $v.Name @vectorArgs
}

# The form check also for an RSA key of x0 outside the profile (P1): the key of
# cert-tsa.der under id-RSASSA-PSS (without and with parameters) and under rsaEncryption
# without parameters. These artefacts follow all earlier ones.
$tbs = Edit-Tbs (Split-Signed (New-TsaVariant -Serial ([byte[]](0x10, 0x92))).RawData)[0] (Get-SpkiPair $tsaKey $RSA_NO_PARAMS)
$rsaNoNullDer = Join-Signed $tbs $ALG_SHA256_RSA $caKey.SignData([Convert]::FromHexString($tbs), $HASH_SHA256, $PKCS1)
$rsaNoNull = Import-Certificate7a $rsaNoNullDer
Write-Artefact 'cert-tsa-rsa-key-without-null.der' $rsaNoNullDer `
    -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME '1092' $x0Validity `
        'RSA-2048 (key of cert-tsa.der) under rsaEncryption without parameters; signature: sha256WithRSAEncryption' $X0_STANDARD) `
    -Rules 'K3, P1 (rsaEncryption key without NULL parameters), X2' -Vectors 'err-rsa-key-without-null-*'
$tsaModulus = ConvertFrom-Hex (Get-Hex $tsaKey.ExportParameters($false).Modulus)
$sEqualsN = [Convert]::FromHexString((Get-UnsignedHex $tsaModulus 256))
foreach ($v in @(
        @{ Base = 'pss-key'; Cert = $tsaPssKeys['cert-tsa-pss-key.der']; File = 'cert-tsa-pss-key.der'; Key = 'id-RSASSA-PSS key without parameters' },
        @{ Base = 'pss-key-parameters'; Cert = $tsaPssKeys['cert-tsa-pss-key-parameters.der']; File = 'cert-tsa-pss-key-parameters.der'
            Key = 'id-RSASSA-PSS key with parameters' },
        @{ Base = 'rsa-key-without-null'; Cert = $rsaNoNull; File = 'cert-tsa-rsa-key-without-null.der'; Key = 'rsaEncryption key without NULL parameters' })) {
    $set = Get-AttributeSetBytes7a SHA256 $v.Cert
    $validSignature = $tsaKey.SignData($set, $HASH_SHA256, $PKCS1)
    foreach ($form in @(
            @{ Suffix = 'signature-length'; Alg = $ALG_SHA256_RSA; Signature = ([byte[]]($validSignature | Select-Object -Skip 1))
                What = 'sha256WithRSAEncryption with NULL parameters; the valid signature without its first octet (255 octets)'; Rule = 'length k' },
            @{ Suffix = 'signature-out-of-range'; Alg = $ALG_SHA256_RSA; Signature = $sEqualsN
                What = 'sha256WithRSAEncryption with NULL parameters; the signature value s = n (modulus of x0)'; Rule = 's < n' },
            @{ Suffix = 'ecdsa-signature'; Alg = $ECDSA_ALG['SHA256']; Signature = (New-EcdsaSignature $set $ecP256 SHA256)
                What = "$(Get-EcdsaName SHA256); a valid signature of the key of cert-tsa-p256.der"; Rule = 'family mismatch' })) {
        Write-Token7a "token-$($v.Base)-$($form.Suffix).der" SHA256 $form.Alg $form.What $form.Signature -SignerCert $v.Cert -SignerFile $v.File `
            -Rules "K3, P1, X2 ($($v.Key); $($form.Rule))" -Vectors "err-$($v.Base)-$($form.Suffix)"
        $name = "err-$($v.Base)-$($form.Suffix)"
        $reasons = if ($v.Base -eq 'rsa-key-without-null') { 'NullParametersAbsent oid=1.2.840.113549.1.1.1' } else { "Unsupported oid=$PSS_OID" }
        $comment = switch ($form.Suffix) {
            'signature-length' { 'a signature value of 255 octets, not k = 256 (RFC 8017, Section 8.2.2, step 1)' }
            'signature-out-of-range' { 'the signature value s = n (RFC 8017, Section 5.2.2, RSAVP1 step 1)' }
            'ecdsa-signature' { 'ecdsa-with-SHA256: no ECDSA signature verifies under an RSA key' }
        }
        Write-TspVector $name -Case $name -Rule 'K3, P1, X2' -Expect 'TsaSignatureInvalid' -Reasons $reasons `
            -Comment "x0 has the RSA key of cert-tsa.der as $($v.Key) (outside the profile).", "Signature: $comment.",
                'The form check decodes the RSAPublicKey whatever the profile admits; the SHA-256 certHash binds x0 (X2).' `
            -Record (New-TspRecord -Token "token-$($v.Base)-$($form.Suffix).der")
    }
}
Write-Token7a 'token-pss-key-signature-out-of-range-ess-unsupported.der' SHA256 $ALG_SHA256_RSA `
    'sha256WithRSAEncryption with NULL parameters; the signature value s = n (modulus of x0)' $sEqualsN `
    -SignerCert $tsaPssKeys['cert-tsa-pss-key.der'] -SignerFile 'cert-tsa-pss-key.der' -EssUnsupported `
    -Rules 'K3, P1, X2 (id-RSASSA-PSS key; s = n; ESS hash unsupported, x0 not bound)' -Vectors 'ind-pss-key-signature-out-of-range-ess-unsupported'
Write-TspVector 'ind-pss-key-signature-out-of-range-ess-unsupported' -Case 'ind-pss-key-signature-out-of-range-ess-unsupported' -Rule 'K3, P1, X2' `
    -Expect 'Indeterminate' -Reasons "Unsupported oid=2.999.20.2; Unsupported oid=$PSS_OID; X0NotBound TsaSignatureInvalid" `
    -Comment 'As err-pss-key-signature-out-of-range, but the ESSCertIDv2 uses the unknown hash 2.999.20.2: x0 is not bound,',
        'so the signature value out of range is not invalid (X2).' `
    -Record (New-TspRecord -Token 'token-pss-key-signature-out-of-range-ess-unsupported.der')

# The key BIT STRING with an unused bit. DER requires the unused bit to be zero
# (X.690, Section 11.2.1), and an RSAPublicKey ends with its exponent, which is odd for an RSA key;
# so these keys carry the modulus of cert-tsa.der with the even exponent 65538. The key octets are
# not used (as Bouncy Castle), so the form of the signature value is not checked.
$unusedBitsKey = New-Tlv '30' (New-IntegerHex $tsaModulus), (New-Tlv '02' '010002')
foreach ($v in @(
        @{ Base = 'pss-key'; Serial = 0x93; Alg = (New-Tlv '30' $OID_PSS); Fact = 'id-RSASSA-PSS without parameters'
            Reasons = "Unsupported oid=$PSS_OID" },
        @{ Base = 'pss-key-parameters'; Serial = 0x94; Alg = (New-PssAlgId (New-PssFields SHA256)); Fact = "id-RSASSA-PSS with the parameters of $PSS_PROFILE_FACT"
            Reasons = "Unsupported oid=$PSS_OID" },
        @{ Base = 'rsa-key-without-null'; Serial = 0x95; Alg = $RSA_NO_PARAMS; Fact = 'rsaEncryption without parameters'
            Reasons = 'NullParametersAbsent oid=1.2.840.113549.1.1.1' })) {
    $file = "cert-tsa-$($v.Base)-unused-bits.der"
    $name = "ind-$($v.Base)-unused-bits-signature-out-of-range"
    $tbs = Edit-Tbs (Split-Signed (New-TsaVariant -Serial ([byte[]](0x10, $v.Serial))).RawData)[0] @(
        (Get-SpkiPair $tsaKey $ALG_RSA_ENCRYPTION)[0], (New-Tlv '30' $v.Alg, (New-Tlv '03' ('01' + $unusedBitsKey))))
    $der = Join-Signed $tbs $ALG_SHA256_RSA $caKey.SignData([Convert]::FromHexString($tbs), $HASH_SHA256, $PKCS1)
    $cert = Import-Certificate7a $der
    Write-Artefact $file $der `
        -Facts (Get-CertFacts 'certificate, x0 variant issued by cert-tsa-ca.der' $TSA_NAME ('10{0:x2}' -f $v.Serial) $x0Validity `
            "modulus of cert-tsa.der with the even exponent 65538 under $($v.Fact); key BIT STRING with 1 unused bit (zero); signature: sha256WithRSAEncryption" $X0_STANDARD) `
        -Rules 'K3, P1 (key BIT STRING with unused bits: key octets not used)' -Vectors $name
    Write-Token7a "token-$($v.Base)-unused-bits-signature-out-of-range.der" SHA256 $ALG_SHA256_RSA `
        'sha256WithRSAEncryption with NULL parameters; the signature value s = n (modulus of cert-tsa.der)' $sEqualsN `
        -SignerCert $cert -SignerFile $file -Rules 'K3, P1 (s = n; key octets not used)' -Vectors $name
    Write-TspVector $name -Case $name -Rule 'K3, P1' -Expect 'Indeterminate' -Reasons $v.Reasons `
        -Comment "x0 has a key under $($v.Fact) whose BIT STRING has 1 unused bit: its octets are not a key, so",
            'the form check does not use them (as Bouncy Castle). The signature value s = n is not judged; the key is P1.' `
        -Record (New-TspRecord -Token "token-$($v.Base)-unused-bits-signature-out-of-range.der")
}

# G1 with a verification time in the genTime second: T_ref is
# the verification time truncated to the second, so it precedes a genTime with a fraction in the
# same second. A caller that uses the current time waits for the start of the next second. Appended
# here so that the serials of the earlier tokens stay unchanged.
$SAME_SECOND_GEN_TIME = '2026-06-01T12:00:00.578Z'
Write-VariantToken 'token-gentime-fraction-578.der' -TokenArgs @{ GenTime = $SAME_SECOND_GEN_TIME } `
    -FactArgs @{ GenTime = "$SAME_SECOND_GEN_TIME (578 ms after the genTime of token-main.der)" } `
    -Rules 'G1 (verification time in the genTime second)' -Vectors 'ind-gentime-fraction-same-second'
Write-TspVector 'ind-gentime-fraction-same-second' -Case 'ind-gentime-fraction-same-second' -Rule 'G1' -Expect 'Indeterminate' `
    -Reasons "GenTimeAfterReferenceTime gen_time=$SAME_SECOND_GEN_TIME reference_time=$GEN_TIME" `
    -Comment 'genTime 12:00:00.578, verification time in the same second: T_ref 12:00:00 (truncated) precedes genTime.',
        'A caller using the current time must wait for the start of the next second (12:00:01).' `
    -Record (New-TspRecord -Token 'token-gentime-fraction-578.der') -Time $GEN_TIME `
    -Current @('crl-ca-at-gentime.der', 'crl-root-at-gentime.der') -GenTime $SAME_SECOND_GEN_TIME `
    -Revocation 'Good crl=crl-ca-at-gentime.der; Good crl=crl-root-at-gentime.der'

# CC-20 (README, section *RFC 4998 hash tree and CC-20*): the shape of Bouncy Castle Java under
# the test PKI. The carried first list of document 0 gives the roots that token-main.der and
# token-hashtree-sha512.der cover. The counter-vector's token covers the root that hashes the single
# value (RFC 4998, Section 4.3, read literally), which the rule does not compute. Appended here so that
# the serials of the earlier tokens stay unchanged.
Write-TspVector 'ok-first-list-single-value' -Case 'ok-first-list-single-value' -Rule 'B1, 11' -Expect 'ok' `
    -Document 'dokument-0' -TrEsor @('FirstPartialHashtreeSingleValue') `
    -Comment 'token-main.der; document 0 of the five-document tree with the lists [h0], [h1], [triple].',
        'The first list holds only the document hash and is carried forward unchanged.' `
    -Record (New-TspRecord -Lists $carried5)
Write-TspVector 'ok-first-list-single-value-sha512' -Case 'ok-first-list-single-value-sha512' -Rule 'B1, 11' `
    -Expect 'ok' -HashtreeAlgorithm 'sha512' -Document 'dokument-0' -TrEsor @('FirstPartialHashtreeSingleValue') `
    -Comment 'token-hashtree-sha512.der; as ok-first-list-single-value with the tree hashed with SHA-512.' `
    -Record (New-TspRecord -Token 'token-hashtree-sha512.der' -Lists $carried512 -Algs @($ALG_SHA512))
$hashedFirstRoot = Get-HashedFirstRoot $t5
Write-VariantToken 'token-first-list-hashed-root.der' -ImprintHex $hashedFirstRoot `
    -FactArgs @{ Imprint = "$hashedFirstRoot = root of the lists [h0], [h1], [triple] of records/ (document 0: $h0) with the single value of the first list hashed" } `
    -Rules 'B1, Section 11 (no alternative root computation)' -Vectors 'err-first-list-single-value-hashed-root'
Write-TspVector 'err-first-list-single-value-hashed-root' -Case 'err-first-list-single-value-hashed-root' `
    -Rule 'B1, 11' -Expect 'MessageImprintMismatch' -Document 'dokument-0' `
    -Comment 'As ok-first-list-single-value, but the token covers the root that hashes the single value of',
        'the first list. The verifier computes only the carried root, which differs from the messageImprint.' `
    -Record (New-TspRecord -Token 'token-first-list-hashed-root.der' -Lists $carried5)

foreach ($name in $TSA_CERTIFICATE.Keys) {
    if (-not $tsaCertificateUsed.Contains($name)) { throw "TSA_CERTIFICATE names no vector: $name" }
}

$header = @(
    '# Provenance of the test PKI and signed RFC 3161 tokens in tsp/.',
    '# Generated by crates/ers-verify/testvectors/generate.ps1 with .NET; do not edit.',
    '# Independent of ers-core and Bouncy Castle. Test only: the private keys are embedded in',
    '# generate.ps1, so these certificates must never be trusted outside the tests.',
    '# rules and vectors refer to docs/vertrauensmodell.md, section 8. "all" means every vector',
    '# of section 8 that uses the test PKI. A vector name says what the artefact is used for;',
    '# the executable vectors are in tsp/vectors/.',
    '#',
    '# Path: x0 = cert-tsa.der, x1 = cert-tsa-ca.der; trust anchor = cert-root-ca.der.',
    '# Names are written as .NET input strings; the encoded RDN sequence is O, then CN.',
    '# Fixed points in time (UTC):',
    "#   genTime         $GEN_TIME (tokens, unless stated otherwise)",
    "#   revocationDate  $REVOCATION_DATE (CRL entries, unless stated otherwise)",
    "#   T_ref           $T_REF (nominal verification_time; current CRLs are current at T_ref)",
    "# TSA policy $TSA_POLICY; $OTHER_POLICY is carried by no token (example arc 2.999).",
    '# The CRL entries reference the certificates by serial number.')
[IO.File]::WriteAllText((Join-Path $tspDir 'PROVENANCE.txt'),
    ((($header + $provenance) -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))

Get-ChildItem $tspDir | Sort-Object Name | ForEach-Object { "tsp/$($_.Name)" }
