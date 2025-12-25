# Windows Code Signing Verification: Architecture and Implementation

## Overview

Windows code signing is a critical security mechanism that ensures the integrity and authenticity of executable code. This document explores the architecture, key components, and verification flow from both kernel-mode and user-mode perspectives.

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Key Components](#key-components)
3. [Kernel-Mode Verification](#kernel-mode-verification)
4. [User-Mode Verification](#user-mode-verification)
5. [Certificate Chain Validation](#certificate-chain-validation)
6. [Cache Mechanisms](#cache-mechanisms)
7. [Security Considerations](#security-considerations)

## Architecture Overview

Windows code signing verification operates at multiple layers:

```
┌─────────────────────────────────────────────────────────┐
│                    Application Layer                     │
│  (CreateProcess, LoadLibrary, verifier.dll, WinVerifyTrust) │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│                User-Mode Crypto Layer                    │
│        (WINTRUST.DLL, CRYPT32.DLL, CRYPTSP.DLL)         │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│              Code Integrity (CI.DLL)                     │
│         (Policy enforcement, catalog verification)       │
└────────────────────┬────────────────────────────────────┘
                     │
┌────────────────────▼────────────────────────────────────┐
│              Kernel-Mode Verification                    │
│    (CI.SYS, NTOSKRNL.EXE - PsSetLoadImageNotifyRoutine) │
└─────────────────────────────────────────────────────────┘
```

## Key Components

### Kernel-Mode Components

#### 1. CI.SYS (Code Integrity Driver)
- **Location**: `%SystemRoot%\System32\drivers\ci.dll` (loaded as CI.SYS)
- **Purpose**: Core kernel-mode signature verification
- **Key Functions**:
  - `CiValidateImageHeader()` - Validates PE header and security directory
  - `CiValidateImageData()` - Verifies authenticode signatures
  - `CiCheckSignedFile()` - Main entry point for signature checks
  - `CiFreePolicyInfo()` - Cleanup policy structures

#### 2. NTOSKRNL.EXE
- **Image Load Callbacks**: `PsSetLoadImageNotifyRoutine()`
  - Allows registration of callbacks triggered when images load
  - Used by security products and Windows Defender
- **Memory Manager Integration**:
  - `MmLoadSystemImage()` - Loads kernel drivers
  - `MmCheckCachedImageType()` - Checks cached signature info

#### 3. Code Integrity Policy
- **Location**: `%SystemRoot%\System32\CodeIntegrity\`
- **Files**:
  - `SIPolicy.p7b` - Base policy (WDAC policy)
  - `{GUID}.cip` - Compiled policy files
- **Registry**: `HKLM\SYSTEM\CurrentControlSet\Control\CI\`

### User-Mode Components

#### 1. WINTRUST.DLL
- **Primary API**: `WinVerifyTrust()`
  - Main entry point for signature verification
  - Used by Windows Explorer, installation APIs, etc.
- **Trust Providers**:
  - `WINTRUST_ACTION_GENERIC_VERIFY_V2` - Standard file verification
  - `DRIVER_ACTION_VERIFY` - Driver package verification
- **Key Functions**:
  - `WTHelperProvDataFromStateData()` - Extracts provider data
  - `WTHelperGetProvSignerFromChain()` - Gets signer info

#### 2. CRYPT32.DLL
- **Certificate Chain Building**: `CertGetCertificateChain()`
- **Chain Verification**: `CertVerifyCertificateChainPolicy()`
- **Certificate Store Management**:
  - `CertOpenStore()` - Opens certificate stores
  - Trusted Root, Intermediate, Disallowed stores
- **Catalog Support**: Integrates with catalog files (`.cat`)

#### 3. CI.DLL
- **User-mode Code Integrity Library**
- **Functions**:
  - `CiCheckSignedFile()` - User-mode wrapper
  - `CiVerifyHashInCatalog()` - Checks file hash against catalogs
  - Policy query and enforcement

#### 4. CRYPTSP.DLL
- **Cryptographic Service Provider**
- Hash calculation and signature verification primitives

## Kernel-Mode Verification

### Driver Loading Flow

When a driver is loaded, the following verification occurs:

```
1. MmLoadSystemImage() called
   ├─> 2. Read PE file from disk
   │
   ├─> 3. CiValidateImageHeader()
   │       ├─> Check PE magic (MZ, PE)
   │       ├─> Validate IMAGE_DIRECTORY_ENTRY_SECURITY
   │       └─> Check for WIN_CERTIFICATE structure
   │
   ├─> 4. CiValidateImageData()
   │       ├─> Parse Authenticode signature (PKCS#7)
   │       ├─> Extract signer certificate
   │       ├─> Verify signature cryptographically
   │       └─> Calculate image hash (SHA256/SHA1)
   │
   ├─> 5. CiCheckSignedFile()
   │       ├─> Check against Code Integrity policy
   │       ├─> Verify certificate chain
   │       │   ├─> Check against trusted roots
   │       │   ├─> Validate EKU (Extended Key Usage)
   │       │   │   └─> 1.3.6.1.5.5.7.3.3 (Code Signing)
   │       │   └─> Check certificate revocation (optional)
   │       │
   │       └─> Check catalog files if no embedded signature
   │           └─> CiVerifyHashInCatalog()
   │
   └─> 6. Cache result in driver verifier cache
```

### Key Data Structures

```c
// Simplified structures (reverse-engineered)

typedef struct _IMAGE_POLICY_ENTRY {
    ULONG PolicyId;
    ULONG PolicyValue;
} IMAGE_POLICY_ENTRY;

typedef struct _CI_SIGNATURE_INFO {
    ULONG Size;
    ULONG SignatureType;      // Embedded, Catalog, etc.
    ULONG HashAlgorithm;      // SHA256, SHA1
    UCHAR Hash[64];
    ULONG CertChainSize;
    PVOID CertChain;          // PKCS#7 data
} CI_SIGNATURE_INFO;

typedef struct _MINCRYPT_POLICY_INFO {
    ULONG PolicyBits;
    ULONG ValidStrongRootCount;
    PVOID ValidStrongRoots;   // Allowed signers
} MINCRYPT_POLICY_INFO;
```

### Verification Modes

Windows supports different code integrity modes:

1. **Disabled (0)**: No enforcement
2. **Enabled (1)**: Block unsigned kernel drivers
3. **Audit Mode (2)**: Log but allow unsigned
4. **Enforced (3)**: Block all policy violations

Registry location: `HKLM\SYSTEM\CurrentControlSet\Control\CI\PolicyGuid`

## User-Mode Verification

### WinVerifyTrust Flow

```
Application calls WinVerifyTrust()
   │
   ├─> 1. Initialize WINTRUST_DATA structure
   │       └─> WINTRUST_FILE_INFO (file path)
   │
   ├─> 2. WintrustLoadFunctionPointers()
   │       └─> Load trust provider DLLs
   │
   ├─> 3. WintrustVerifyFile()
   │       │
   │       ├─> 4. Read Authenticode signature from PE
   │       │       └─> Extract WIN_CERTIFICATE from PE
   │       │
   │       ├─> 5. If no embedded signature:
   │       │       └─> Search catalog files
   │       │           ├─> Calculate file hash
   │       │           ├─> Search %SystemRoot%\System32\CatRoot
   │       │           └─> Match hash in .cat file
   │       │
   │       ├─> 6. CryptMsgGetParam() - Extract PKCS#7
   │       │       ├─> Get signer info
   │       │       └─> Get certificate chain
   │       │
   │       ├─> 7. CertGetCertificateChain()
   │       │       ├─> Build chain to trusted root
   │       │       ├─> Check certificate validity dates
   │       │       ├─> Verify EKU extensions
   │       │       └─> Check revocation (CRL/OCSP)
   │       │
   │       └─> 8. CertVerifyCertificateChainPolicy()
   │               ├─> CERT_CHAIN_POLICY_AUTHENTICODE
   │               ├─> Check signer trust
   │               └─> Validate countersignature (timestamp)
   │
   └─> 9. Return verification result
           ├─> TRUST_E_NOSIGNATURE - No signature found
           ├─> TRUST_E_BAD_DIGEST - Hash mismatch
           ├─> TRUST_E_EXPLICIT_DISTRUST - Explicitly blocked
           ├─> CERT_E_EXPIRED - Certificate expired
           ├─> CERT_E_REVOKED - Certificate revoked
           └─> ERROR_SUCCESS - Valid signature
```

### Certificate Chain Validation

The certificate chain validation follows these steps:

1. **Root Trust**: Certificate must chain to a trusted root
   - Trusted Root CA store: `HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT`
   - User-specific roots: `HKCU\SOFTWARE\Microsoft\SystemCertificates\ROOT`

2. **Extended Key Usage (EKU)**:
   - Code Signing: `1.3.6.1.5.5.7.3.3`
   - Kernel Mode: `1.3.6.1.4.1.311.61.1.1` (Windows System Component Verification)
   - WHQL: `1.3.6.1.4.1.311.10.3.5` (Windows Hardware Driver Verification)

3. **Revocation Checking**:
   - CRL (Certificate Revocation List) download
   - OCSP (Online Certificate Status Protocol) if available
   - Cached revocation data in `%SystemRoot%\System32\CatRoot2\`

4. **Time Validation**:
   - Certificate validity period
   - Countersignature timestamp (allows expired cert if signed when valid)

## Catalog Files

Catalog files (`.cat`) contain hashes of multiple files, signed collectively.

### Structure

```
Catalog File (.cat)
├─> PKCS#7 Signed Data
│   ├─> Signer Certificate Chain
│   └─> Signature
│
└─> Catalog Entries (CatalogInfo)
    ├─> Entry 1: {Hash, Filename, Attributes}
    ├─> Entry 2: {Hash, Filename, Attributes}
    └─> Entry N: {Hash, Filename, Attributes}
```

### Catalog Locations

- **System Catalogs**: `%SystemRoot%\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\`
- **Driver Store**: `%SystemRoot%\System32\DriverStore\FileRepository\`
- **Component Store**: `%SystemRoot%\WinSxS\Catalogs\`

### Catalog Verification

```c
// Pseudo-code for catalog verification
BOOL VerifyFileWithCatalog(LPCWSTR filePath) {
    BYTE fileHash[32];

    // 1. Calculate file hash
    HashFile(filePath, CALG_SHA256, fileHash);

    // 2. Search all catalogs
    HCATINFO catInfo = CryptCATAdminEnumCatalogFromHash(
        hCatAdmin, fileHash, 32, 0, NULL);

    if (catInfo) {
        // 3. Found in catalog, verify catalog signature
        WINTRUST_DATA wtd = {0};
        WINTRUST_CATALOG_INFO wtci = {0};

        // 4. Verify catalog file itself
        WinVerifyTrust(NULL, &actionGuid, &wtd);

        return TRUE;
    }

    return FALSE;
}
```

## Cache Mechanisms

Windows caches signature verification results for performance:

### 1. Code Integrity Cache
- **Location**: In-memory kernel cache
- **Scope**: Per-boot session
- **Key**: File path + hash
- **Value**: Verification result + signer info

### 2. Windows Defender Cache
- **Location**: `%ProgramData%\Microsoft\Windows Defender\Scans\mpcache-*`
- **Purpose**: Cache malware scan and signature verification
- **Persistence**: Across reboots

### 3. Catalog Cache
- **Location**: `%SystemRoot%\System32\CatRoot2\`
- **Format**: `{GUID}\*.cat` files and index
- **Purpose**: Fast catalog lookup by hash

### Cache Invalidation

Caches are invalidated on:
- Certificate revocation
- Policy change
- File modification (timestamp/hash change)
- System update

## Security Considerations

### Attack Surfaces

1. **Signature Forgery**:
   - Attacker obtains code signing certificate
   - Mitigation: Certificate revocation, private key protection

2. **Hash Collision**:
   - Find file with same hash as legitimate file
   - Mitigation: SHA256 (collision-resistant)

3. **Catalog Manipulation**:
   - Replace catalog file with malicious version
   - Mitigation: Catalog files themselves are signed

4. **Time-of-Check-Time-of-Use (TOCTOU)**:
   - Modify file after verification but before execution
   - Mitigation: Image section verification, locked file handles

5. **Policy Bypass**:
   - Exploit policy configuration vulnerabilities
   - Mitigation: Secure boot, UEFI lock, tamper protection

### Bypass Techniques (Historical)

1. **AppInit_DLLs**: Unsigned DLL injection (disabled in modern Windows)
2. **DLL Search Order Hijacking**: Load unsigned DLL via search path
3. **Memory Mapping**: Map unsigned code without loading
4. **Kernel Exploits**: Disable CI from kernel mode
5. **Boot-time Attacks**: Modify policy before CI loads

### Hardening Measures

1. **HVCI (Hypervisor-Protected Code Integrity)**:
   - Uses VBS (Virtualization-Based Security)
   - CI runs in secure kernel (VTL 1)
   - Prevents kernel-mode tampering

2. **Secure Boot**:
   - UEFI firmware validates bootloader
   - Bootloader validates kernel
   - Establishes trust chain from firmware

3. **Windows Defender Application Control (WDAC)**:
   - Granular policy control
   - User-mode code integrity
   - Script and macro enforcement

4. **Smart App Control**:
   - Cloud-based reputation checking
   - Block untrusted applications
   - ML-based threat detection

## Implementation Details

### Key Registry Locations

```
HKLM\SYSTEM\CurrentControlSet\Control\CI\
├─> Protected (REG_DWORD) - HVCI status
├─> PolicyGuid (REG_SZ) - Active policy GUID
└─> Config (REG_DWORD) - CI configuration flags

HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\
├─> EnableVirtualizationBasedSecurity (REG_DWORD)
├─> RequirePlatformSecurityFeatures (REG_DWORD)
└─> HypervisorEnforcedCodeIntegrity (REG_DWORD)

HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\
└─> HypervisorEnforcedCodeIntegrity - HVCI configuration
```

### Event Logging

Code Integrity events are logged in:

**Event Viewer Path**: `Applications and Services Logs\Microsoft\Windows\CodeIntegrity\Operational`

**Key Event IDs**:
- `3001`: Driver was blocked from loading
- `3002`: Code Integrity policy was loaded
- `3004`: Code Integrity policy update detected
- `3033`: Boot-start driver failed verification
- `3076`: File failed code integrity verification

Example event log entry:
```xml
<Event>
  <EventID>3076</EventID>
  <Data Name="FileNameBuffer">\Device\HarddiskVolume3\Windows\System32\malicious.dll</Data>
  <Data Name="SignatureType">Unsigned</Data>
  <Data Name="ValidatedSigningLevel">0</Data>
  <Data Name="RequestedSigningLevel">12</Data>
</Event>
```

### Signing Levels

Windows uses internal signing levels (from lowest to highest):

```c
// Simplified enum
typedef enum _SE_SIGNING_LEVEL {
    SE_SIGNING_LEVEL_UNCHECKED = 0,
    SE_SIGNING_LEVEL_UNSIGNED = 1,
    SE_SIGNING_LEVEL_AUTHENTICODE = 4,
    SE_SIGNING_LEVEL_MICROSOFT = 8,
    SE_SIGNING_LEVEL_WINDOWS = 12,
    SE_SIGNING_LEVEL_ANTIMALWARE = 15,
} SE_SIGNING_LEVEL;
```

Each process and DLL has an associated signing level, enforced by the kernel.

## Tools for Analysis

1. **signtool.exe**: Verify signatures, sign files
   ```cmd
   signtool verify /pa /v file.exe
   ```

2. **Get-AuthenticodeSignature** (PowerShell):
   ```powershell
   Get-AuthenticodeSignature -FilePath .\file.exe | Format-List *
   ```

3. **CiTool.exe**: Code Integrity policy management
   ```cmd
   citool.exe -lp  # List policies
   ```

4. **WinDbg**: Kernel debugging
   ```
   !process 0 0 System
   dt nt!_EPROCESS <addr> SignatureLevel
   ```

5. **Process Monitor**: Monitor signature verification calls
   - Filter for `wintrust.dll`, `ci.dll`

## References

- Microsoft Docs: [Code Integrity](https://docs.microsoft.com/windows/security/threat-protection/windows-defender-application-control/)
- [Authenticode PE Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)
- [Windows Internals, Part 1 (7th Edition)](https://www.microsoftpressstore.com/store/windows-internals-part-1-system-architecture-processes-9780735684188) - Chapter on Security
- Alex Ionescu's presentations on Code Integrity
- [WDAC Policy Documentation](https://docs.microsoft.com/windows/security/threat-protection/windows-defender-application-control/windows-defender-application-control)

## Conclusion

Windows code signing verification is a multi-layered security mechanism involving both kernel-mode and user-mode components. Understanding this architecture is crucial for:

- **Security Researchers**: Analyzing potential vulnerabilities
- **Malware Analysts**: Understanding how malware attempts to bypass verification
- **System Administrators**: Configuring and enforcing code integrity policies
- **Software Developers**: Properly signing and distributing software

The system continues to evolve with features like HVCI providing hardware-backed protection against tampering, making Windows increasingly resistant to code injection and unsigned code execution attacks.

---

*Last Updated: December 2024*
*Research Branch: claude/explore-repo-nzW4g*
