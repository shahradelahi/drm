<h1 align="center">
  <sup>@se-oss/drm</sup>
  <br>
  <a href="https://github.com/shahradelahi/drm/actions/workflows/CI.yml"><img src="https://github.com/shahradelahi/drm/actions/workflows/CI.yml/badge.svg?branch=main&event=push" alt="CI"></a>
  <a href="https://www.npmjs.com/package/@se-oss/drm"><img src="https://img.shields.io/npm/v/@se-oss/drm.svg" alt="NPM Version"></a>
  <a href="/LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg?style=flat" alt="GPL-3.0-or-later License"></a>
  <a href="https://packagephobia.com/result?p=@se-oss/drm"><img src="https://packagephobia.com/badge?p=@se-oss/drm" alt="Install Size"></a>
</h1>

Native Rust-powered Node.js bindings (via [napi-rs](https://napi.rs)) for Widevine, PlayReady, PSSH inspection and validation, and Common Encryption (`cenc`, `cens`, `cbc1`, `cbcs`) segment decryption.

---

- [Installation](#-installation)
- [Bring Your Own Credentials](#-bring-your-own-credentials)
- [Usage](#-usage)
  - [Inspecting & Validating PSSH Boxes](#inspecting--validating-pssh-boxes)
  - [Widevine License Exchange](#widevine-license-exchange)
  - [PlayReady License Exchange](#playready-license-exchange)
  - [Decrypting CENC / CBCS Segments](#decrypting-cenc--cbcs-segments)
  - [End-to-End Workflow](#end-to-end-workflow)
  - [Device Inspection & Serialization](#device-inspection--serialization)
- [API Reference](#-api-reference)
  - [PSSH Utilities](#pssh-utilities)
  - [Widevine](#widevine)
  - [PlayReady](#playready)
  - [Decryption](#decryption)
  - [Shared Types](#shared-types)
- [Error Handling](#-error-handling)
- [Supported Platforms](#-supported-platforms)
- [Documentation](#-documentation)
- [Contributing](#-contributing)
- [License](#license)

## 📦 Installation

Requires **Node.js `>= 22.14.0 < 23` or `>= 23.6.0`**. Prebuilt native binaries are installed automatically for supported platforms via `optionalDependencies`.

```bash
npm install @se-oss/drm
```

<details>
<summary>Install using your favorite package manager</summary>

**pnpm**

```bash
pnpm add @se-oss/drm
```

**yarn**

```bash
yarn add @se-oss/drm
```

**bun**

```bash
bun add @se-oss/drm
```

</details>

## 🔐 Bring Your Own Credentials

This package does **not** ship, embed, or download any DRM device credentials. To perform Widevine or PlayReady license exchanges, you must supply your own local device files at runtime:

- **Widevine (`.wvd`):** load with `WidevineDevice.fromWvdFile(path)` or `WidevineDevice.fromWvd(bytes)` (see [`pywidevine`](https://pypi.org/project/pywidevine/) for the `.wvd` format)
- **PlayReady (`.prd`):** load with `PlayReadyDevice.fromPrdFile(path)` or `PlayReadyDevice.fromPrd(bytes)` (see [`pyplayready`](https://pypi.org/project/pyplayready/) for the `.prd` format)

Keep `.wvd`, `.prd`, and private key files outside version control and out of published artifacts. Empty buffers, blank/whitespace-only paths, and missing files throw `INVALID_WVD` or `INVALID_PRD`.

## 📖 Usage

### Inspecting & Validating PSSH Boxes

Scan an MP4 initialization segment for embedded `pssh` boxes, parse standalone Base64 or hex PSSH payloads, or validate a raw PSSH box header and check whether its system ID is supported for license exchange.

All PSSH parsers strip embedded whitespace (such as line breaks from XML/DASH manifests), accept both padded and unpadded Base64, reject empty inputs with `INVALID_PSSH`, and deduplicate identical boxes by raw bytes.

```ts
import fs from 'node:fs/promises'
import { detectPsshSystemId, parsePsshBase64, parsePsshBox, parsePsshHex, type PsshInfo } from '@se-oss/drm'

// 1. Scan an init.mp4 file for all unique embedded PSSH boxes
const initSegment = await fs.readFile('./init.mp4')
const boxes: PsshInfo[] = parsePsshBox(initSegment)

for (const box of boxes) {
  console.log({
    systemId: box.systemId,
    systemName: box.systemName, // 'widevine' | 'playready' | 'other'
    version: box.version,
    keyIds: box.keyIds, // hex strings
  })
}

// 2. Parse a Base64 PSSH string (whitespace and missing padding are accepted)
const fromB64 = parsePsshBase64(`
  AAAAW3Bzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ
`)

// 3. Parse a hex-encoded PSSH box (whitespace is ignored)
const fromHex = parsePsshHex('0000005b 70737368 ...')

// 4. Validate a raw PSSH box header (>= 28 bytes, 'pssh' FourCC at bytes 4..8)
//    and ensure its system ID is supported ('widevine' | 'playready')
const system = detectPsshSystemId(boxes[0].raw)
console.log({ system, fromB64, fromHex })
```

### Widevine License Exchange

Load a `.wvd` file from disk (or from bytes via `WidevineDevice.fromWvd(bytes)`), generate a binary protobuf challenge, send it to your license server with your own HTTP client, and extract deduplicated content keys.

```ts
import { WidevineCdm, WidevineDevice, type ContentKey } from '@se-oss/drm'

// Load directly from a local .wvd path (or use WidevineDevice.fromWvd(bytes))
const device = WidevineDevice.fromWvdFile(process.env.WVD_PATH!)
const cdm = new WidevineCdm(device)

const psshBase64 = 'AAAAW3Bzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ...'

// Create a license request session ('streaming' | 'offline' | 'automatic')
const request = cdm.createLicenseRequest(psshBase64, 'streaming')
const challenge: Uint8Array = request.challenge()

// POST binary challenge bytes to the Widevine license server
const response = await fetch('https://license.example.com/widevine', {
  method: 'POST',
  headers: {
    'content-type': 'application/octet-stream',
    authorization: `Bearer ${process.env.LICENSE_TOKEN}`,
  },
  body: challenge,
})

if (!response.ok) {
  throw new Error(`License request failed: ${response.status} ${response.statusText}`)
}

const licenseBytes = new Uint8Array(await response.arrayBuffer())

// Extract all unique CONTENT keys (lowercase hex kid & key)
const keys: ContentKey[] = request.getContentKeys(licenseBytes)
for (const { kid, key } of keys) {
  console.log(`${kid}:${key}`)
}

// Or look up a single key by KID
const videoKey: ContentKey = request.getContentKey(licenseBytes, 'eb676abbcb345e96bbcf616630f1a3da')
console.log(`${videoKey.kid}:${videoKey.key}`)
```

### PlayReady License Exchange

Load a `.prd` file from disk (or from bytes via `PlayReadyDevice.fromPrd(bytes)`), extract `WRMHeader` XML from a PlayReady PSSH box (throws `INVALID_PSSH` if no WRM headers exist), send the SOAP XML challenge, and extract deduplicated content keys.

```ts
import { PlayReadyCdm, PlayReadyDevice, extractPlayreadyWrmHeaders, type ContentKey } from '@se-oss/drm'

// Load directly from a local .prd path (or use PlayReadyDevice.fromPrd(bytes))
const device = PlayReadyDevice.fromPrdFile(process.env.PRD_PATH!)

if (!device.verify()) {
  throw new Error('PlayReady device verification failed')
}

const cdm = new PlayReadyCdm(device)

// Extract WRMHeader XML from a Base64 PlayReady PSSH box (whitespace-tolerant;
// throws INVALID_PSSH if the box contains no WRM headers)
const [wrmHeader] = extractPlayreadyWrmHeaders('AAADhHBzc2gAAAAAmgTweZhAQoarkuZb4IhflQAAA2Q...')

// PlayReady uses SOAP XML over POST
const challengeXml: string = cdm.getLicenseChallenge(wrmHeader)

const response = await fetch('https://license.example.com/playready/rightsmanager.asmx', {
  method: 'POST',
  headers: {
    'content-type': 'text/xml; charset=utf-8',
    soapaction: '"http://schemas.microsoft.com/DRM/2007/03/protocols/AcquireLicense"',
  },
  body: challengeXml,
})

if (!response.ok) {
  throw new Error(`License request failed: ${response.status} ${response.statusText}`)
}

const responseXml = await response.text()
const keys: ContentKey[] = cdm.getKeys(responseXml)

for (const { kid, key } of keys) {
  console.log(`${kid}:${key}`)
}
```

### Decrypting CENC / CBCS Segments

Once you have `kid:key` hex pairs from any source (Widevine, PlayReady, ClearKey, etc.), decrypt `cenc`, `cens`, `cbc1`, or `cbcs` fragmented MP4 segments directly in native code using a single hex key string (`kid:key` or just the 32-byte key hex, depending on signature).

```ts
import fs from 'node:fs/promises'
import { decryptCencSegment } from '@se-oss/drm'

const initSegment = await fs.readFile('./cenc/video_init.mp4')
const encryptedSegment = await fs.readFile('./cenc/video_1.m4s')

const keyHex = '100b6c20940f779a4589152b57d2dacb'

const decryptedSegment: Uint8Array = decryptCencSegment(initSegment, encryptedSegment, keyHex)

await fs.writeFile('./decrypted/video_1.m4s', decryptedSegment)
```

### End-to-End Workflow

This pattern mirrors multi-box flows: scan unique PSSH boxes from `init.mp4`, skip unsupported systems with warnings, lazily load each CDM only when needed, deduplicate `(kid, key)` pairs, and decrypt each media segment.

```ts
import fs from 'node:fs/promises'
import {
  PlayReadyCdm,
  PlayReadyDevice,
  WidevineCdm,
  WidevineDevice,
  decryptCencSegment,
  detectPsshSystemId,
  extractPlayreadyWrmHeaders,
  parsePsshBox,
  type ContentKey,
} from '@se-oss/drm'

async function acquireAndDecrypt(options: {
  initPath: string
  segmentPaths: string[]
  outDir: string
  wvdPath?: string
  widevineUrl?: string
  prdPath?: string
  playreadyUrl?: string
  headers?: Record<string, string>
}): Promise<{ keys: ContentKey[]; warnings: string[] }> {
  const initSegment = await fs.readFile(options.initPath)
  const boxes = parsePsshBox(initSegment)

  const seen = new Set<string>()
  const keys: ContentKey[] = []
  const warnings: string[] = []
  let wvCdm: WidevineCdm | undefined
  let prCdm: PlayReadyCdm | undefined

  const addKeys = (entries: ContentKey[]) => {
    for (const entry of entries) {
      const id = `${entry.kid}:${entry.key}`
      if (!seen.has(id)) {
        seen.add(id)
        keys.push(entry)
      }
    }
  }

  for (const box of boxes) {
    let system: string
    try {
      system = detectPsshSystemId(box.raw)
    } catch (err) {
      warnings.push(err instanceof Error ? err.message : String(err))
      continue
    }

    const psshBase64 = Buffer.from(box.raw).toString('base64')

    if (system === 'widevine' && options.widevineUrl) {
      if (!options.wvdPath) throw new Error('INVALID_WVD: Widevine device (.wvd) path is required')
      wvCdm ??= new WidevineCdm(WidevineDevice.fromWvdFile(options.wvdPath))

      const req = wvCdm.createLicenseRequest(psshBase64, 'streaming')
      const res = await fetch(options.widevineUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream', ...options.headers },
        body: req.challenge(),
      })
      if (!res.ok) throw new Error(`Widevine license server returned HTTP ${res.status}`)

      addKeys(req.getContentKeys(new Uint8Array(await res.arrayBuffer())))
    } else if (system === 'playready' && options.playreadyUrl) {
      if (!options.prdPath) throw new Error('INVALID_PRD: PlayReady device (.prd) path is required')
      prCdm ??= new PlayReadyCdm(PlayReadyDevice.fromPrdFile(options.prdPath))

      const [wrmHeader] = extractPlayreadyWrmHeaders(psshBase64)
      const res = await fetch(options.playreadyUrl, {
        method: 'POST',
        headers: {
          'content-type': 'text/xml; charset=utf-8',
          soapaction: '"http://schemas.microsoft.com/DRM/2007/03/protocols/AcquireLicense"',
          ...options.headers,
        },
        body: prCdm.getLicenseChallenge(wrmHeader),
      })
      if (!res.ok) throw new Error(`PlayReady license server returned HTTP ${res.status}`)

      addKeys(prCdm.getKeys(await res.text()))
    }
  }

  await fs.mkdir(options.outDir, { recursive: true })
  for (const [index, segmentPath] of options.segmentPaths.entries()) {
    const encrypted = await fs.readFile(segmentPath)
    const decrypted = decryptCencSegment(initSegment, encrypted, keys[0]?.key ?? '')
    await fs.writeFile(`${options.outDir}/seg_${index + 1}.m4s`, decrypted)
  }

  return { keys, warnings }
}
```

### Device Inspection & Serialization

Inspect device metadata and security levels, verify a PlayReady device chain, or re-serialize a Widevine device back to `.wvd` bytes.

```ts
import fs from 'node:fs/promises'
import { PlayReadyDevice, WidevineDevice } from '@se-oss/drm'

// Widevine
const wv = WidevineDevice.fromWvdFile(process.env.WVD_PATH!)
console.log({
  type: wv.deviceType,
  securityLevel: wv.securityLevel,
})

const serializedWvd: Uint8Array = wv.toWvd()
await fs.writeFile('./copy.wvd', serializedWvd)

// PlayReady
const pr = PlayReadyDevice.fromPrdFile(process.env.PRD_PATH!)
console.log({
  name: pr.name(),
  securityLevel: pr.securityLevel(),
  valid: pr.verify(),
})
```

## 📘 API Reference

### PSSH Utilities

| Function             | Signature                          | Description                                                                                                                                                               |
| -------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `parsePsshBox`       | `(data: Uint8Array) => PsshInfo[]` | Scans an MP4 init segment for `pssh` boxes and deduplicates identical boxes by raw bytes.                                                                                 |
| `parsePsshBase64`    | `(pssh: string) => PsshInfo[]`     | Strips all whitespace, accepts padded or unpadded Base64, parses and deduplicates boxes.                                                                                  |
| `parsePsshHex`       | `(pssh: string) => PsshInfo[]`     | Strips all whitespace, decodes hex-encoded PSSH data, parses and deduplicates boxes.                                                                                      |
| `detectPsshSystemId` | `(input: Uint8Array) => string`    | Validates box length (`>= 28`), `'pssh'` FourCC at bytes `4..8`, and system ID at bytes `12..28`. Returns `'widevine'` or `'playready'`; throws `INVALID_PSSH` otherwise. |

### Widevine

| Export                   | Member                                                              | Description                                                                                                                 |
| ------------------------ | ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `WidevineDevice`         | `fromWvd(bytes: Uint8Array)`                                        | Loads a Widevine device from raw `.wvd` bytes. Rejects empty buffers with `INVALID_WVD`.                                    |
|                          | `fromWvdFile(path: string)`                                         | Loads a Widevine device from a local `.wvd` file path. Rejects blank/whitespace paths and missing files with `INVALID_WVD`. |
|                          | `deviceType`                                                        | Device type metadata.                                                                                                       |
|                          | `securityLevel`                                                     | Device security level (e.g. `L1` / `L3`).                                                                                   |
|                          | `toWvd(): Uint8Array`                                               | Serializes the device back to `.wvd` bytes.                                                                                 |
| `WidevineCdm`            | `new WidevineCdm(device)`                                           | Creates a Widevine CDM session factory.                                                                                     |
|                          | `createLicenseRequest(psshBase64, licenseType, serviceCertificate)` | Strips all whitespace from `psshBase64` and creates a request for `'streaming' \| 'offline' \| 'automatic'`.                |
| `WidevineLicenseRequest` | `challenge(): Uint8Array`                                           | Serializes the binary protobuf license challenge.                                                                           |
|                          | `getContentKeys(licenseBytes): ContentKey[]`                        | Decrypts and returns all deduplicated `CONTENT` keys in lowercase hex.                                                      |
|                          | `getContentKey(licenseBytes, kidHex): ContentKey`                   | Looks up a single content key by KID hex string.                                                                            |
|                          | `getAllKeys(licenseBytes): WidevineKeyInfo[]`                       | Returns all keys (including operator/signing keys) from the license response.                                               |

### PlayReady

| Export                       | Member                                                                | Description                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `PlayReadyDevice`            | `fromPrd(bytes: Uint8Array)`                                          | Loads a PlayReady device from raw `.prd` bytes (in-memory, no temp files). Rejects empty buffers with `INVALID_PRD`.         |
|                              | `fromPrdFile(path: string)`                                           | Loads a PlayReady device from a local `.prd` file path. Rejects blank/whitespace paths and missing files with `INVALID_PRD`. |
|                              | `verify(): boolean`                                                   | Verifies the PlayReady device certificate/key material.                                                                      |
|                              | `name(): string`                                                      | Returns the device name.                                                                                                     |
|                              | `securityLevel(): number`                                             | Returns the PlayReady security level.                                                                                        |
| `PlayReadyCdm`               | `new PlayReadyCdm(device)`                                            | Creates a PlayReady CDM instance.                                                                                            |
|                              | `getLicenseChallenge(wrmHeader: string, customData?: string): string` | Builds the SOAP XML `AcquireLicense` challenge.                                                                              |
|                              | `getKeys(responseXml: string): ContentKey[]`                          | Decrypts the license XML response and returns deduplicated `(kid, key)` pairs.                                               |
| `extractPlayreadyWrmHeaders` | `(psshBase64: string) => string[]`                                    | Strips all whitespace, extracts `WRMHeader` XML strings, and throws `INVALID_PSSH` if none are present.                      |

### Decryption

| Function                  | Signature                                                                                        | Description                                                                                    |
| ------------------------- | ------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| `decryptCencSegment`      | `(initSegment: Uint8Array, encryptedSegment: Uint8Array, keyHex: string) => Uint8Array`          | Decrypts `cenc`, `cens`, `cbc1`, or `cbcs` fragmented MP4 segments using the provided hex key. |
| `decryptCencSegmentAsync` | `(initSegment: Uint8Array, encryptedSegment: Uint8Array, keyHex: string) => Promise<Uint8Array>` | Asynchronous version running on Node's libuv thread pool.                                      |
| `decryptCencStream`       | `(stream: Uint8Array, initSegment: Uint8Array, keyHex: string) => Uint8Array`                    | Decrypts an entire fragmented MP4 stream in memory.                                            |
| `decryptCencStreamAsync`  | `(stream: Uint8Array, initSegment: Uint8Array, keyHex: string) => Promise<Uint8Array>`           | Asynchronous version running on Node's libuv thread pool.                                      |

### Shared Types

```ts
interface ContentKey {
  kid: string // hex key ID
  key: string // hex content key
}

interface PsshInfo {
  systemId: string
  systemName: string
  version: number
  keyIds: string[] // hex strings
  raw: Uint8Array
}

interface WidevineKeyInfo {
  keyType: string
  kid: string
  key: string
}
```

## ⚠️ Error Handling

Native errors throw standard `Error` instances prefixed with machine-readable codes (`CODE: detail`):

| Code                      | Meaning                                                                                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INVALID_PSSH`            | Empty/whitespace-only input, invalid Base64/hex, truncated box (`< 28` bytes), non-`'pssh'` box type, unsupported system ID, or PlayReady PSSH with no WRM headers. |
| `INVALID_WVD`             | Empty `.wvd` buffer, blank/whitespace path, unreadable file, or invalid Widevine device payload.                                                                    |
| `INVALID_PRD`             | Empty `.prd` buffer, blank/whitespace path, unreadable file, or invalid PlayReady device payload.                                                                   |
| `INVALID_KEY_LENGTH`      | Key or KID bytes do not match the expected length during decryption.                                                                                                |
| `WV_CHALLENGE_FAILED`     | Failed to construct or serialize a Widevine license challenge.                                                                                                      |
| `WV_LICENSE_PARSE_FAILED` | Failed to parse or decrypt a Widevine license response.                                                                                                             |
| `PR_CHALLENGE_FAILED`     | Failed to construct a PlayReady license challenge.                                                                                                                  |
| `PR_LICENSE_PARSE_FAILED` | Failed to parse or decrypt a PlayReady license response.                                                                                                            |

```ts
import { detectPsshSystemId, parsePsshBase64 } from '@se-oss/drm'

try {
  parsePsshBase64('   ')
} catch (err) {
  if (err instanceof Error) {
    const [code, ...rest] = err.message.split(': ')
    console.error({ code, detail: rest.join(': ') })
    // { code: 'INVALID_PSSH', detail: '...' }
  }
}

try {
  detectPsshSystemId(new Uint8Array(10))
} catch (err) {
  // Error: INVALID_PSSH: ...
}
```

## 🖥️ Supported Platforms

| OS                    | Architecture            | Target                       |
| --------------------- | ----------------------- | ---------------------------- |
| macOS                 | Apple Silicon (`arm64`) | `aarch64-apple-darwin`       |
| macOS                 | Intel (`x64`)           | `x86_64-apple-darwin`        |
| Linux (glibc)         | `x64`                   | `x86_64-unknown-linux-gnu`   |
| Linux (glibc)         | `arm64`                 | `aarch64-unknown-linux-gnu`  |
| Linux (musl / Alpine) | `x64`                   | `x86_64-unknown-linux-musl`  |
| Linux (musl / Alpine) | `arm64`                 | `aarch64-unknown-linux-musl` |
| Windows               | `x64`                   | `x86_64-pc-windows-msvc`     |

## 📚 Documentation

For all API types and signatures, see [the API docs](https://www.jsdocs.io/package/@se-oss/drm).

## 🤝 Contributing

Want to contribute? Awesome! To show your support is to star the project, or to raise issues on [GitHub](https://github.com/shahradelahi/drm).

Thanks again for your support, it is much appreciated! 🙏

## License

[GPL-3.0](/LICENSE) © [Shahrad Elahi](https://github.com/shahradelahi) and [contributors](https://github.com/shahradelahi/drm/graphs/contributors).
