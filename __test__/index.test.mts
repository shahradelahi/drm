import { createCipheriv } from 'node:crypto'
import { resolve } from 'node:path'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  CencDecrypter,
  HlsAes128Decrypter,
  PlayReadyCdm,
  PlayReadyDevice,
  PsshBox,
  WidevineCdm,
  WidevineDevice,
  decryptCencSegment,
  decryptCencSegmentAsync,
  decryptCencSegmentWithKeys,
  decryptCencSegmentWithKeysAsync,
  decryptCencStream,
  decryptCencStreamAsync,
  decryptHlsAes128,
  detectPsshSystemId,
  extractPlayreadyWrmHeaders,
  inspectInitSegment,
  parsePsshBase64,
  parsePsshBox,
  parsePsshHex,
  version,
} from '../dist/index.js'

const SAMPLES_DIR = resolve(import.meta.dirname, './samples')
const VIDEO_KEY = '100b6c20940f779a4589152b57d2dacb'
const AUDIO_KEY = '3bda3329158a4789880816a70e7e436d'

test('version returns crate version', () => {
  assert.equal(version(), '0.1.0')
})

test('parsePsshBox returns empty array on empty input', () => {
  assert.deepEqual(parsePsshBox(new Uint8Array()), [])
})

test('parsePsshBase64 parses Widevine v0 PSSH', () => {
  const b64 =
    'AAAAW3Bzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ62dqu8s0Xpa7z2FmMPGj2hoNd2lkZXZpbmVfdGVzdCIQZmtqM2xqYVNkZmFsa3IzaioCSEQyAA=='
  const boxes = parsePsshBase64(b64)
  assert.equal(boxes.length, 1)
  assert.equal(boxes[0].systemName, 'widevine')
  assert.equal(boxes[0].systemId, 'edef8ba979d64acea3c827dcd51d21ed')
  assert.equal(boxes[0].version, 0)
  assert.deepEqual(boxes[0].keyIds, ['eb676abbcb345e96bbcf616630f1a3da'])
  assert.ok(boxes[0].raw.length > 0)
})

test('parsePsshBase64 parses multi-system PSSH (Widevine + PlayReady)', () => {
  const b64 =
    'AAAAQHBzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAACAiGFlPVVRVQkU6NTM5ZjEyZjRhM2IzMTczYkjj3JWbBgAAAvRwc3NoAAAAAJoE8HmYQEKGq5LmW+CIX5UAAALU1AIAAAEAAQDKAjwAVwBSAE0ASABFAEEARABFAFIAIAB4AG0AbABuAHMAPQAiAGgAdAB0AHAAOgAvAC8AcwBjAGgAZQBtAGEAcwAuAG0AaQBjAHIAbwBzAG8AZgB0AC4AYwBvAG0ALwBEAFIATQAvADIAMAAwADcALwAwADMALwBQAGwAYQB5AFIAZQBhAGQAeQBIAGUAYQBkAGUAcgAiACAAdgBlAHIAcwBpAG8AbgA9ACIANAAuADAALgAwAC4AMAAiAD4APABEAEEAVABBAD4APABQAFIATwBUAEUAQwBUAEkATgBGAE8APgA8AEsARQBZAEwARQBOAD4AMQA2ADwALwBLAEUAWQBMAEUATgA+ADwAQQBMAEcASQBEAD4AQQBFAFMAQwBUAFIAPAAvAEEATABHAEkARAA+ADwALwBQAFIATwBUAEUAQwBUAEkATgBGAE8APgA8AEsASQBEAD4AdwB3AFQASwA0AFMAbwBkAEYAVgArAFgAMQAwAHYAYQBjAFMAQgBFAEcAUQA9AD0APAAvAEsASQBEAD4APABDAEgARQBDAEsAUwBVAE0APgA1AGsASgArADcANgBDAHEAYQB0AHMAPQA8AC8AQwBIAEUAQwBLAFMAVQBNAD4APABMAEEAXwBVAFIATAA+AGgAdAB0AHAAcwA6AC8ALwB3AHcAdwAuAHkAbwB1AHQAdQBiAGUALgBjAG8AbQAvAGEAcABpAC8AZAByAG0ALwBwAGwAYQB5AHIAZQBhAGQAeQA/AHMAbwB1AHIAYwBlAD0AWQBPAFUAVABVAEIARQAmAGEAbQBwADsAdgBpAGQAZQBvAF8AaQBkAD0ANQAzADkAZgAxADIAZgA0AGEAMwBiADMAMQA3ADMAYgA8AC8ATABBAF8AVQBSAEwAPgA8AC8ARABBAFQAQQA+ADwALwBXAFIATQBIAEUAQQBEAEUAUgA+AA=='
  const boxes = parsePsshBase64(b64)
  assert.equal(boxes.length, 2)
  assert.equal(boxes[0].systemName, 'widevine')
  assert.equal(boxes[1].systemName, 'playready')
})

test('parsePsshHex parses FairPlay PSSH', () => {
  const boxes = parsePsshHex('00000020707373680000000029701fe43cc74a348c5bae90c7439a4700000000')
  assert.equal(boxes.length, 1)
  assert.equal(boxes[0].systemName, 'fairplay')
  assert.equal(boxes[0].version, 0)
})

test('extractPlayreadyWrmHeaders extracts WRMHEADER XML', () => {
  const b64 =
    'AAACxHBzc2gAAAAAmgTweZhAQoarkuZb4IhflQAAAqSkAgAAAQABAJoCPABXAFIATQBIAEUAQQBEAEUAUgAgAHgAbQBsAG4AcwA9ACIAaAB0AHQAcAA6AC8ALwBzAGMAaABlAG0AYQBzAC4AbQBpAGMAcgBvAHMAbwBmAHQALgBjAG8AbQAvAEQAUgBNAC8AMgAwADAANwAvADAAMwAvAFAAbABhAHkAUgBlAGEAZAB5AEgAZQBhAGQAZQByACIAIAB2AGUAcgBzAGkAbwBuAD0AIgA0AC4AMAAuADAALgAwACIAPgA8AEQAQQBUAEEAPgA8AFAAUgBPAFQARQBDAFQASQBOAEYATwA+ADwASwBFAFkATABFAE4APgAxADYAPAAvAEsARQBZAEwARQBOAD4APABBAEwARwBJAEQAPgBBAEUAUwBDAFQAUgA8AC8AQQBMAEcASQBEAD4APAAvAFAAUgBPAFQARQBDAFQASQBOAEYATwA+ADwASwBJAEQAPgB4AG8AeQB1AHYAMgBhAEUAcQA2ADQASwBqAFAAUgBEAHQANgBTAHcAQwBBAD0APQA8AC8ASwBJAEQAPgA8AEwAQQBfAFUAUgBMAD4AaAB0AHQAcABzADoALwAvAGQAcgBtAC4AcgBlAGQAZQBmAGkAbgBlAC4AcABsAC8AUABsAGEAeQBSAGUAYQBkAHkALwByAGkAZwBoAHQAcwBtAGEAbgBhAGcAZQByAC4AYQBzAG0AeAA/AHQAeQBwAGUAPQBkAGEAcwBoADwALwBMAEEAXwBVAFIATAA+ADwAQwBIAEUAQwBLAFMAVQBNAD4ALwA4AEkANABYAGEAUAB0ADIASgA4AD0APAAvAEMASABFAEMASwBTAFUATQA+ADwALwBEAEEAVABBAD4APAAvAFcAUgBNAEgARQBBAEQARQBSAD4A'
  const headers = extractPlayreadyWrmHeaders(b64)
  assert.equal(headers.length, 1)
  assert.ok(headers[0].includes('<WRMHEADER'))
})

test('WidevineDevice.fromWvd rejects invalid input with coded error', () => {
  assert.throws(() => WidevineDevice.fromWvd(new Uint8Array([1, 2, 3])), /INVALID_WVD/)
})

test('WidevineDevice.fromWvdFile rejects missing file with coded error', () => {
  assert.throws(() => WidevineDevice.fromWvdFile('/nonexistent/device.wvd'), /WVD_READ_FAILED/)
})

test('PlayReadyDevice.fromPrd rejects invalid input with coded error', () => {
  assert.throws(() => PlayReadyDevice.fromPrd(new Uint8Array([1, 2, 3])), /INVALID_PRD/)
})

test('PlayReadyDevice.fromPrdFile rejects missing file with coded error', () => {
  assert.throws(() => PlayReadyDevice.fromPrdFile('/nonexistent/device.prd'), /PRD_READ_FAILED/)
})

test('WidevineDevice and PlayReadyDevice reject empty buffers and empty paths', () => {
  assert.throws(() => WidevineDevice.fromWvd(new Uint8Array()), /INVALID_WVD/)
  assert.throws(() => WidevineDevice.fromWvdFile('   '), /INVALID_WVD/)
  assert.throws(() => PlayReadyDevice.fromPrd(new Uint8Array()), /INVALID_PRD/)
  assert.throws(() => PlayReadyDevice.fromPrdFile('   '), /INVALID_PRD/)
})

test('parsePsshBase64 handles whitespace and unpadded base64', () => {
  const b64WithWhitespaceAndNoPad =
    '  AAAAW3Bzc2gAAAAA\n7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ62dqu8s0Xpa7z2FmMPGj2hoNd2lkZXZpbmVfdGVzdCIQZmtqM2xqYVNkZmFsa3IzaioCSEQyAA  '
  const boxes = parsePsshBase64(b64WithWhitespaceAndNoPad)
  assert.equal(boxes.length, 1)
  assert.equal(boxes[0].systemName, 'widevine')
})

test('parsePsshBox deduplicates identical PSSH boxes', () => {
  const b64 =
    'AAAAW3Bzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ62dqu8s0Xpa7z2FmMPGj2hoNd2lkZXZpbmVfdGVzdCIQZmtqM2xqYVNkZmFsa3IzaioCSEQyAA=='
  const single = Buffer.from(b64, 'base64')
  const duplicated = new Uint8Array(single.length * 2)
  duplicated.set(single, 0)
  duplicated.set(single, single.length)
  const boxes = parsePsshBox(duplicated)
  assert.equal(boxes.length, 1)
})

test('detectPsshSystemId validates box length, type, and system ID', () => {
  const wvB64 =
    'AAAAW3Bzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ62dqu8s0Xpa7z2FmMPGj2hoNd2lkZXZpbmVfdGVzdCIQZmtqM2xqYVNkZmFsa3IzaioCSEQyAA=='
  assert.equal(detectPsshSystemId(new Uint8Array(Buffer.from(wvB64, 'base64'))), 'widevine')
  assert.throws(() => detectPsshSystemId(new Uint8Array(10)), /INVALID_PSSH/)

  const nonPssh = new Uint8Array(28)
  nonPssh.set(Buffer.from('moov'), 4)
  assert.throws(() => detectPsshSystemId(nonPssh), /INVALID_PSSH/)

  const fairplay = new Uint8Array(
    Buffer.from('00000020707373680000000029701fe43cc74a348c5bae90c7439a4700000000', 'hex'),
  )
  assert.throws(() => detectPsshSystemId(fairplay), /INVALID_PSSH/)
})

test('extractPlayreadyWrmHeaders errors when PlayReady PSSH has no WRM headers', () => {
  // PlayReady PSSH with empty PlayReadyObject (length=6, record_count=0)
  const emptyPrObj = Buffer.from(
    '0000002670737368000000009a04f07998404286ab92e65be0885f9500000006060000000000',
    'hex',
  ).toString('base64')
  assert.throws(() => extractPlayreadyWrmHeaders(emptyPrObj), /INVALID_PSSH/)
})

for (const scheme of ['cenc', 'cens', 'cbc1', 'cbcs'] as const) {
  for (const [track, key] of [
    ['video', VIDEO_KEY],
    ['audio', AUDIO_KEY],
  ] as const) {
    test(`decryptCencSegment decrypts ${scheme} ${track}`, () => {
      const init = new Uint8Array(readFileSync(`${SAMPLES_DIR}/${scheme}/${track}_init.mp4`))
      const seg = new Uint8Array(readFileSync(`${SAMPLES_DIR}/${scheme}/${track}_1.m4s`))
      const decrypted = decryptCencSegment(init, seg, key)
      assert.ok(decrypted.length > 0)
      assert.ok(Buffer.from(decrypted).includes(Buffer.from('mdat')))
    })
  }
}

test('decryptCencSegmentAsync decrypts cenc video asynchronously', async () => {
  const init = new Uint8Array(readFileSync(`${SAMPLES_DIR}/cenc/video_init.mp4`))
  const seg = new Uint8Array(readFileSync(`${SAMPLES_DIR}/cenc/video_1.m4s`))
  const syncResult = decryptCencSegment(init, seg, VIDEO_KEY)
  const asyncResult = await decryptCencSegmentAsync(init, seg, VIDEO_KEY)
  assert.deepEqual(asyncResult, syncResult)
})

test('decryptCencStream decrypts concatenated init + segment', () => {
  const init = readFileSync(`${SAMPLES_DIR}/cenc/video_init.mp4`)
  const seg = readFileSync(`${SAMPLES_DIR}/cenc/video_1.m4s`)
  const combined = new Uint8Array(init.length + seg.length)
  combined.set(init, 0)
  combined.set(seg, init.length)

  const decrypted = decryptCencStream(combined, undefined, VIDEO_KEY)
  assert.ok(decrypted.length > 0)
})

test('decryptCencStreamAsync decrypts concatenated init + segment asynchronously', async () => {
  const init = readFileSync(`${SAMPLES_DIR}/cenc/video_init.mp4`)
  const seg = readFileSync(`${SAMPLES_DIR}/cenc/video_1.m4s`)
  const combined = new Uint8Array(init.length + seg.length)
  combined.set(init, 0)
  combined.set(seg, init.length)

  const syncResult = decryptCencStream(combined, undefined, VIDEO_KEY)
  const asyncResult = await decryptCencStreamAsync(combined, undefined, VIDEO_KEY)
  assert.deepEqual(asyncResult, syncResult)
})

test('inspectInitSegment extracts schm and tenc parameters', () => {
  const init = new Uint8Array(readFileSync(`${SAMPLES_DIR}/cenc/video_init.mp4`))
  const info = inspectInitSegment(init)
  assert.ok(info)
  assert.equal(info.scheme, 'cenc')
  assert.equal(info.defaultKid.length, 32)
  assert.equal(info.isProtected, true)
  assert.equal(info.perSampleIvSize, 8)
})

test('CencDecrypter caches init segment and matches ContentKey[]', async () => {
  const init = new Uint8Array(readFileSync(`${SAMPLES_DIR}/cenc/video_init.mp4`))
  const seg = new Uint8Array(readFileSync(`${SAMPLES_DIR}/cenc/video_1.m4s`))
  const info = inspectInitSegment(init)
  assert.ok(info)

  const keys = [
    { kid: '00000000000000000000000000000000', key: AUDIO_KEY },
    { kid: info.defaultKid, key: VIDEO_KEY },
  ]

  const expected = decryptCencSegment(init, seg, VIDEO_KEY)
  const decrypter = CencDecrypter.withKeys(keys, init)
  assert.equal(decrypter.defaultKid, info.defaultKid)
  assert.deepEqual(decrypter.decryptSegment(seg), expected)
  assert.deepEqual(await decrypter.decryptSegmentAsync(seg), expected)
  assert.deepEqual(decryptCencSegmentWithKeys(init, seg, keys), expected)
  assert.deepEqual(await decryptCencSegmentWithKeysAsync(init, seg, keys), expected)
})

test('decryptHlsAes128 and HlsAes128Decrypter decrypt AES-128 CBC segments', () => {
  const keyHex = '00112233445566778899aabbccddeeff'
  const iv0Hex = '00000000000000000000000000000001'
  const iv1Hex = '00000000000000000000000000000002'

  const encrypt = (plain: Uint8Array, ivHex: string) => {
    const cipher = createCipheriv('aes-128-cbc', Buffer.from(keyHex, 'hex'), Buffer.from(ivHex, 'hex'))
    return new Uint8Array(Buffer.concat([cipher.update(plain), cipher.final()]))
  }

  const plain0 = Buffer.from('segment zero payload data')
  const plain1 = Buffer.from('segment one payload data')

  assert.deepEqual(Buffer.from(decryptHlsAes128(encrypt(plain0, iv0Hex), keyHex, iv0Hex)), plain0)

  const decrypter = new HlsAes128Decrypter(keyHex, iv0Hex)
  assert.deepEqual(Buffer.from(decrypter.decrypt(encrypt(plain0, iv0Hex))), plain0)
  decrypter.incrementIv()
  assert.deepEqual(Buffer.from(decrypter.decrypt(encrypt(plain1, iv1Hex))), plain1)
})

test('WidevineDevice.metadata and privacy certificate presets work with device.wvd', () => {
  const device = WidevineDevice.fromWvdFile('./device.wvd')
  const md = device.metadata()
  assert.equal(md.deviceType, 'ANDROID')
  assert.equal(md.securityLevel, 'L3')
  assert.equal(typeof md.clientInfo, 'object')
  assert.equal(typeof md.capabilities.maxHdcpVersion, 'string')

  const cdm = new WidevineCdm(device)
  const wvPssh =
    'AAAAW3Bzc2gAAAAA7e+LqXnWSs6jyCfc1R0h7QAAADsIARIQ62dqu8s0Xpa7z2FmMPGj2hoNd2lkZXZpbmVfdGVzdCIQZmtqM2xqYVNkZmFsa3IzaioCSEQyAA=='

  const commonReq = cdm.createLicenseRequest(wvPssh, 'streaming', 'common')
  assert.ok(commonReq.challenge().length > 0)

  const stagingReq = cdm.createLicenseRequest(wvPssh, 'streaming', 'staging')
  assert.ok(stagingReq.challenge().length > 0)

  assert.throws(
    () => cdm.createLicenseRequest(wvPssh, 'streaming', 'invalid' as 'common'),
    /INVALID_SERVICE_CERTIFICATE/,
  )
})

test('PsshBox builder constructs and roundtrips Widevine and PlayReady PSSH boxes', () => {
  const kid = '4444aaaa2222bbbb8888eeee7777cccc'
  const wv = PsshBox.newWidevine()
  wv.addKeyId(kid)
  wv.setProvider('se-oss')
  wv.setProtectionScheme('cbcs')
  wv.setPolicy('test-policy')
  wv.setContentId(new Uint8Array([0xde, 0xad, 0xbe, 0xef]))

  const parsed = parsePsshBase64(wv.toBase64())
  assert.equal(parsed.length, 1)
  assert.equal(parsed[0].systemName, 'widevine')
  assert.deepEqual(parsed[0].keyIds, [kid])
  assert.deepEqual(parsePsshHex(wv.toHex()), parsed)

  const pr = PsshBox.newPlayready()
  pr.addKeyId(kid)
  const parsedPr = parsePsshBox(pr.toBytes())
  assert.equal(parsedPr.length, 1)
  assert.equal(parsedPr[0].systemName, 'playready')
  assert.deepEqual(parsedPr[0].keyIds, [kid])
})

test('PlayReadyDevice and PlayReadyCdm expose serialization and revocation list hooks', () => {
  assert.equal(typeof PlayReadyDevice.provisionFromFiles, 'function')
  assert.equal(typeof PlayReadyCdm.withInitialRevocationLists, 'function')
  assert.equal(typeof PlayReadyDevice.prototype.toPrd, 'function')
  assert.equal(typeof PlayReadyDevice.prototype.toPrdFile, 'function')
  assert.equal(typeof PlayReadyDevice.prototype.reprovision, 'function')
  assert.equal(typeof PlayReadyCdm.prototype.getRevocationListInfos, 'function')
})
