'use strict';

const { AppError } = require('./AppError');

function readUint(buf, offset, additional) {
  if (additional < 24) return { value: additional, next: offset };
  if (additional === 24) {
    if (offset + 1 > buf.length) throw new Error('Truncated CBOR uint8');
    return { value: buf.readUInt8(offset), next: offset + 1 };
  }
  if (additional === 25) {
    if (offset + 2 > buf.length) throw new Error('Truncated CBOR uint16');
    return { value: buf.readUInt16BE(offset), next: offset + 2 };
  }
  if (additional === 26) {
    if (offset + 4 > buf.length) throw new Error('Truncated CBOR uint32');
    return { value: buf.readUInt32BE(offset), next: offset + 4 };
  }
  if (additional === 27) {
    if (offset + 8 > buf.length) throw new Error('Truncated CBOR uint64');
    return { value: Number(buf.readBigUInt64BE(offset)), next: offset + 8 };
  }
  throw new Error(`Unsupported CBOR length info: ${additional}`);
}

function decodeItem(buf, offset) {
  if (offset >= buf.length) throw new Error('Unexpected end of CBOR input');
  const initial = buf[offset];
  const major = initial >> 5;
  const additional = initial & 0x1f;
  let pos = offset + 1;

  if (major === 0) {
    const res = readUint(buf, pos, additional);
    return { value: res.value, next: res.next };
  }
  if (major === 1) {
    const res = readUint(buf, pos, additional);
    return { value: -1 - res.value, next: res.next };
  }
  if (major === 2) {
    const len = readUint(buf, pos, additional);
    pos = len.next;
    if (pos + len.value > buf.length) throw new Error('Truncated CBOR bytes');
    return { value: buf.subarray(pos, pos + len.value), next: pos + len.value };
  }
  if (major === 3) {
    const len = readUint(buf, pos, additional);
    pos = len.next;
    if (pos + len.value > buf.length) throw new Error('Truncated CBOR text');
    return { value: buf.subarray(pos, pos + len.value).toString('utf8'), next: pos + len.value };
  }
  if (major === 4) {
    const len = readUint(buf, pos, additional);
    pos = len.next;
    const arr = [];
    for (let i = 0; i < len.value; i += 1) {
      const item = decodeItem(buf, pos);
      arr.push(item.value);
      pos = item.next;
    }
    return { value: arr, next: pos };
  }
  if (major === 5) {
    const len = readUint(buf, pos, additional);
    pos = len.next;
    const obj = {};
    for (let i = 0; i < len.value; i += 1) {
      const k = decodeItem(buf, pos);
      const v = decodeItem(buf, k.next);
      obj[String(k.value)] = v.value;
      pos = v.next;
    }
    return { value: obj, next: pos };
  }
  if (major === 7) {
    if (additional === 20) return { value: false, next: pos };
    if (additional === 21) return { value: true, next: pos };
    if (additional === 22) return { value: null, next: pos };
    if (additional === 23) return { value: undefined, next: pos };
  }
  throw new Error(`Unsupported CBOR major type ${major} (${additional})`);
}

function decodeCbor(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const { value } = decodeItem(buf, 0);
  return value;
}

function coseToJwk(coseKey) {
  if (!coseKey || typeof coseKey !== 'object') {
    throw AppError.badRequest('Malformed passkey public key', 'webauthn_invalid_key');
  }
  const kty = coseKey['1'];
  const alg = coseKey['3'];

  if (kty === 2 && alg === -7 && coseKey['-1'] === 1) {
    const x = coseKey['-2'];
    const y = coseKey['-3'];
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y)) {
      throw AppError.badRequest('Invalid EC passkey coordinates', 'webauthn_invalid_key');
    }
    return {
      alg: -7,
      jwk: { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') },
    };
  }

  if (kty === 3 && alg === -257) {
    const n = coseKey['-1'];
    const e = coseKey['-2'];
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) {
      throw AppError.badRequest('Invalid RSA passkey parameters', 'webauthn_invalid_key');
    }
    return {
      alg: -257,
      jwk: { kty: 'RSA', n: n.toString('base64url'), e: e.toString('base64url') },
    };
  }

  if (kty === 1 && alg === -8 && coseKey['-1'] === 6) {
    const x = coseKey['-2'];
    if (!Buffer.isBuffer(x)) {
      throw AppError.badRequest('Invalid Ed25519 passkey key', 'webauthn_invalid_key');
    }
    return {
      alg: -8,
      jwk: { kty: 'OKP', crv: 'Ed25519', x: x.toString('base64url') },
    };
  }

  throw AppError.badRequest('Unsupported passkey algorithm', 'webauthn_unsupported_alg');
}

module.exports = { decodeCbor, coseToJwk };
