const crypto = require('crypto');

// Supported payload formats:
// 1) JSON: {"iv":"base64","ct":"base64","tag":"base64","meta":{...}}
// 2) Short string: ENC:v1:<iv_base64>:<ct_base64>:<tag_base64>

function parsePayload(payload) {
  if (!payload) throw new Error('Empty payload');
  if (typeof payload === 'object') return payload;
  if (payload.trim().startsWith('{')) {
    const obj = JSON.parse(payload);
    return obj;
  }
  const parts = payload.split(':');
  if (parts.length >= 5 && parts[0] === 'ENC') {
    // ENC:v1:iv:ct:tag
    const [, version, iv, ct, tag] = parts;
    return { iv, ct, tag, version };
  }
  throw new Error('Unsupported payload format');
}

function normalizeKey(key) {
  if (!key) throw new Error('Missing key');
  if (Buffer.isBuffer(key)) return key;
  if (typeof key === 'string') {
    // Accept hex or base64 or raw string
    // Heuristic: hex if even length and only hex chars
    if (/^[0-9a-fA-F]+$/.test(key) && key.length % 2 === 0) return Buffer.from(key, 'hex');
    try { return Buffer.from(key, 'base64'); } catch (e) {}
    return Buffer.from(key, 'utf8');
  }
  throw new Error('Unsupported key type');
}

function decryptAesGcm({iv, ct, tag}, key) {
  const keyBuf = normalizeKey(key);
  const ivBuf = Buffer.from(iv, 'base64');
  const ctBuf = Buffer.from(ct, 'base64');
  const tagBuf = Buffer.from(tag, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, ivBuf);
  decipher.setAuthTag(tagBuf);
  const pt = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
  return pt.toString('utf8');
}

function decryptQRCodePayload(payload, key) {
  const parsed = parsePayload(payload);
  // prefer field names ct/ciphertext/tag/iv
  const iv = parsed.iv || parsed.iv_base64 || parsed.nonce;
  const ct = parsed.ct || parsed.ciphertext;
  const tag = parsed.tag || parsed.authTag;
  if (!iv || !ct || !tag) throw new Error('Payload missing iv/ct/tag');
  return decryptAesGcm({iv, ct, tag}, key);
}

module.exports = {
  parsePayload,
  decryptAesGcm,
  decryptQRCodePayload,
};
