const crypto = require('crypto');
const { decryptQRCodePayload } = require('../src/decryptor');

function encryptAesGcm(plaintext, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    ct: ct.toString('base64'),
    tag: tag.toString('base64'),
  };
}

test('decrypts simple ENC payload', () => {
  const key = crypto.randomBytes(32);
  const plaintext = 'Hello QR Mobile!';
  const {iv, ct, tag} = encryptAesGcm(plaintext, key);
  const payload = `ENC:v1:${iv}:${ct}:${tag}`;
  const out = decryptQRCodePayload(payload, key);
  expect(out).toBe(plaintext);
});

test('decrypts JSON payload', () => {
  const key = crypto.randomBytes(32);
  const plaintext = 'JSON payload test';
  const {iv, ct, tag} = encryptAesGcm(plaintext, key);
  const payloadObj = { iv, ct, tag, meta: {app: 'mobile'} };
  const payload = JSON.stringify(payloadObj);
  const out = decryptQRCodePayload(payload, key);
  expect(out).toBe(plaintext);
});
