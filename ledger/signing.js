import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { canonical, object, requireThat, TrustError } from './codec.js';

function serial(key) {
  return key.export({type:'spki',format:'der'}).toString('base64');
}
export function identity() {
  const {publicKey,privateKey} = generateKeyPairSync('ed25519');
  return {publicKey:serial(publicKey),privateKey:privateKey.export({type:'pkcs8',format:'pem'})};
}
export function publicKey(value) {
  requireThat(typeof value === 'string' && /^[A-Za-z0-9+/]{59}=$/.test(value),'key','公钥编码不规范');
  let key;
  try {
    key = createPublicKey({type:'spki',format:'der',key:Buffer.from(value,'base64')});
  } catch {
    throw new TrustError('key','公钥无法读取');
  }
  requireThat(key.asymmetricKeyType === 'ed25519' && serial(key) === value,'key','必须为规范 Ed25519 公钥');
  return key;
}
function message(purpose,body) {
  return Buffer.from('heritage-index/v1/' + purpose + '\n' + canonical(body));
}
export function seal(purpose, body, pem, trusted) {
  let key;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new TrustError('key','私钥无法读取');
  }
  requireThat(key.asymmetricKeyType === 'ed25519' && serial(createPublicKey(key)) === trusted,
    'key','签发密钥与固定身份不符');
  return {body,signature:sign(null,message(purpose,body),key).toString('base64')};
}
export function unseal(purpose, envelope, trusted) {
  object(envelope,['body','signature'],'签名文书');
  requireThat(typeof envelope.signature === 'string' && /^[A-Za-z0-9+/]{85}[AQgw]==$/.test(envelope.signature),
    'signature','签名编码不规范');
  requireThat(verify(null,message(purpose,envelope.body),publicKey(trusted),Buffer.from(envelope.signature,'base64')),
    'signature','签名身份或用途不匹配');
  return envelope.body;
}
