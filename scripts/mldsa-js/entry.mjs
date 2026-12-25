// ML-DSA-65 for iOS/macOS below 26 (no CryptoKit MLDSA65 there): the same
// @noble/post-quantum code the web SDK signs with, run in JavaScriptCore by
// VoterKey.swift. A key is its 32-byte seed. Hex in, hex out. ML-KEM-768
// (wire notes' receive keys, NoteKeys.swift) rides along: a key is its
// 64-byte seed (d || z).
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const bytes = (h) => {
  if (typeof h !== "string" || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
};

globalThis.ShywareMLDSA65 = {
  publicKey: (seedHex) => hex(ml_dsa65.keygen(bytes(seedHex)).publicKey),
  // Pure ML-DSA-65, empty context, hedged (randomness from SecRandomCopyBytes).
  sign: (seedHex, messageHex) => hex(ml_dsa65.sign(bytes(messageHex), ml_dsa65.keygen(bytes(seedHex)).secretKey)),
  verify: (publicKeyHex, messageHex, signatureHex) => {
    try { return ml_dsa65.verify(bytes(signatureHex), bytes(messageHex), bytes(publicKeyHex)); } catch { return false; }
  },
};

globalThis.ShywareMLKEM768 = {
  publicKey: (seedHex) => hex(ml_kem768.keygen(bytes(seedHex)).publicKey),
  // "<ciphertext hex>:<shared secret hex>" (randomness from SecRandomCopyBytes).
  encapsulate: (publicKeyHex) => { const { cipherText, sharedSecret } = ml_kem768.encapsulate(bytes(publicKeyHex)); return hex(cipherText) + ":" + hex(sharedSecret); },
  decapsulate: (seedHex, cipherTextHex) => hex(ml_kem768.decapsulate(bytes(cipherTextHex), ml_kem768.keygen(bytes(seedHex)).secretKey)),
};
