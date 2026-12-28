import { entropyToMnemonic, mnemonicToSeed, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import * as btc from '@scure/btc-signer';
import { base58 } from '@scure/base';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
window.VQW = Object.freeze({
  entropyToMnemonic: (e) => entropyToMnemonic(e, wordlist),
  validateMnemonic: (m) => validateMnemonic(m, wordlist),
  mnemonicToSeed, HDKey, btc, secp256k1, keccak_256, ed25519, base58, hmac, sha256, sha512
});
