// A password that does not print. It is held as bytes, shows as "[hidden]" in every form of printing, and is read
// only by calling reveal(). wipe() overwrites the bytes; a string returned by reveal() cannot be overwritten.
import { inspect } from 'node:util';

export const HIDDEN = '[hidden]';

export class Secret {
  #bytes;

  constructor(value) {
    // A character above U+00FF has no byte of its own; cutting it down would try another password. The error does
    // not repeat what was given.
    if (typeof value === 'string' && /[^\u0000-\u00ff]/.test(value)) throw new RangeError('A password holds single-byte characters only; give other bytes in hex');
    this.#bytes = typeof value === 'string' ? Buffer.from(value, 'latin1') : Buffer.from(value);
  }

  reveal() { return this.#bytes.toString('latin1'); }

  wipe() { this.#bytes.fill(0); }

  toString() { return HIDDEN; }

  toJSON() { return HIDDEN; }

  [inspect.custom]() { return HIDDEN; }
}

// A Secret from 1 to 32 bytes written in hex (spaces between bytes allowed), for a password that cannot be typed.
// The error never repeats what was given.
export function secretFromHex(hex) {
  const text = String(hex).replace(/[\s:]/g, '');
  if (!/^(?:[0-9a-fA-F]{2}){1,32}$/.test(text)) throw new RangeError('A password in hex is 1 to 32 bytes, two hex digits each');
  const bytes = Buffer.from(text, 'hex');
  const secret = new Secret(bytes);
  bytes.fill(0);
  return secret;
}

// Every way the password could stand in a text or a file: as it is, UTF-16, base64 (at each of the three byte
// alignments, so it is found inside a longer encoded run) and hexadecimal. Returns Buffers.
export function passwordForms(password) {
  const out = [];
  for (const bytes of [Buffer.from(password, 'latin1'), Buffer.from(password, 'utf16le'), Buffer.from(password, 'utf16le').swap16()]) {
    out.push(bytes);
    out.push(Buffer.from(bytes.toString('hex')), Buffer.from(bytes.toString('hex').toUpperCase()));
    for (let skip = 0; skip < 3; skip++) {
      const text = Buffer.concat([Buffer.alloc(skip), bytes]).toString('base64');
      // Only the characters that depend on the password alone.
      const inner = text.slice(Math.ceil((skip * 8) / 6), Math.floor(((skip + bytes.length) * 8) / 6));
      if (inner.length >= 6) out.push(Buffer.from(inner), Buffer.from(inner.replaceAll('+', '-').replaceAll('/', '_')));
    }
  }
  return out;
}

// Removes every form of each password from a text.
export function scrub(text, secrets) {
  let out = String(text);
  for (const secret of secrets) {
    const password = secret.reveal();
    if (!password || /^\0+$/.test(password)) continue;
    for (const form of passwordForms(password)) out = out.split(form.toString('latin1')).join(HIDDEN);
  }
  return out;
}
