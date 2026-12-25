// Test fixtures for the capacity check (not shipped; imported by tests only).
import { fillStreamWords } from '../../src/erase/overwrite-stream.js';

// Image of a fake drive whose real size is Rs sectors of 512 bytes (not a whole number of 4 KiB
// blocks), after Flash Eraser's overwrite stream was written over all of `size`: logical sector x
// lands on physical sector x % Rs, and each physical sector keeps the last write.
export function sectorWrapImage(seed, size, Rs) {
  const S = size / 512, img = Buffer.alloc(size), u = new Uint32Array(img.buffer, img.byteOffset, size / 4);
  for (let x = 0; x < S; x++) { let w = x; while (w + Rs < S) w += Rs; fillStreamWords(seed, w * 64, u.subarray(x * 128, x * 128 + 128)); }
  return img;
}
