// NvmeMini SCSI miniport pass-through codec (IOCTL_SCSI_MINIPORT 0x4D008).
// Layout from public NVMe pass-through documentation; unverified on hardware.
//   SRB_IO_CONTROL (28 B): HeaderLength=0x1c, Signature="NvmeMini", Timeout, ControlCode=0xE0002000, ReturnCode=0, Length
//   NVME_PASS_THROUGH_IOCTL body starting at offset 0x1c (total header 0x98 bytes before DataBuffer):
//     0x34: NVMeCmd[0..1] (CDW0, NSID)
//     0x5c: NVMeCmd[10..15] (CDW10..CDW15)
//     0x84: Direction (1=to device, 2=from device, 0=none)
//     0x8c: DataBufferLen
//     0x94: ReturnBufferLen (0x98 + dataLen)
//     0x98: DataBuffer[...]
import { validateCommand } from './passthru.js';

export const NVMEMINI_IOCTL = 0x0004d008;
export const NVMEMINI_CONTROL_CODE = 0xe0002000;
export const NVMEMINI_HEADER_SIZE = 0x98;

export function buildNvmeMiniBuffer(command, { timeoutSec = 300, direction = null } = {}) {
  const c = validateCommand(command);
  const dataLen = c.dataLength ?? 0;
  // The data direction comes from the command; an explicit option may only repeat it, never contradict it.
  const dir = c.direction === 'read' ? 2 : c.direction === 'write' ? 1 : 0;
  if (direction != null && direction !== dir) throw new RangeError(`direction ${direction} contradicts the command's data direction (${c.direction})`);
  const total = NVMEMINI_HEADER_SIZE + dataLen;
  const buf = Buffer.alloc(total);
  buf.writeUInt32LE(0x1c, 0);
  buf.write('NvmeMini', 4, 'ascii');
  buf.writeUInt32LE(timeoutSec >>> 0, 12);
  buf.writeUInt32LE(NVMEMINI_CONTROL_CODE, 16);
  buf.writeUInt32LE(total - 0x1c, 24);
  buf.writeUInt32LE(c.opcode >>> 0, 0x34);
  buf.writeUInt32LE(c.nsid >>> 0, 0x38);
  ['cdw10', 'cdw11', 'cdw12', 'cdw13', 'cdw14', 'cdw15'].forEach((k, i) => buf.writeUInt32LE(c[k] >>> 0, 0x5c + i * 4));
  buf.writeUInt32LE(dir >>> 0, 0x84);
  buf.writeUInt32LE(dataLen >>> 0, 0x8c);
  buf.writeUInt32LE(total >>> 0, 0x94);
  if (c.direction === 'write' && c.data) c.data.copy(buf, NVMEMINI_HEADER_SIZE);
  return buf;
}
