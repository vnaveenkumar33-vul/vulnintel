// Minimal ZIP reader (stored + deflate entries) using Node's zlib. Enough
// for public rule archives; no files are written to disk.

import zlib from "node:zlib";

/**
 * Calls onEntry(name, getText) for every file in the archive.
 * @param {Buffer} buf
 * @param {(name: string, read: () => string) => void} onEntry
 */
export function readZip(buf, onEntry) {
  const sig = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
  const eocd = buf.lastIndexOf(sig);
  if (eocd < 0) throw new Error("not a ZIP file");
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error("ZIP directory is damaged");
    const method = buf.readUInt16LE(off + 10);
    const csize = buf.readUInt32LE(off + 20);
    const nlen = buf.readUInt16LE(off + 28);
    const elen = buf.readUInt16LE(off + 30);
    const clen = buf.readUInt16LE(off + 32);
    const local = buf.readUInt32LE(off + 42);
    const name = buf.subarray(off + 46, off + 46 + nlen).toString("utf8");
    off += 46 + nlen + elen + clen;
    if (name.endsWith("/")) continue;
    const read = () => {
      const ln = buf.readUInt16LE(local + 26);
      const le = buf.readUInt16LE(local + 28);
      const start = local + 30 + ln + le;
      const data = buf.subarray(start, start + csize);
      if (method === 0) return data.toString("utf8");
      if (method === 8) return zlib.inflateRawSync(data, { maxOutputLength: 8 * 1048576 }).toString("utf8");
      throw new Error(`unsupported ZIP method ${method}`);
    };
    onEntry(name, read);
  }
}
