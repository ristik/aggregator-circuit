// The part of CBOR that certificates use, to make certificates and to change single fields.
// Numbers are BigInt, byte strings Buffer, a tag is { tag, value }, a map is a Map.

function head(major, n) {
  n = BigInt(n);
  const [info, size] = n < 24n ? [Number(n), 0] : n < 256n ? [24, 1] : n < 65536n ? [25, 2] : n < 1n << 32n ? [26, 4] : [27, 8];
  const digits = size ? Buffer.from(n.toString(16).padStart(2 * size, "0"), "hex") : Buffer.alloc(0);
  return Buffer.concat([Buffer.from([(major << 5) | info]), digits]);
}

export function encode(v) {
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === "bigint" || typeof v === "number") return head(0, v);
  if (typeof v === "string") return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), v]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(encode)]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flat().map(encode)]);
  return Buffer.concat([head(6, v.tag), encode(v.value)]);
}

export function decode(bytes) {
  let at = 0;
  const take = (n) => bytes.subarray(at, (at += Number(n)));
  const item = () => {
    const [first] = take(1);
    if (first === 0xf6) return null;
    const info = first & 31;
    const n = info < 24 ? BigInt(info) : BigInt("0x" + Buffer.from(take(1 << (info - 24))).toString("hex"));
    const items = (count) => Array.from({ length: Number(count) }, item);
    switch (first >> 5) {
      case 0: return n;
      case 2: return Buffer.from(take(n));
      case 3: return Buffer.from(take(n)).toString();
      case 4: return items(n);
      case 5: return new Map(Array.from({ length: Number(n) }, () => items(2)));
      case 6: return { tag: n, value: item() };
      default: throw new Error(`CBOR byte ${first}`);
    }
  };
  const value = item();
  if (at !== bytes.length) throw new Error("trailing CBOR");
  return value;
}
