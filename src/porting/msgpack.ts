/**
 * A MessagePack reader, for vendor exports that wrap their records in it.
 * Read-only and small: the types an export holds, no extension types.
 *
 *   bytes ──decodeMsgpack──> null | boolean | number | bigint | string
 *                            | Uint8Array | unknown[] | Record<string, unknown>
 *
 * Map keys become strings, since the records read here are keyed by name.
 */

const POSITIVE_FIXINT_MAX = 0x7f;
const NEGATIVE_FIXINT_MIN = 0xe0;
const FIXMAP = 0x80;
const FIXARRAY = 0x90;
const FIXSTR = 0xa0;
const FIXSTR_END = 0xbf;
const FIX_LENGTH_4 = 0x0f;
const FIX_LENGTH_5 = 0x1f;
// A file can claim any nesting; a real record is a few levels deep.
const MAX_DEPTH = 32;

enum Format {
  Nil = 0xc0,
  False = 0xc2,
  True = 0xc3,
  Bin8 = 0xc4,
  Bin16 = 0xc5,
  Bin32 = 0xc6,
  Float32 = 0xca,
  Float64 = 0xcb,
  Uint8 = 0xcc,
  Uint16 = 0xcd,
  Uint32 = 0xce,
  Uint64 = 0xcf,
  Int8 = 0xd0,
  Int16 = 0xd1,
  Int32 = 0xd2,
  Int64 = 0xd3,
  Str8 = 0xd9,
  Str16 = 0xda,
  Str32 = 0xdb,
  Array16 = 0xdc,
  Array32 = 0xdd,
  Map16 = 0xde,
  Map32 = 0xdf,
}

class Reader {
  private offset = 0;
  private view: DataView;

  constructor(private bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get done(): boolean {
    return this.offset === this.bytes.length;
  }

  // Reserve `length` bytes and return where they start.
  private take(length: number): number {
    const start = this.offset;
    if (start + length > this.bytes.length) {
      throw new RangeError('MessagePack data ends early');
    }
    this.offset += length;
    return start;
  }

  private uint(width: 1 | 2 | 4): number {
    const at = this.take(width);
    if (width === 1) {
      return this.view.getUint8(at);
    }
    return width === 2 ? this.view.getUint16(at) : this.view.getUint32(at);
  }

  private binary(length: number): Uint8Array {
    const start = this.take(length);
    return this.bytes.slice(start, start + length);
  }

  private text(length: number): string {
    return new TextDecoder('utf-8', { fatal: true }).decode(this.binary(length));
  }

  private list(length: number, depth: number): unknown[] {
    const items: unknown[] = [];
    for (let i = 0; i < length; i++) {
      items.push(this.value(depth));
    }
    return items;
  }

  private map(length: number, depth: number): Record<string, unknown> {
    // No prototype: a key such as "__proto__" stays an ordinary entry.
    const entries: Record<string, unknown> = Object.create(null);
    for (let i = 0; i < length; i++) {
      const key = String(this.value(depth));
      entries[key] = this.value(depth);
    }
    return entries;
  }

  value(depth = 0): unknown {
    if (depth > MAX_DEPTH) {
      throw new RangeError('MessagePack data is nested too deeply');
    }
    const next = depth + 1;
    const format = this.uint(1);

    if (format <= POSITIVE_FIXINT_MAX) {
      return format;
    }
    if (format >= NEGATIVE_FIXINT_MIN) {
      return format - 0x100;
    }
    if (format >= FIXSTR && format <= FIXSTR_END) {
      return this.text(format & FIX_LENGTH_5);
    }
    if (format >= FIXARRAY && format < FIXSTR) {
      return this.list(format & FIX_LENGTH_4, next);
    }
    if (format >= FIXMAP && format < FIXARRAY) {
      return this.map(format & FIX_LENGTH_4, next);
    }

    switch (format) {
      case Format.Nil:
        return null;
      case Format.False:
        return false;
      case Format.True:
        return true;
      case Format.Bin8:
        return this.binary(this.uint(1));
      case Format.Bin16:
        return this.binary(this.uint(2));
      case Format.Bin32:
        return this.binary(this.uint(4));
      case Format.Float32:
        return this.view.getFloat32(this.take(4));
      case Format.Float64:
        return this.view.getFloat64(this.take(8));
      case Format.Uint8:
        return this.uint(1);
      case Format.Uint16:
        return this.uint(2);
      case Format.Uint32:
        return this.uint(4);
      case Format.Uint64:
        return this.view.getBigUint64(this.take(8));
      case Format.Int8:
        return this.view.getInt8(this.take(1));
      case Format.Int16:
        return this.view.getInt16(this.take(2));
      case Format.Int32:
        return this.view.getInt32(this.take(4));
      case Format.Int64:
        return this.view.getBigInt64(this.take(8));
      case Format.Str8:
        return this.text(this.uint(1));
      case Format.Str16:
        return this.text(this.uint(2));
      case Format.Str32:
        return this.text(this.uint(4));
      case Format.Array16:
        return this.list(this.uint(2), next);
      case Format.Array32:
        return this.list(this.uint(4), next);
      case Format.Map16:
        return this.map(this.uint(2), next);
      case Format.Map32:
        return this.map(this.uint(4), next);
      default:
        throw new RangeError(`Unsupported MessagePack type 0x${format.toString(16)}`);
    }
  }
}

/** The one value `bytes` encodes. Throws on truncated, trailing or unsupported data. */
export function decodeMsgpack(bytes: Uint8Array): unknown {
  const reader = new Reader(bytes);
  const value = reader.value();
  if (!reader.done) {
    throw new RangeError('MessagePack data has trailing bytes');
  }
  return value;
}
