import * as crypto from "node:crypto";

import { KEY_TYPE_IDENTIFIER } from "@smithy/signature-v4";

const BLOCK = 64;
const DIGEST = 32;
const INITIAL_MESSAGE_CAPACITY = 512;

/**
 * crypto.hash is absent before Node 20.12.
 */
const nativeHash: typeof crypto.hash | undefined = crypto.hash;

const oneShot: (data: crypto.BinaryLike) => Buffer =
  typeof nativeHash === "function"
    ? (data) => nativeHash("sha256", data, "buffer")
    : (data) => crypto.createHash("sha256").update(data).digest();

const oneShotHex: (data: crypto.BinaryLike) => string =
  typeof nativeHash === "function"
    ? (data) => nativeHash("sha256", data, "hex")
    : (data) => crypto.createHash("sha256").update(data).digest("hex");

/**
 * @internal
 */
export const hashHex = (data: string | Uint8Array): string => oneShotHex(data);

/**
 * CAUTION: the scratch buffers are shared by the calls on the instance, so sign() must stay synchronous.
 *
 * @internal
 */
export class DerivedKey {
  public readonly scope: string;
  private inner: Buffer;
  private readonly innerPad: Buffer;
  private readonly outer: Buffer;

  public constructor(
    public readonly accessKeyId: string,
    public readonly secretAccessKey: string,
    public readonly shortDate: string,
    public readonly region: string,
    public readonly service: string,
    key: Buffer
  ) {
    this.scope = `${shortDate}/${region}/${service}/${KEY_TYPE_IDENTIFIER}`;
    this.innerPad = Buffer.alloc(BLOCK);
    this.outer = Buffer.alloc(BLOCK + DIGEST);
    for (let i = 0; i < BLOCK; i++) {
      const k = i < key.length ? key[i] : 0;
      this.innerPad[i] = k ^ 0x36;
      this.outer[i] = k ^ 0x5c;
    }
    this.inner = Buffer.alloc(BLOCK + INITIAL_MESSAGE_CAPACITY);
    this.innerPad.copy(this.inner);
  }

  public sign(message: string): string {
    const size = Buffer.byteLength(message, "utf8");
    if (this.inner.length < BLOCK + size) {
      this.inner = Buffer.alloc(BLOCK + size * 2);
      this.innerPad.copy(this.inner);
    }
    const length = this.inner.write(message, BLOCK, "utf8");
    oneShot(this.inner.subarray(0, BLOCK + length)).copy(this.outer, BLOCK);
    return oneShotHex(this.outer);
  }
}

/**
 * @internal
 */
export const deriveKey = (
  accessKeyId: string,
  secretAccessKey: string,
  shortDate: string,
  region: string,
  service: string
): DerivedKey => {
  let key = crypto.createHmac("sha256", `AWS4${secretAccessKey}`).update(shortDate).digest();
  for (const part of [region, service, KEY_TYPE_IDENTIFIER]) {
    key = crypto.createHmac("sha256", key).update(part).digest();
  }
  return new DerivedKey(accessKeyId, secretAccessKey, shortDate, region, service, key);
};
