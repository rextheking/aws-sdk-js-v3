import { getValueFromTextNode } from "@smithy/core/client";
import { determineTimestampFormat, FromStringShapeDeserializer } from "@smithy/core/protocols";
import { NormalizedSchema } from "@smithy/core/schema";
import { fromUtf8, writeKey } from "@smithy/core/serde";
import type { Schema, SerdeFunctions, TimestampDateTimeSchema } from "@smithy/types";

import type { XmlSettings } from "./XmlCodec";
import { XmlShapeDeserializer } from "./XmlShapeDeserializer";

/**
 * Deserializes XML bytes into the output object in one pass, using the schema.
 *
 * @public
 */
export class XmlShapeDeserializer2 extends XmlShapeDeserializer {
  private readonly planner: Planner;

  public constructor(settings: XmlSettings) {
    super(settings);
    this.planner = new Planner(settings);
  }

  public override setSerdeContext(serdeContext: SerdeFunctions): void {
    super.setSerdeContext(serdeContext);
    this.planner.setSerdeContext(serdeContext);
  }

  /**
   * @param key - used by AwsQuery to step one additional depth into the object before reading it.
   */
  public override read(schema: Schema, data: Uint8Array | string, key?: string): any {
    const ns = NormalizedSchema.of(schema);
    const root = this.planner.root(ns);
    const bytes = typeof data === "string" ? fromUtf8(data) : data;

    if (root === EVENT_PAYLOAD) {
      const output = {} as any;
      const memberSchemas = ns.getMemberSchemas();
      const memberName = Object.keys(memberSchemas)[0];
      const eventMemberSchema = memberSchemas[memberName];
      if (eventMemberSchema.isBlobSchema()) {
        output[memberName] = data;
      } else {
        output[memberName] = this.read(eventMemberSchema, data);
      }
      return output;
    }

    if (bytes.byteLength === 0) {
      return this.readSchema(schema, key ? undefined : {});
    }
    const reader = new Reader(bytes, this.planner);
    try {
      if (root !== null && !key) {
        return reader.readDocumentRoot(root);
      }
      const tree = reader.readDocumentRoot(null);
      return this.readSchema(schema, key ? tree[key] : tree);
    } catch (e: any) {
      if (e && typeof e === "object" && !("$responseBodyText" in e)) {
        Object.defineProperty(e, "$responseBodyText", {
          get: () => reader.text(0, bytes.byteLength),
        });
      }
      throw e;
    }
  }
}

const EVENT_PAYLOAD = Symbol("eventPayload");

const LT = 0x3c;
const LF = 0x0a;
const HASH = 0x23;
const SEMICOLON = 0x3b;
const GT = 0x3e;
const SLASH = 0x2f;
const BANG = 0x21;
const QUESTION = 0x3f;
const AMP = 0x26;
const CR = 0x0d;
const EQUALS = 0x3d;
const DASH = 0x2d;
const ZERO = 0x30;
const NINE = 0x39;
const DOT = 0x2e;
const COLON = 0x3a;
const T_UPPER = 0x54;
const Z_UPPER = 0x5a;

const enum Kind {
  STRING,
  NUMBER,
  BOOLEAN,
  DATETIME,
  OTHER,
  STRUCT,
  LIST,
  MAP,
  DOCUMENT,
  UNIT,
}

interface ValuePlan {
  kind: Kind;
  ns: NormalizedSchema;
  item?: ValuePlan;
  itemName?: Uint8Array;
  keyName?: Uint8Array;
  valueName?: Uint8Array;
  /**
   * Resolved on first use, since structure schemas can be recursive.
   */
  struct?: StructPlan;
}

interface MemberPlan extends ValuePlan {
  memberName: string;
  xmlName: Uint8Array;
  flat: boolean;
}

interface AttributePlan {
  memberName: string;
  xmlName: Uint8Array;
  value: ValuePlan;
}

interface StructPlan {
  members: MemberPlan[];
  attributes: AttributePlan[];
  union: boolean;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const encodeName = (name: string): Uint8Array => textEncoder.encode(name);

class Planner {
  private readonly rootPlans = new WeakMap<object, ValuePlan | typeof EVENT_PAYLOAD | null>();
  private readonly structPlans = new WeakMap<object, StructPlan>();
  private readonly fromString: FromStringShapeDeserializer;

  public constructor(private readonly settings: XmlSettings) {
    this.fromString = new FromStringShapeDeserializer(settings);
  }

  public setSerdeContext(serdeContext: SerdeFunctions): void {
    this.fromString.setSerdeContext(serdeContext);
  }

  public root(ns: NormalizedSchema): ValuePlan | typeof EVENT_PAYLOAD | null {
    let root = this.rootPlans.get(ns);
    if (root === undefined) {
      root = this.planRoot(ns);
      this.rootPlans.set(ns, root);
    }
    return root;
  }

  public getStructPlan(ns: NormalizedSchema): StructPlan {
    const key = ns.getSchema() as object;
    let plan = this.structPlans.get(key);
    if (!plan) {
      plan = this.compileStruct(ns);
      this.structPlans.set(key, plan);
    }
    return plan;
  }

  public convert(plan: ValuePlan, text: string): any {
    switch (plan.kind) {
      case Kind.STRING:
        return text;
      case Kind.NUMBER:
        return Number(text);
      case Kind.BOOLEAN:
        return text.toLowerCase() === "true";
      default:
        return this.fromString.read(plan.ns, text);
    }
  }

  private planRoot(ns: NormalizedSchema): ValuePlan | typeof EVENT_PAYLOAD | null {
    if (ns.isUnitSchema()) {
      return null;
    }
    if (
      ns.isStructSchema() &&
      ns.isMemberSchema() &&
      Object.values(ns.getMemberSchemas()).some((memberNs) => !!memberNs.getMemberTraits().eventPayload)
    ) {
      return EVENT_PAYLOAD;
    }
    if (ns.isStructSchema()) {
      return this.compileValue(ns);
    }
    if ((ns.isListSchema() || ns.isMapSchema()) && !ns.getMergedTraits().xmlFlattened) {
      return this.compileValue(ns);
    }
    return null;
  }

  private compileStruct(ns: NormalizedSchema): StructPlan {
    const members: MemberPlan[] = [];
    const attributes: AttributePlan[] = [];
    for (const [memberName, memberNs] of ns.structIterator()) {
      const traits = memberNs.getMergedTraits();
      const xmlName = !traits.httpPayload
        ? (memberNs.getMemberTraits().xmlName ?? memberName)
        : (traits.xmlName ?? memberNs.getName()!);
      const value = this.compileValue(memberNs);
      if (traits.xmlAttribute) {
        attributes.push({ memberName, xmlName: encodeName(xmlName), value });
      } else if (value.kind !== Kind.UNIT) {
        members.push(
          Object.assign(value, {
            memberName,
            xmlName: encodeName(xmlName),
            flat: !!traits.xmlFlattened && (value.kind === Kind.LIST || value.kind === Kind.MAP),
          })
        );
      }
    }
    return { members, attributes, union: ns.isUnionSchema() };
  }

  private compileValue(ns: NormalizedSchema): ValuePlan {
    if (ns.isUnitSchema()) {
      return { kind: Kind.UNIT, ns };
    }
    if (ns.isListSchema()) {
      const valueNs = ns.getValueSchema();
      return {
        kind: Kind.LIST,
        ns,
        item: this.compileValue(valueNs),
        itemName: encodeName(valueNs.getMergedTraits().xmlName ?? "member"),
      };
    }
    if (ns.isMapSchema()) {
      const keyNs = ns.getKeySchema();
      const valueNs = ns.getValueSchema();
      return {
        kind: Kind.MAP,
        ns,
        item: this.compileValue(valueNs),
        keyName: encodeName(keyNs.getMergedTraits().xmlName ?? "key"),
        valueName: encodeName(valueNs.getMergedTraits().xmlName ?? "value"),
      };
    }
    if (ns.isStructSchema()) {
      return { kind: Kind.STRUCT, ns };
    }
    if (ns.isDocumentSchema()) {
      return { kind: Kind.DOCUMENT, ns };
    }
    if (ns.isTimestampSchema()) {
      return {
        kind:
          determineTimestampFormat(ns, this.settings) === (5 satisfies TimestampDateTimeSchema)
            ? Kind.DATETIME
            : Kind.OTHER,
        ns,
      };
    }
    if (ns.isStringSchema() && !ns.getMergedTraits().mediaType) {
      return { kind: Kind.STRING, ns };
    }
    if (ns.isBooleanSchema()) {
      return { kind: Kind.BOOLEAN, ns };
    }
    if (ns.isNumericSchema()) {
      return { kind: Kind.NUMBER, ns };
    }
    return { kind: Kind.OTHER, ns };
  }
}

const hasBufferSlice = typeof Buffer === "function" && typeof Buffer.prototype.utf8Slice === "function";

/**
 * CAUTION: an instance reads one document.
 */
class Reader {
  private readonly b: Uint8Array & { utf8Slice?: (start: number, end: number) => string };
  private readonly z: number;
  private i = 0;
  private textStart = 0;
  private escaped = false;
  private treeAttributes: Record<string, string> | undefined;
  private entityEnd = 0;

  public constructor(
    bytes: Uint8Array,
    private readonly de: Planner
  ) {
    this.b =
      hasBufferSlice && !Buffer.isBuffer(bytes) ? Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength) : bytes;
    this.z = bytes.byteLength;
  }

  public text(start: number, end: number): string {
    return this.b.utf8Slice ? this.b.utf8Slice(start, end) : textDecoder.decode(this.b.subarray(start, end));
  }

  public readDocumentRoot(plan: ValuePlan | null): any {
    const { b, z } = this;
    if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
      this.i = 3;
    }
    while (this.i < z) {
      this.skipWhitespace();
      if (this.i >= z) {
        break;
      }
      if (b[this.i] !== LT) {
        throw new Error("@aws-sdk XML parse error: unexpected content.");
      }
      const c1 = b[this.i + 1];
      if (c1 === QUESTION) {
        this.skipPast("?>");
      } else if (c1 === BANG) {
        if (this.startsWith("<!--")) {
          this.skipPast("-->");
        } else if (this.startsWithIgnoreCase("<!DOCTYPE")) {
          this.skipDoctype();
        } else {
          throw new Error("@aws-sdk XML parse error: unexpected content.");
        }
      } else {
        const n0 = this.i + 1;
        const n1 = this.readName();
        return plan === null ? this.treeRoot(n0, n1) : this.readValue(plan, n0, n1);
      }
    }
    throw new Error("@aws-sdk XML parse error: no root element.");
  }

  private readValue(plan: ValuePlan, n0: number, n1: number): any {
    switch (plan.kind) {
      case Kind.STRING:
      case Kind.NUMBER:
      case Kind.BOOLEAN:
      case Kind.DATETIME:
      case Kind.OTHER:
        return this.readScalar(plan, n0, n1);
      case Kind.STRUCT:
        return this.readStruct(plan, n0, n1);
      case Kind.LIST:
        return this.readList(plan, n0, n1);
      case Kind.MAP: {
        const map = {} as any;
        this.readMapEntries(plan, map, n0, n1);
        return map;
      }
      default:
        return this.readGeneric(n0, n1);
    }
  }

  private readStruct(plan: ValuePlan, n0: number, n1: number): any {
    const sp = (plan.struct ??= this.de.getStructPlan(plan.ns));
    const { members, attributes, union } = sp;
    const out = {} as any;
    if (this.readAttributes(attributes.length ? attributes : undefined, out)) {
      return out;
    }
    const b = this.b;
    const z = this.z;
    const memberCount = members.length;
    let expect = 0;
    let unknownName: string | undefined;
    let unknownValue: any;
    let unknownCount = 0;

    for (;;) {
      let i = this.i;
      while (i < z && b[i] !== LT) {
        ++i;
      }
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const c1 = b[i + 1];
      if (c1 === SLASH) {
        this.i = i;
        this.closeTag(n0, n1);
        break;
      }
      if (c1 === BANG || c1 === QUESTION) {
        this.i = i;
        this.skipMarkup();
        continue;
      }
      this.i = i;
      const c0 = this.i + 1;
      const c1e = this.readName();
      const len = c1e - c0;

      let found: MemberPlan | undefined;
      for (let t = 0; t < memberCount; ++t) {
        let j = expect + t;
        if (j >= memberCount) {
          j -= memberCount;
        }
        const candidate = members[j];
        const name = candidate.xmlName;
        if (name.length === len) {
          let k = 0;
          while (k < len && name[k] === b[c0 + k]) {
            ++k;
          }
          if (k === len) {
            found = candidate;
            expect = j + 1;
            break;
          }
        }
      }

      if (found === undefined) {
        if (union) {
          unknownName = this.text(c0, c1e);
          unknownCount++;
          unknownValue = this.readGeneric(c0, c1e);
        } else {
          this.skipElement();
        }
        continue;
      }

      const name = found.memberName;
      if (found.flat) {
        if (found.kind === Kind.LIST) {
          const list = (out[name] ??= []);
          list.push(this.readValue(found.item!, c0, c1e));
        } else {
          this.readMapEntry(found, (out[name] ??= {}), c0, c1e);
        }
      } else {
        out[name] = this.readValue(found, c0, c1e);
      }
    }

    if (union && unknownCount === 1) {
      if (Object.keys(out).length === 0) {
        out.$unknown = [unknownName, unknownValue];
      }
    }
    return out;
  }

  private readList(plan: ValuePlan, n0: number, n1: number): any[] {
    const list: any[] = [];
    if (this.readAttributes(undefined, undefined)) {
      return list;
    }
    const { b, z } = this;
    const item = plan.item!;
    const itemName = plan.itemName!;
    const nameLength = itemName.length;
    for (;;) {
      let i = this.i;
      while (i < z && b[i] !== LT) {
        ++i;
      }
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const c1 = b[i + 1];
      this.i = i;
      if (c1 === SLASH) {
        this.closeTag(n0, n1);
        return list;
      }
      if (c1 === BANG || c1 === QUESTION) {
        this.skipMarkup();
        continue;
      }
      const c0 = this.i + 1;
      const c1e = this.readName();
      if (c1e - c0 === nameLength && this.nameEquals(itemName, c0)) {
        list.push(this.readValue(item, c0, c1e));
      } else {
        this.skipElement();
      }
    }
  }

  private readMapEntries(plan: ValuePlan, map: any, n0: number, n1: number): void {
    if (this.readAttributes(undefined, undefined)) {
      return;
    }
    const { b, z } = this;
    for (;;) {
      let i = this.i;
      while (i < z && b[i] !== LT) {
        ++i;
      }
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const c1 = b[i + 1];
      this.i = i;
      if (c1 === SLASH) {
        this.closeTag(n0, n1);
        return;
      }
      if (c1 === BANG || c1 === QUESTION) {
        this.skipMarkup();
        continue;
      }
      const c0 = this.i + 1;
      const c1e = this.readName();
      if (c1e - c0 === 5 && this.nameEquals(ENTRY, c0)) {
        this.readMapEntry(plan, map, c0, c1e);
      } else {
        this.skipElement();
      }
    }
  }

  private readMapEntry(plan: ValuePlan, map: any, n0: number, n1: number): void {
    if (this.readAttributes(undefined, undefined)) {
      return;
    }
    const { b, z } = this;
    const keyName = plan.keyName!;
    const valueName = plan.valueName!;
    let key: string | undefined;
    let value: any;
    for (;;) {
      let i = this.i;
      while (i < z && b[i] !== LT) {
        ++i;
      }
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const c1 = b[i + 1];
      this.i = i;
      if (c1 === SLASH) {
        this.closeTag(n0, n1);
        break;
      }
      if (c1 === BANG || c1 === QUESTION) {
        this.skipMarkup();
        continue;
      }
      const c0 = this.i + 1;
      const c1e = this.readName();
      const len = c1e - c0;
      if (len === keyName.length && this.nameEquals(keyName, c0)) {
        key = this.readText(c0, c1e);
      } else if (len === valueName.length && this.nameEquals(valueName, c0)) {
        value = this.readValue(plan.item!, c0, c1e);
      } else {
        this.skipElement();
      }
    }
    if (key !== undefined) {
      if (key === "__proto__") {
        writeKey(map);
      }
      map[key] = value;
    }
  }

  private readScalar(plan: ValuePlan, n0: number, n1: number): any {
    if (this.readAttributes(undefined, undefined)) {
      return this.de.convert(plan, "");
    }
    const e = this.plainText(n0, n1);
    if (e === -1) {
      return this.de.convert(plan, this.slowText(n0, n1));
    }
    const { b } = this;
    const s = this.textStart;
    if (this.escaped) {
      return this.de.convert(plan, this.trimWhitespaceOnly(this.decodeRange(s, e)));
    }
    if (e > s && (b[s] <= 0x20 || b[s] >= 0x80)) {
      return this.de.convert(plan, this.trimWhitespaceOnly(this.text(s, e)));
    }
    switch (plan.kind) {
      case Kind.STRING:
        return e === s ? "" : this.text(s, e);
      case Kind.NUMBER: {
        const len = e - s;
        if (len > 0 && len <= 15) {
          let n = 0;
          let k = s;
          const negative = b[k] === DASH;
          if (negative) {
            ++k;
          }
          if (k < e) {
            for (; k < e; ++k) {
              const d = b[k] - ZERO;
              if (d < 0 || d > 9) {
                return Number(this.text(s, e));
              }
              n = n * 10 + d;
            }
            return negative ? -n : n;
          }
        }
        return Number(this.text(s, e));
      }
      case Kind.BOOLEAN: {
        const len = e - s;
        if (len === 4 && b[s] === 0x74 && b[s + 1] === 0x72 && b[s + 2] === 0x75 && b[s + 3] === 0x65) {
          return true;
        }
        if (
          len === 5 &&
          b[s] === 0x66 &&
          b[s + 1] === 0x61 &&
          b[s + 2] === 0x6c &&
          b[s + 3] === 0x73 &&
          b[s + 4] === 0x65
        ) {
          return false;
        }
        return this.text(s, e).toLowerCase() === "true";
      }
      case Kind.DATETIME: {
        const date = this.fastDateTime(s, e);
        return date ?? this.de.convert(plan, this.text(s, e));
      }
      default:
        return this.de.convert(plan, this.text(s, e));
    }
  }

  /**
   * @returns undefined for forms that the general parser must handle and validate.
   */
  private fastDateTime(s: number, e: number): Date | undefined {
    const b = this.b;
    const len = e - s;
    if (len < 20 || b[s + 4] !== DASH || b[s + 7] !== DASH || b[s + 13] !== COLON || b[s + 16] !== COLON) {
      return undefined;
    }
    const sep = b[s + 10];
    if (sep !== T_UPPER && sep !== (T_UPPER | 0x20)) {
      return undefined;
    }
    const last = b[e - 1];
    if (last !== Z_UPPER && last !== (Z_UPPER | 0x20)) {
      return undefined;
    }
    const year = this.digits4(s);
    const month = this.digits2(s + 5);
    const day = this.digits2(s + 8);
    const hour = this.digits2(s + 11);
    const minute = this.digits2(s + 14);
    const second = this.digits2(s + 17);
    if (
      !(month >= 1 && month <= 12 && day >= 1 && day <= 28 && hour <= 23 && minute <= 59 && second <= 59 && year >= 100)
    ) {
      return undefined;
    }
    let ms = 0;
    if (len > 20) {
      if (b[s + 19] !== DOT || len < 22) {
        return undefined;
      }
      const digits = len - 21;
      if (digits > 15) {
        return undefined;
      }
      let fraction = 0;
      let scale = 1;
      for (let k = s + 20; k < e - 1; ++k) {
        const v = b[k] - ZERO;
        if (v < 0 || v > 9) {
          return undefined;
        }
        fraction = fraction * 10 + v;
        scale *= 10;
      }
      ms = (fraction / scale) * 1000;
    } else if (len !== 20) {
      return undefined;
    }
    const y = month <= 2 ? year - 1 : year;
    const era = (y / 400) | 0;
    const yoe = y - era * 400;
    const doy = ((153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1) | 0;
    const doe = yoe * 365 + ((yoe / 4) | 0) - ((yoe / 100) | 0) + doy;
    const days = era * 146097 + doe - 719468;
    return new Date(days * 86400000 + hour * 3600000 + minute * 60000 + second * 1000 + Math.trunc(ms));
  }

  private digits2(at: number): number {
    const b = this.b;
    const hi = b[at] - ZERO;
    const lo = b[at + 1] - ZERO;
    return hi >= 0 && hi <= 9 && lo >= 0 && lo <= 9 ? hi * 10 + lo : NaN;
  }

  private digits4(at: number): number {
    return this.digits2(at) * 100 + this.digits2(at + 2);
  }

  private readText(n0: number, n1: number): string {
    if (this.readAttributes(undefined, undefined)) {
      return "";
    }
    const e = this.plainText(n0, n1);
    if (e === -1) {
      return this.slowText(n0, n1);
    }
    const s = this.textStart;
    if (e === s) {
      return "";
    }
    const text = this.escaped ? this.decodeRange(s, e) : this.text(s, e);
    const first = this.b[s];
    return this.escaped || first <= 0x20 || first >= 0x80 ? this.trimWhitespaceOnly(text) : text;
  }

  /**
   * CAUTION: sets `escaped` when the text contains entities or carriage returns.
   *
   * @returns -1, with the cursor unchanged, when the text has CDATA, comments or child elements.
   */
  private plainText(n0: number, n1: number): number {
    const { b, z } = this;
    let i = this.i;
    let escaped = false;
    while (i < z) {
      const c = b[i];
      if (c === LT) {
        break;
      }
      if (c === AMP || c === CR) {
        escaped = true;
      }
      ++i;
    }
    if (i + 1 >= z || b[i + 1] !== SLASH) {
      return -1;
    }
    this.escaped = escaped;
    const start = this.i;
    this.i = i;
    this.closeTag(n0, n1);
    this.textStart = start;
    return i;
  }

  private slowText(n0: number, n1: number): string {
    const { b, z } = this;
    let text = "";
    for (;;) {
      let i = this.i;
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      if (b[i] === LT) {
        const c1 = b[i + 1];
        if (c1 === SLASH) {
          this.closeTag(n0, n1);
          break;
        }
        if (this.startsWith("<![CDATA[")) {
          this.i += 9;
          const end = this.indexOf("]]>", this.i);
          text += this.normalizeNewlines(this.text(this.i, end));
          this.i = end + 3;
        } else if (c1 === BANG || c1 === QUESTION) {
          this.skipMarkup();
        } else {
          this.readName();
          this.skipElement();
        }
      } else {
        const s = i;
        while (i < z && b[i] !== LT) {
          ++i;
        }
        this.i = i;
        text += this.decodeRange(s, i);
      }
    }
    return this.trimWhitespaceOnly(text);
  }

  private trimWhitespaceOnly(text: string): string {
    return text.trim() === "" && text.includes("\n") ? "" : text;
  }

  private skipElement(): void {
    if (this.skipTagEnd()) {
      return;
    }
    const { b, z } = this;
    let depth = 1;
    let i = this.i;
    while (depth > 0) {
      i = b.indexOf(LT, i);
      if (i === -1 || i + 1 >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const c1 = b[i + 1];
      this.i = i;
      if (c1 === SLASH) {
        const gt = b.indexOf(GT, i);
        if (gt === -1) {
          throw new Error("@aws-sdk XML parse error: unexpected end of input.");
        }
        i = gt + 1;
        --depth;
      } else if (c1 === BANG) {
        if (this.startsWith("<![CDATA[")) {
          this.skipPast("]]>");
        } else if (this.startsWith("<!--")) {
          this.skipPast("-->");
        } else {
          this.skipPast(">");
        }
        i = this.i;
      } else if (c1 === QUESTION) {
        this.skipPast("?>");
        i = this.i;
      } else {
        this.i = i + 1;
        while (this.i < z && b[this.i] > 0x20 && b[this.i] !== GT && b[this.i] !== SLASH) {
          ++this.i;
        }
        if (!this.skipTagEnd()) {
          ++depth;
        }
        i = this.i;
      }
    }
    this.i = i;
  }

  private readGeneric(n0: number, n1: number): any {
    const tag = this.text(n0, n1);
    return getValueFromTextNode({ [tag]: this.treeElement(n0, n1) })[tag];
  }

  private treeRoot(n0: number, n1: number): any {
    const tag = this.text(n0, n1);
    const value = this.treeElement(n0, n1);
    if (value && typeof value === "object" && value["#text"]) {
      value[tag] = value["#text"];
      delete value["#text"];
    }
    return getValueFromTextNode(value);
  }

  private treeElement(n0: number, n1: number): any {
    const selfClosing = this.readAttributes(undefined, undefined, true);
    const attrs = this.treeAttributes;
    this.treeAttributes = undefined;
    if (selfClosing) {
      return attrs ?? "";
    }
    const { b, z } = this;
    const parts: string[] = [];
    let children: Array<[string, any]> | undefined;
    for (;;) {
      let i = this.i;
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      if (b[i] !== LT) {
        const start = i;
        while (i < z && b[i] !== LT) {
          ++i;
        }
        this.i = i;
        parts.push(this.decodeRange(start, i));
        continue;
      }
      const c1 = b[i + 1];
      if (c1 === SLASH) {
        this.closeTag(n0, n1);
        break;
      }
      if (this.startsWith("<![CDATA[")) {
        this.i += 9;
        const end = this.indexOf("]]>", this.i);
        parts.push(this.normalizeNewlines(this.text(this.i, end)));
        this.i = end + 3;
      } else if (c1 === BANG || c1 === QUESTION) {
        this.skipMarkup();
      } else {
        const c0 = i + 1;
        const c1e = this.readName();
        const value = this.treeElement(c0, c1e);
        (children ??= []).push([this.text(c0, c1e), value]);
      }
    }

    if (!attrs && parts.length === 0 && !children) {
      return "";
    }
    if (!attrs && !children) {
      const text = parts.length === 1 ? parts[0] : parts.join("");
      return text.trim() === "" && text.includes("\n") ? "" : text;
    }
    const obj: any = {};
    for (const text of parts) {
      if (text.trim() === "" && text.includes("\n")) {
        continue;
      }
      obj["#text"] = "#text" in obj ? obj["#text"] + text : text;
    }
    if (children) {
      for (const [tag, value] of children) {
        if (tag === "__proto__") {
          writeKey(obj);
        }
        if (tag in obj) {
          if (Array.isArray(obj[tag])) {
            obj[tag].push(value);
          } else {
            obj[tag] = [obj[tag], value];
          }
        } else {
          obj[tag] = value;
        }
      }
    }
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "__proto__") {
          writeKey(obj);
        }
        obj[k] = v;
      }
    }
    return obj;
  }

  /**
   * @returns whether the element is self-closing.
   */
  private readAttributes(attributes: AttributePlan[] | undefined, out: any, collect = false): boolean {
    const { b, z } = this;
    if (b[this.i] === GT) {
      ++this.i;
      return false;
    }
    for (;;) {
      let i = this.i;
      while (i < z && b[i] <= 0x20) {
        ++i;
      }
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const c = b[i];
      if (c === GT) {
        this.i = i + 1;
        return false;
      }
      if (c === SLASH) {
        if (b[i + 1] !== GT) {
          throw new Error("@aws-sdk XML parse error: expected > at the end of self-closing tag.");
        }
        this.i = i + 2;
        return true;
      }
      const nameStart = i;
      while (i < z && b[i] > 0x20 && b[i] !== EQUALS && b[i] !== GT && b[i] !== SLASH && b[i] !== QUESTION) {
        ++i;
      }
      const nameEnd = i;
      while (i < z && b[i] <= 0x20) {
        ++i;
      }
      if (b[i] !== EQUALS) {
        throw new Error("@aws-sdk XML parse error: expected > at the end of opening tag.");
      }
      ++i;
      while (i < z && b[i] <= 0x20) {
        ++i;
      }
      const quote = b[i];
      const valueStart = ++i;
      while (i < z && b[i] !== quote) {
        ++i;
      }
      if (i >= z) {
        throw new Error("@aws-sdk XML parse error: unexpected end of input.");
      }
      const valueEnd = i;
      this.i = i + 1;
      if (collect) {
        const name = this.text(nameStart, nameEnd);
        const all = (this.treeAttributes ??= {});
        if (name === "__proto__") {
          writeKey(all);
        }
        all[name] = this.decodeRange(valueStart, valueEnd);
      } else if (attributes !== undefined) {
        const len = nameEnd - nameStart;
        for (const attribute of attributes) {
          if (attribute.xmlName.length === len && this.nameEquals(attribute.xmlName, nameStart)) {
            const text = this.decodeRange(valueStart, valueEnd);
            out[attribute.memberName] = this.de.convert(attribute.value, text);
            break;
          }
        }
      }
    }
  }

  /**
   * @returns whether the element is self-closing.
   */
  private skipTagEnd(): boolean {
    const { b, z } = this;
    let i = this.i;
    while (i < z) {
      const c = b[i];
      if (c === GT) {
        this.i = i + 1;
        return b[i - 1] === SLASH;
      }
      if (c === 0x22 || c === 0x27) {
        i = b.indexOf(c, i + 1);
        if (i === -1) {
          break;
        }
      }
      ++i;
    }
    throw new Error("@aws-sdk XML parse error: unexpected end of input.");
  }

  private readName(): number {
    const { b, z } = this;
    let i = this.i + 1;
    while (i < z) {
      const c = b[i];
      if (c <= 0x20 || c === GT || c === SLASH) {
        break;
      }
      ++i;
    }
    this.i = i;
    return i;
  }

  private closeTag(n0: number, n1: number): void {
    const { b, z } = this;
    let i = this.i + 2;
    const len = n1 - n0;
    if (i + len < z) {
      let k = 0;
      while (k < len && b[i + k] === b[n0 + k]) {
        ++k;
      }
      if (k === len) {
        i += len;
        while (i < z && b[i] <= 0x20) {
          ++i;
        }
        if (b[i] === GT) {
          this.i = i + 1;
          return;
        }
      }
    }
    const gt = b.indexOf(GT, i);
    if (gt === -1) {
      throw new Error("@aws-sdk XML parse error: unexpected end of input.");
    }
    throw new Error(
      `@aws-sdk XML parse error: mismatched tags <${this.text(n0, n1)}> and </${this.text(i, gt).trim()}>.`
    );
  }

  private skipMarkup(): void {
    if (this.b[this.i + 1] === QUESTION) {
      this.skipPast("?>");
    } else if (this.startsWith("<!--")) {
      this.skipPast("-->");
    } else if (this.startsWith("<![CDATA[")) {
      this.skipPast("]]>");
    } else {
      this.skipPast(">");
    }
  }

  private skipDoctype(): void {
    const { b, z } = this;
    let i = this.i + 9;
    let depth = 0;
    while (i < z) {
      const c = b[i];
      if (c === 0x5b) {
        ++depth;
      } else if (c === 0x5d) {
        --depth;
      } else if (c === GT && depth === 0) {
        this.i = i + 1;
        return;
      }
      ++i;
    }
    throw new Error("@aws-sdk XML parse error: unclosed DOCTYPE.");
  }

  private skipWhitespace(): void {
    const { b, z } = this;
    let i = this.i;
    while (i < z && b[i] <= 0x20) {
      ++i;
    }
    this.i = i;
  }

  private skipPast(stop: string): void {
    this.i = this.indexOf(stop, this.i) + stop.length;
  }

  private indexOf(stop: string, from: number): number {
    const { b, z } = this;
    const first = stop.charCodeAt(0);
    let i = from;
    for (;;) {
      i = b.indexOf(first, i);
      if (i === -1) {
        throw new Error(`@aws-sdk XML parse error: expected "${stop}" not found.`);
      }
      let k = 1;
      while (k < stop.length && i + k < z && b[i + k] === stop.charCodeAt(k)) {
        ++k;
      }
      if (k === stop.length) {
        return i;
      }
      ++i;
    }
  }

  private startsWith(s: string): boolean {
    const { b, i } = this;
    for (let k = 0; k < s.length; ++k) {
      if (b[i + k] !== s.charCodeAt(k)) {
        return false;
      }
    }
    return true;
  }

  private startsWithIgnoreCase(s: string): boolean {
    const { b, i } = this;
    for (let k = 0; k < s.length; ++k) {
      if ((b[i + k] | 0x20) !== (s.charCodeAt(k) | 0x20)) {
        return false;
      }
    }
    return true;
  }

  private nameEquals(name: Uint8Array, at: number): boolean {
    const b = this.b;
    for (let k = 0; k < name.length; ++k) {
      if (name[k] !== b[at + k]) {
        return false;
      }
    }
    return true;
  }

  private normalizeNewlines(s: string): string {
    return s.includes("\r") ? s.replace(/\r\n?/g, "\n") : s;
  }

  private decodeRange(s: number, e: number): string {
    const b = this.b;
    if (scratch.length < e - s) {
      scratch = hasBufferSlice ? Buffer.allocUnsafe(Math.max(e - s, scratch.length * 2)) : new Uint8Array(e - s);
    }
    let n = 0;
    let i = s;
    while (i < e) {
      const c = b[i];
      if (c === AMP) {
        const code = this.entityAt(i, e);
        if (code === NOT_AN_ENTITY) {
          scratch[n++] = c;
          ++i;
          continue;
        }
        if (code >= 0x80) {
          return this.decodeRangeToString(s, e);
        }
        if (code !== EMPTY_ENTITY) {
          scratch[n++] = code;
        }
        i = this.entityEnd;
      } else if (c === CR) {
        scratch[n++] = LF;
        i += i + 1 < e && b[i + 1] === LF ? 2 : 1;
      } else {
        scratch[n++] = c;
        ++i;
      }
    }
    const view = scratch as Uint8Array & { utf8Slice?: (start: number, end: number) => string };
    return view.utf8Slice ? view.utf8Slice(0, n) : textDecoder.decode(scratch.subarray(0, n));
  }

  /**
   * Character references above ASCII are UTF-16 code units, not UTF-8 bytes.
   */
  private decodeRangeToString(s: number, e: number): string {
    const b = this.b;
    let out = "";
    let segment = s;
    let i = s;
    while (i < e) {
      const c = b[i];
      if (c === AMP) {
        const code = this.entityAt(i, e);
        if (code !== NOT_AN_ENTITY) {
          if (i > segment) {
            out += this.text(segment, i);
          }
          out += code === EMPTY_ENTITY ? "" : String.fromCharCode(code);
          i = this.entityEnd;
          segment = i;
          continue;
        }
      } else if (c === CR) {
        if (i > segment) {
          out += this.text(segment, i);
        }
        out += "\n";
        i += i + 1 < e && b[i + 1] === LF ? 2 : 1;
        segment = i;
        continue;
      }
      ++i;
    }
    return segment < e ? out + this.text(segment, e) : out;
  }

  /**
   * CAUTION: sets entityEnd to the position after the reference.
   *
   * @returns the character code, EMPTY_ENTITY or NOT_AN_ENTITY.
   */
  private entityAt(at: number, e: number): number {
    const b = this.b;
    let i = at + 1;
    if (i >= e) {
      return NOT_AN_ENTITY;
    }
    let c = b[i];
    if (c === HASH) {
      ++i;
      const hex = b[i] === 0x78;
      if (hex) {
        ++i;
      }
      const digitsStart = i;
      let value = 0;
      for (; i < e; ++i) {
        const d = b[i];
        const v =
          d >= ZERO && d <= NINE ? d - ZERO : hex && (d | 0x20) >= 0x61 && (d | 0x20) <= 0x66 ? (d | 0x20) - 0x57 : -1;
        if (v < 0) {
          break;
        }
        value = value * (hex ? 16 : 10) + v;
      }
      const count = i - digitsStart;
      if (count < 1 || count > (hex ? 6 : 7) || i >= e || b[i] !== SEMICOLON) {
        return NOT_AN_ENTITY;
      }
      this.entityEnd = i + 1;
      return value & 0xffff;
    }
    const nameStart = i;
    const first = c | 0x20;
    if (!(first >= 0x61 && first <= 0x7a)) {
      return NOT_AN_ENTITY;
    }
    for (++i; i < e; ++i) {
      c = b[i];
      const l = c | 0x20;
      if (!((l >= 0x61 && l <= 0x7a) || (c >= ZERO && c <= NINE))) {
        break;
      }
    }
    if (i - nameStart > 31 || i >= e || b[i] !== SEMICOLON) {
      return NOT_AN_ENTITY;
    }
    this.entityEnd = i + 1;
    switch (this.text(nameStart, i)) {
      case "amp":
        return AMP;
      case "lt":
        return LT;
      case "gt":
        return GT;
      case "quot":
        return 0x22;
      case "apos":
        return 0x27;
      default:
        return EMPTY_ENTITY;
    }
  }
}

const NOT_AN_ENTITY = -1;
const EMPTY_ENTITY = -2;

let scratch: Uint8Array = new Uint8Array(0);

const ENTRY = encodeName("entry");
