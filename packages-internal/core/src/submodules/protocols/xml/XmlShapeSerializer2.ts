import { determineTimestampFormat } from "@smithy/core/protocols";
import { NormalizedSchema } from "@smithy/core/schema";
import { dateToUtcString, fromBase64, generateIdempotencyToken, NumericValue, toBase64 } from "@smithy/core/serde";
import type {
  Schema as ISchema,
  ShapeSerializer,
  TimestampDateTimeSchema,
  TimestampEpochSecondsSchema,
  TimestampHttpDateSchema,
} from "@smithy/types";

import { SerdeContextConfig } from "../ConfigurableSerdeContext";
import type { XmlSettings } from "./XmlCodec";

/**
 * Serializes a data object to UTF-8 XML bytes in one pass, using the schema.
 *
 * @public
 */
export class XmlShapeSerializer2 extends SerdeContextConfig implements ShapeSerializer<string | Uint8Array> {
  private xml: Uint8Array = alloc(INITIAL_BUFFER_SIZE);
  private i = 0;
  private raw: unknown;
  private passthrough = false;
  private readonly plans = new WeakMap<object, StructPlan>();
  private readonly roots = new WeakMap<object, ValuePlan>();

  /**
   * @param stringOutput - when false, flush returns the UTF-8 bytes.
   */
  public constructor(
    public readonly settings: XmlSettings,
    private readonly stringOutput = true
  ) {
    super();
  }

  public write(schema: ISchema, value: unknown): void {
    const ns = NormalizedSchema.of(schema);
    this.i = 0;
    this.raw = value;
    if (ns.isStringSchema() && typeof value === "string") {
      this.passthrough = true;
      return;
    }
    if (ns.isBlobSchema()) {
      this.passthrough = true;
      this.raw =
        "byteLength" in (value as Uint8Array)
          ? (value as Uint8Array)
          : (this.serdeContext?.base64Decoder ?? fromBase64)(value as string);
      return;
    }
    this.passthrough = false;
    const traits = ns.getMergedTraits();
    const name =
      ns.isMemberSchema() && !traits.httpPayload
        ? (ns.getMemberTraits().xmlName ?? ns.getMemberName())
        : (traits.xmlName ?? ns.getName());
    if (!name || !ns.isStructSchema()) {
      throw new Error(
        `@aws-sdk/core/protocols - xml serializer, cannot write struct with empty name or non-struct, schema=${ns.getName(
          true
        )}.`
      );
    }
    let root = this.roots.get(ns);
    if (!root) {
      root = this.compile(ns);
      this.roots.set(ns, root);
    }
    this.writeStruct(
      root,
      value,
      undefined,
      nameOf(traits.httpPayload && !traits.xmlName ? ns.getName()! : name),
      true
    );
  }

  public flush(): string | Uint8Array {
    const raw = this.raw;
    this.raw = undefined;
    if (this.passthrough) {
      this.passthrough = false;
      return raw as string | Uint8Array;
    }
    const { xml, i } = this;
    this.i = 0;
    if (!this.stringOutput) {
      // CAUTION: the buffer is reused by the next write, so the result is a copy. Buffer#slice would be a view.
      return new Uint8Array(xml.subarray(0, i));
    }
    const view = xml as Uint8Array & { utf8Slice?: (start: number, end: number) => string };
    return view.utf8Slice ? view.utf8Slice(0, i) : decoder.decode(xml.subarray(0, i));
  }

  private writeStruct(
    plan: ValuePlan,
    value: unknown,
    parentXmlns: string | undefined,
    name: Name,
    isRoot = false
  ): void {
    const struct = (plan.struct ??= this.structPlan(plan.ns));
    const object = value as any;
    this.writeBytes(name.open);

    let hasXmlnsAttribute = false;
    for (const attribute of struct.attributes) {
      const val = object[attribute.memberName];
      if (val != null || attribute.idempotent) {
        this.writeBytes(attribute.attributeName!);
        this.writeEscapedAttribute(this.simpleToString(attribute, val));
        this.writeByte(QUOTE);
      }
    }
    const xmlns = this.xmlnsOf(plan, parentXmlns);
    if (xmlns) {
      hasXmlnsAttribute = plan.xmlnsAttribute === XMLNS;
      this.writeNamespace(plan.xmlnsAttribute!, xmlns);
    }
    if (isRoot && this.settings.xmlNamespace && !hasXmlnsAttribute) {
      this.writeNamespace(XMLNS, this.settings.xmlNamespace);
    }
    this.writeByte(GT);
    const start = this.i;

    for (const member of struct.members) {
      const val = object[member.memberName];
      if (val != null || member.idempotent) {
        switch (member.kind) {
          case Kind.LIST:
            this.writeList(member, val, xmlns);
            break;
          case Kind.MAP:
            this.writeMap(member, val, xmlns, false);
            break;
          case Kind.STRUCT:
            this.writeStruct(member, val, xmlns, member.elementName);
            break;
          default:
            this.writeSimpleElement(member, val, xmlns, member.elementName);
        }
      }
    }

    const { $unknown } = object;
    if ($unknown && struct.union && Array.isArray($unknown) && Object.keys(object).length === 1) {
      const [k, v] = $unknown;
      if (typeof v !== "string") {
        throw new Error(
          `@aws-sdk - $unknown union member in XML requires ` +
            `value of type string, @aws-sdk/xml-builder::XmlNode or XmlText.`
        );
      }
      this.writeBytes(nameOf(k).open);
      this.writeByte(GT);
      this.writeEscapedText(v);
      this.writeBytes(nameOf(k).close);
    }

    this.endElement(start, name);
  }

  private writeList(plan: ValuePlan, array: unknown[], parentXmlns: string | undefined): void {
    if (!plan.ns.isMemberSchema()) {
      throw new Error(
        `@aws-sdk/core/protocols - xml serializer, cannot write non-member list: ${plan.ns.getName(true)}`
      );
    }
    const xmlns = this.xmlnsOf(plan, parentXmlns);
    const item = plan.item!;
    const sparse = plan.sparse;
    const itemName = plan.flat ? plan.name! : plan.itemName!;

    let start = 0;
    if (!plan.flat) {
      this.writeBytes(plan.name!.open);
      if (xmlns) {
        this.writeNamespace(plan.xmlnsAttribute!, xmlns);
      }
      this.writeByte(GT);
      start = this.i;
    }

    for (const value of array) {
      if (sparse || value != null) {
        switch (item.kind) {
          case Kind.LIST:
            this.writeList(item, Array.isArray(value) ? value : [value], xmlns);
            break;
          case Kind.MAP:
            this.writeMap(item, value as any, xmlns, false);
            break;
          case Kind.STRUCT:
            this.writeStruct(item, value, xmlns, itemName);
            break;
          default:
            this.writeSimpleElement(item, value, xmlns, itemName);
        }
      }
    }

    if (!plan.flat) {
      this.endElement(start, plan.name!);
    }
  }

  private writeMap(
    plan: ValuePlan,
    map: Record<string, any>,
    parentXmlns: string | undefined,
    containerIsMap: boolean
  ): void {
    if (!plan.ns.isMemberSchema()) {
      throw new Error(
        `@aws-sdk/core/protocols - xml serializer, cannot write non-member map: ${plan.ns.getName(true)}`
      );
    }
    const xmlns = this.xmlnsOf(plan, parentXmlns);
    const sparse = plan.sparse;
    const entryName = plan.flat ? plan.name! : ENTRY;

    let start = 0;
    if (!plan.flat && !containerIsMap) {
      this.writeBytes(plan.name!.open);
      if (xmlns) {
        this.writeNamespace(plan.xmlnsAttribute!, xmlns);
      }
      this.writeByte(GT);
      start = this.i;
    }

    for (const key in map) {
      const val = map[key];
      if (sparse || val != null) {
        this.writeBytes(entryName.open);
        this.writeByte(GT);
        const entryStart = this.i;

        const keyXmlns = plan.keyXmlns && plan.keyXmlns !== xmlns ? plan.keyXmlns : undefined;
        this.writeBytes(plan.keyName!.open);
        if (keyXmlns) {
          this.writeNamespace(plan.keyXmlnsAttribute!, keyXmlns);
        }
        this.writeByte(GT);
        this.writeEscapedText(key);
        this.writeBytes(plan.keyName!.close);

        const item = plan.item!;
        switch (item.kind) {
          case Kind.STRUCT:
            this.writeStruct(item, val, xmlns, plan.valueStructName!);
            break;
          case Kind.LIST:
          case Kind.MAP: {
            const valueName = plan.valueName!;
            this.writeBytes(valueName.open);
            this.writeByte(GT);
            const valueStart = this.i;
            if (item.kind === Kind.LIST) {
              this.writeList(item, val, xmlns);
            } else {
              this.writeMap(item, val, xmlns, true);
            }
            this.endElement(valueStart, valueName);
            break;
          }
          default:
            this.writeSimpleElement(item, val, xmlns, plan.valueName!);
        }

        this.endElement(entryStart, entryName);
      }
    }

    if (!plan.flat && !containerIsMap) {
      this.endElement(start, plan.name!);
    }
  }

  private writeSimpleElement(plan: ValuePlan, value: unknown, parentXmlns: string | undefined, name: Name): void {
    if (value === null) {
      throw new Error("@aws-sdk/core/protocols - (XML serializer) cannot write null value.");
    }
    this.writeBytes(name.open);
    const xmlns = this.xmlnsOf(plan, parentXmlns);
    if (xmlns) {
      this.writeNamespace(plan.xmlnsAttribute!, xmlns);
    }
    this.writeByte(GT);
    this.writeSimple(plan, value);
    this.writeBytes(name.close);
  }

  private writeSimple(plan: ValuePlan, value: unknown): void {
    if (typeof value === "string") {
      if (plan.kind === Kind.STRING || plan.kind === Kind.BIG) {
        this.writeEscapedText(value);
        return;
      }
    } else if (typeof value === "number") {
      if (plan.kind === Kind.NUMBER || plan.kind === Kind.BIG) {
        if (Number.isSafeInteger(value)) {
          this.writeInteger(value);
        } else {
          this.writeEscapedText(String(value));
        }
        return;
      }
    } else if (typeof value === "boolean") {
      if (plan.kind === Kind.BOOLEAN) {
        this.writeBytes(value ? TRUE : FALSE);
        return;
      }
    } else if (value instanceof Date && plan.kind === Kind.TIMESTAMP && plan.timestampFormat === 5) {
      this.writeAscii(value.toISOString().replace(".000Z", "Z"));
      return;
    } else if (value && typeof value === "object" && plan.kind === Kind.BLOB) {
      this.writeBase64(value as Uint8Array);
      return;
    }
    this.writeEscapedText(this.simpleToString(plan, value));
  }

  private simpleToString(plan: ValuePlan, value: unknown): string {
    if (null === value) {
      throw new Error("@aws-sdk/core/protocols - (XML serializer) cannot write null value.");
    }
    const ns = plan.ns;
    let nodeContents: any = null;

    if (value && typeof value === "object") {
      if (plan.kind === Kind.BLOB) {
        nodeContents = (this.serdeContext?.base64Encoder ?? toBase64)(value as string | Uint8Array);
      } else if (plan.kind === Kind.TIMESTAMP && value instanceof Date) {
        switch (plan.timestampFormat) {
          case 5 satisfies TimestampDateTimeSchema:
            nodeContents = value.toISOString().replace(".000Z", "Z");
            break;
          case 6 satisfies TimestampHttpDateSchema:
            nodeContents = dateToUtcString(value);
            break;
          case 7 satisfies TimestampEpochSecondsSchema:
            nodeContents = String(value.getTime() / 1000);
            break;
          default:
            console.warn("Missing timestamp format, using http date", value);
            nodeContents = dateToUtcString(value);
            break;
        }
      } else if (ns.isBigDecimalSchema() && value) {
        if (value instanceof NumericValue) {
          return value.string;
        }
        return String(value);
      } else if (ns.isMapSchema() || ns.isListSchema()) {
        throw new Error(
          "@aws-sdk/core/protocols - xml serializer, cannot call _write() on List/Map schema, call writeList or writeMap() instead."
        );
      } else {
        throw new Error(
          `@aws-sdk/core/protocols - xml serializer, unhandled schema type for object value and schema: ${ns.getName(
            true
          )}`
        );
      }
    }

    if (ns.isBooleanSchema() || ns.isNumericSchema() || ns.isBigIntegerSchema() || ns.isBigDecimalSchema()) {
      nodeContents = String(value);
    }

    if (ns.isStringSchema()) {
      if (value === undefined && ns.isIdempotencyToken()) {
        nodeContents = generateIdempotencyToken();
      } else {
        nodeContents = String(value);
      }
    }

    if (nodeContents === null) {
      throw new Error(`Unhandled schema-value pair ${ns.getName(true)}=${value}`);
    }

    return nodeContents;
  }

  private endElement(start: number, name: Name): void {
    if (this.i === start) {
      this.xml[start - 1] = SLASH;
      this.ensure(1);
      this.xml[this.i++] = GT;
    } else {
      this.writeBytes(name.close);
    }
  }

  private xmlnsOf(plan: ValuePlan, parentXmlns: string | undefined): string | undefined {
    const xmlns = plan.xmlns;
    return xmlns && xmlns !== parentXmlns ? xmlns : undefined;
  }

  private writeNamespace(attribute: string, uri: string): void {
    this.writeByte(SPACE);
    this.writeAscii(attribute);
    this.writeByte(EQUALS);
    this.writeByte(QUOTE);
    this.writeEscapedAttribute(uri);
    this.writeByte(QUOTE);
  }

  private structPlan(ns: NormalizedSchema): StructPlan {
    const key = ns.getSchema() as object;
    let plan = this.plans.get(key);
    if (!plan) {
      const members: MemberPlan[] = [];
      const attributes: MemberPlan[] = [];
      for (const [memberName, memberNs] of ns.structIterator()) {
        const traits = memberNs.getMergedTraits();
        const value = this.compile(memberNs);
        const member = Object.assign(value, {
          memberName,
          idempotent: memberNs.isIdempotencyToken(),
          elementName: nameOf(
            value.kind === Kind.STRUCT ? this.structName(memberNs) : (traits.xmlName ?? memberNs.getMemberName())
          ),
        }) as MemberPlan;
        if (traits.xmlAttribute) {
          member.attributeName = encoder.encode(` ${traits.xmlName ?? memberName}="`);
          attributes.push(member);
        } else {
          members.push(member);
        }
      }
      plan = { members, attributes, union: ns.isUnionSchema() };
      this.plans.set(key, plan);
    }
    return plan;
  }

  private structName(ns: NormalizedSchema): string {
    const traits = ns.getMergedTraits();
    return ns.isMemberSchema() && !traits.httpPayload
      ? (ns.getMemberTraits().xmlName ?? ns.getMemberName())
      : (traits.xmlName ?? ns.getName()!);
  }

  private compile(ns: NormalizedSchema): ValuePlan {
    const traits = ns.getMergedTraits();
    const [prefix, xmlns] = traits.xmlNamespace ?? [];
    const plan: ValuePlan = {
      kind: Kind.OTHER_SIMPLE,
      ns,
      xmlns: xmlns || undefined,
      xmlnsAttribute: xmlns ? (prefix ? `xmlns:${prefix}` : XMLNS) : undefined,
    };
    if (ns.isListSchema()) {
      const valueNs = ns.getValueSchema();
      plan.kind = Kind.LIST;
      plan.flat = !!traits.xmlFlattened;
      plan.sparse = !!valueNs.getMergedTraits().sparse;
      plan.name = nameOf(traits.xmlName ?? ns.getMemberName());
      plan.itemName = nameOf(valueNs.getMergedTraits().xmlName ?? "member");
      plan.item = this.compile(valueNs);
    } else if (ns.isMapSchema()) {
      const keyNs = ns.getKeySchema();
      const valueNs = ns.getValueSchema();
      const keyTraits = keyNs.getMergedTraits();
      const [keyPrefix, keyXmlns] = keyTraits.xmlNamespace ?? [];
      plan.kind = Kind.MAP;
      plan.flat = !!traits.xmlFlattened;
      plan.sparse = !!valueNs.getMergedTraits().sparse;
      plan.name = nameOf(traits.xmlName ?? ns.getMemberName());
      plan.keyName = nameOf(keyTraits.xmlName ?? "key");
      plan.keyXmlns = keyXmlns || undefined;
      plan.keyXmlnsAttribute = keyXmlns ? (keyPrefix ? `xmlns:${keyPrefix}` : XMLNS) : undefined;
      plan.valueName = nameOf(valueNs.getMergedTraits().xmlName ?? "value");
      plan.valueStructName = nameOf(this.structName(valueNs));
      plan.item = this.compile(valueNs);
    } else if (ns.isStructSchema()) {
      plan.kind = Kind.STRUCT;
    } else if (ns.isDocumentSchema()) {
      plan.kind = Kind.DOCUMENT;
    } else if (ns.isTimestampSchema()) {
      plan.kind = Kind.TIMESTAMP;
      plan.timestampFormat = determineTimestampFormat(ns, this.settings);
    } else if (ns.isBlobSchema()) {
      plan.kind = Kind.BLOB;
    } else if (ns.isBigIntegerSchema() || ns.isBigDecimalSchema()) {
      plan.kind = Kind.BIG;
    } else if (ns.isBooleanSchema()) {
      plan.kind = Kind.BOOLEAN;
    } else if (ns.isNumericSchema()) {
      plan.kind = Kind.NUMBER;
    } else if (ns.isStringSchema()) {
      plan.kind = Kind.STRING;
    }
    return plan;
  }

  private ensure(byteCount: number): void {
    const { i, xml } = this;
    if (i + byteCount > xml.length) {
      let size = xml.length * 2;
      while (size < i + byteCount) {
        size *= 2;
      }
      const next = alloc(size);
      next.set(xml.subarray(0, i));
      this.xml = next;
    }
  }

  private writeByte(byte: number): void {
    this.ensure(1);
    this.xml[this.i++] = byte;
  }

  private writeBytes(bytes: Uint8Array): void {
    const z = bytes.length;
    this.ensure(z);
    this.xml.set(bytes, this.i);
    this.i += z;
  }

  private writeAscii(s: string): void {
    const z = s.length;
    this.ensure(z);
    const xml = this.xml;
    let i = this.i;
    for (let j = 0; j < z; ++j) {
      xml[i++] = s.charCodeAt(j);
    }
    this.i = i;
  }

  private writeInteger(n: number): void {
    this.ensure(17);
    const xml = this.xml;
    let i = this.i;
    if (n < 0) {
      xml[i++] = MINUS;
      n = -n;
    }
    if (n < 10) {
      xml[i++] = ZERO + n;
    } else {
      let digits = 1;
      for (let t = n; t >= 10; t = Math.floor(t / 10)) {
        ++digits;
      }
      let p = i + digits;
      i = p;
      while (n > 0) {
        const q = Math.floor(n / 10);
        xml[--p] = ZERO + (n - q * 10);
        n = q;
      }
    }
    this.i = i;
  }

  /**
   * Escapes the same characters as XmlText.
   */
  private writeEscapedText(s: string): void {
    const z = s.length;
    this.ensure(z * 3);
    let xml = this.xml;
    let i = this.i;
    for (let j = 0; j < z; ++j) {
      const c = s.charCodeAt(j);
      if (c < 0x80) {
        if ((c > 0x27 && c < 0x3c) || c > 0x3d) {
          if (c !== 0x3e) {
            xml[i++] = c;
            continue;
          }
        }
        const escape = ELEMENT_ESCAPES[c];
        if (escape === undefined) {
          xml[i++] = c;
        } else {
          this.i = i;
          this.ensure(escape.length + (z - j) * 3);
          xml = this.xml;
          xml.set(escape, i);
          i += escape.length;
        }
      } else if (c < 0x800) {
        if (c === 0x85) {
          this.i = i;
          this.ensure(5 + (z - j) * 3);
          xml = this.xml;
          xml.set(ESCAPE_NEL, i);
          i += ESCAPE_NEL.length;
        } else {
          xml[i++] = 0xc0 | (c >> 6);
          xml[i++] = 0x80 | (c & 0x3f);
        }
      } else if (c >= 0xd800 && c <= 0xdbff) {
        const next = j + 1 < z ? s.charCodeAt(j + 1) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          const code = 0x10000 + ((c - 0xd800) << 10) + (next - 0xdc00);
          xml[i++] = 0xf0 | (code >> 18);
          xml[i++] = 0x80 | ((code >> 12) & 0x3f);
          xml[i++] = 0x80 | ((code >> 6) & 0x3f);
          xml[i++] = 0x80 | (code & 0x3f);
          ++j;
        } else {
          xml[i++] = 0xef;
          xml[i++] = 0xbf;
          xml[i++] = 0xbd;
        }
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        xml[i++] = 0xef;
        xml[i++] = 0xbf;
        xml[i++] = 0xbd;
      } else if (c === 0x2028) {
        this.i = i;
        this.ensure(ESCAPE_LS.length + (z - j) * 3);
        xml = this.xml;
        xml.set(ESCAPE_LS, i);
        i += ESCAPE_LS.length;
      } else {
        xml[i++] = 0xe0 | (c >> 12);
        xml[i++] = 0x80 | ((c >> 6) & 0x3f);
        xml[i++] = 0x80 | (c & 0x3f);
      }
    }
    this.i = i;
  }

  /**
   * Escapes the same characters as escapeAttribute.
   */
  private writeEscapedAttribute(s: string): void {
    const escaped = s.replace(ATTRIBUTE_ESCAPE_RE, (c) => ATTRIBUTE_ESCAPES[c]);
    const z = escaped.length;
    this.ensure(z * 3);
    const { written } = encoder.encodeInto(escaped, this.xml.subarray(this.i));
    this.i += written!;
  }

  private writeBase64(data: Uint8Array): void {
    const length = data.length;
    this.ensure(Math.ceil(length / 3) * 4);
    const xml = this.xml;
    let i = this.i;
    const remainder = length % 3;
    const main = length - remainder;
    for (let j = 0; j < main; j += 3) {
      const a = data[j];
      const b = data[j + 1];
      const c = data[j + 2];
      xml[i++] = B64[a >> 2];
      xml[i++] = B64[((a & 0x03) << 4) | (b >> 4)];
      xml[i++] = B64[((b & 0x0f) << 2) | (c >> 6)];
      xml[i++] = B64[c & 0x3f];
    }
    if (remainder === 2) {
      const a = data[main];
      const b = data[main + 1];
      xml[i++] = B64[a >> 2];
      xml[i++] = B64[((a & 0x03) << 4) | (b >> 4)];
      xml[i++] = B64[(b & 0x0f) << 2];
      xml[i++] = EQUALS;
    } else if (remainder === 1) {
      const a = data[main];
      xml[i++] = B64[a >> 2];
      xml[i++] = B64[(a & 0x03) << 4];
      xml[i++] = EQUALS;
      xml[i++] = EQUALS;
    }
    this.i = i;
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const GT = 0x3e;
const SLASH = 0x2f;
const QUOTE = 0x22;
const SPACE = 0x20;
const EQUALS = 0x3d;
const MINUS = 0x2d;
const ZERO = 0x30;

const TRUE = encoder.encode("true");
const FALSE = encoder.encode("false");
const XMLNS = "xmlns";

const INITIAL_BUFFER_SIZE = 2048;

const enum Kind {
  STRING,
  NUMBER,
  BOOLEAN,
  TIMESTAMP,
  BLOB,
  BIG,
  OTHER_SIMPLE,
  STRUCT,
  LIST,
  MAP,
  DOCUMENT,
}

interface Name {
  open: Uint8Array;
  close: Uint8Array;
}

interface ValuePlan {
  kind: Kind;
  ns: NormalizedSchema;
  xmlnsAttribute?: string;
  xmlns?: string;
  name?: Name;
  flat?: boolean;
  sparse?: boolean;
  item?: ValuePlan;
  itemName?: Name;
  keyName?: Name;
  keyXmlnsAttribute?: string;
  keyXmlns?: string;
  valueName?: Name;
  valueStructName?: Name;
  timestampFormat?: number;
  struct?: StructPlan;
}

interface MemberPlan extends ValuePlan {
  memberName: string;
  idempotent: boolean;
  elementName: Name;
  attributeName?: Uint8Array;
}

interface StructPlan {
  members: MemberPlan[];
  attributes: MemberPlan[];
  union: boolean;
}

const names = new Map<string, Name>();

const nameOf = (name: string): Name => {
  let n = names.get(name);
  if (!n) {
    n = { open: encoder.encode("<" + name), close: encoder.encode("</" + name + ">") };
    names.set(name, n);
  }
  return n;
};

const B64: Uint8Array = /* @__PURE__ */ (() => {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const table = new Uint8Array(64);
  for (let i = 0; i < 64; ++i) {
    table[i] = chars.charCodeAt(i);
  }
  return table;
})();

const alloc = (size: number): Uint8Array =>
  typeof Buffer === "function" ? Buffer.allocUnsafe(size) : new Uint8Array(size);

const ENTRY = nameOf("entry");

const ESCAPE_NEL = encoder.encode("&#x85;");
const ESCAPE_LS = encoder.encode("&#x2028;");

const ELEMENT_ESCAPES: Array<Uint8Array | undefined> = /* @__PURE__ */ (() => {
  const table = new Array<Uint8Array | undefined>(0x80).fill(undefined);
  table[0x26] = encoder.encode("&amp;");
  table[0x22] = encoder.encode("&quot;");
  table[0x27] = encoder.encode("&apos;");
  table[0x3c] = encoder.encode("&lt;");
  table[0x3e] = encoder.encode("&gt;");
  table[0x0d] = encoder.encode("&#x0D;");
  table[0x0a] = encoder.encode("&#x0A;");
  return table;
})();

const ATTRIBUTE_ESCAPE_RE = /[&<>"]/g;
const ATTRIBUTE_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
};
