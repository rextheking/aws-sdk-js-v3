import { normalizeProvider } from "@smithy/core/client";
import { hasOwn } from "@smithy/core/serde";
import { HttpRequest } from "@smithy/core/protocols";
import type {
  AwsCredentialIdentity,
  EventSigner,
  EventSigningArguments,
  FormattedEvent,
  HeaderBag,
  HttpRequest as IHttpRequest,
  MessageSigner,
  MessageSigningArguments,
  Provider,
  QueryParameterBag,
  RequestPresigner,
  RequestPresigningArguments,
  RequestSigner,
  RequestSigningArguments,
  SignableMessage,
  SignedMessage,
  SigningArguments,
  StringSigner,
} from "@smithy/types";

import type { SignatureV4Init } from "@smithy/signature-v4";
import {
  ALGORITHM_IDENTIFIER,
  ALGORITHM_QUERY_PARAM,
  ALWAYS_UNSIGNABLE_HEADERS,
  AMZ_DATE_HEADER,
  AMZ_DATE_QUERY_PARAM,
  AUTH_HEADER,
  CREDENTIAL_QUERY_PARAM,
  DATE_HEADER,
  EVENT_ALGORITHM_IDENTIFIER,
  EXPIRES_QUERY_PARAM,
  MAX_PRESIGNED_TTL,
  SHA256_HEADER,
  SIGNATURE_QUERY_PARAM,
  SIGNED_HEADERS_QUERY_PARAM,
  TOKEN_HEADER,
  TOKEN_QUERY_PARAM,
  UNSIGNED_PAYLOAD,
  getCanonicalHeaders,
  getCanonicalQuery,
  HeaderFormatter,
  moveHeadersToQuery,
  prepareRequest,
} from "@smithy/signature-v4";

import { formatDate } from "./formatDate";
import { getCanonicalPath } from "./getCanonicalPath";
import { type DerivedKey, deriveKey, hashHex } from "./node-crypto";

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_KEY_CACHE_SIZE = 50;

/**
 * SigV4 signer that caches the derived signing key and hashes with precomputed HMAC pads.
 * CAUTION: the injected `sha256` constructor is not used.
 *
 * @internal
 */
export class AwsSignatureV4 implements RequestPresigner, RequestSigner, StringSigner, EventSigner, MessageSigner {
  private readonly service: string;
  private readonly region: string | undefined;
  private readonly regionProvider: Provider<string>;
  private readonly credentialProvider: Provider<AwsCredentialIdentity>;
  private readonly uriEscapePath: boolean;
  private readonly applyChecksum: boolean;
  private readonly headerFormatter = new HeaderFormatter();

  private lastKey: DerivedKey | undefined;
  private readonly keys = new Map<string, DerivedKey>();

  public constructor({
    applyChecksum,
    credentials,
    region,
    service,
    uriEscapePath = true,
  }: Omit<SignatureV4Init, "sha256"> & { sha256?: unknown }) {
    this.service = service;
    this.uriEscapePath = uriEscapePath;
    this.applyChecksum = typeof applyChecksum === "boolean" ? applyChecksum : true;
    this.region = typeof region === "string" ? region : undefined;
    this.regionProvider = normalizeProvider(region);
    this.credentialProvider = normalizeProvider(credentials);
  }

  public presign(originalRequest: IHttpRequest, options: RequestPresigningArguments = {}): Promise<IHttpRequest> {
    return this.presignWith(originalRequest, options);
  }

  protected async presignWith(
    originalRequest: IHttpRequest,
    options: RequestPresigningArguments,
    overrideCredentials?: AwsCredentialIdentity
  ): Promise<IHttpRequest> {
    const {
      signingDate = new Date(),
      expiresIn = 3600,
      unsignableHeaders,
      unhoistableHeaders,
      signableHeaders,
      hoistableHeaders,
      signingRegion,
      signingService,
    } = options;
    const credentials = overrideCredentials ?? (await this.credentialProvider());
    validateResolvedCredentials(credentials);
    const region = signingRegion ?? this.region ?? (await this.regionProvider());

    const { longDate, shortDate } = formatDate(signingDate);
    if (expiresIn > MAX_PRESIGNED_TTL) {
      return Promise.reject(
        "Signature version 4 presigned URLs" + " must have an expiration date less than one week in" + " the future"
      );
    }

    const key = this.keyFor(credentials, shortDate, region, signingService ?? this.service);
    const request = moveHeadersToQuery(prepareRequest(originalRequest), { unhoistableHeaders, hoistableHeaders });

    if (credentials.sessionToken) {
      request.query[TOKEN_QUERY_PARAM] = credentials.sessionToken;
    }
    request.query[ALGORITHM_QUERY_PARAM] = ALGORITHM_IDENTIFIER;
    request.query[CREDENTIAL_QUERY_PARAM] = `${credentials.accessKeyId}/${key.scope}`;
    request.query[AMZ_DATE_QUERY_PARAM] = longDate;
    request.query[EXPIRES_QUERY_PARAM] = expiresIn.toString(10);

    const canonicalHeaders = getCanonicalHeaders(request, unsignableHeaders, signableHeaders);
    const names = Object.keys(canonicalHeaders).sort();
    const signedHeaders = names.join(";");
    request.query[SIGNED_HEADERS_QUERY_PARAM] = signedHeaders;

    let headerBlock = "";
    for (const name of names) {
      headerBlock += `${name}:${canonicalHeaders[name]}\n`;
    }
    const canonicalRequest =
      `${request.method}\n${this.canonicalPath(request.path)}\n${getCanonicalQuery(request)}\n` +
      `${headerBlock}\n${signedHeaders}\n${payloadHashOf(originalRequest)}`;

    request.query[SIGNATURE_QUERY_PARAM] = key.sign(
      `${ALGORITHM_IDENTIFIER}\n${longDate}\n${key.scope}\n${hashHex(canonicalRequest)}`
    );
    return request;
  }

  public async sign(stringToSign: string, options?: SigningArguments): Promise<string>;
  public async sign(event: FormattedEvent, options: EventSigningArguments): Promise<string>;
  public async sign(event: SignableMessage, options: MessageSigningArguments): Promise<SignedMessage>;
  public async sign(requestToSign: IHttpRequest, options?: RequestSigningArguments): Promise<IHttpRequest>;
  public async sign(toSign: any, options: any): Promise<any> {
    if (typeof toSign === "string") {
      return this.signString(toSign, options);
    } else if (toSign.headers && toSign.payload) {
      return this.signEvent(toSign, options);
    } else if (toSign.message) {
      return this.signMessage(toSign, options);
    } else {
      return this.signRequest(toSign, options);
    }
  }

  public async signMessage(
    signableMessage: SignableMessage,
    { signingDate = new Date(), signingRegion, signingService, eventStreamCredentials }: MessageSigningArguments
  ): Promise<SignedMessage> {
    const signature = await this.signEvent(
      {
        headers: this.headerFormatter.format(signableMessage.message.headers),
        payload: signableMessage.message.body,
      },
      {
        signingDate,
        signingRegion,
        signingService,
        priorSignature: signableMessage.priorSignature,
        eventStreamCredentials,
      }
    );
    return { message: signableMessage.message, signature };
  }

  private async signEvent(
    { headers, payload }: FormattedEvent,
    {
      signingDate = new Date(),
      priorSignature,
      signingRegion,
      signingService,
      eventStreamCredentials,
    }: EventSigningArguments
  ): Promise<string> {
    const region = signingRegion ?? this.region ?? (await this.regionProvider());
    const { shortDate, longDate } = formatDate(signingDate);
    const service = signingService ?? this.service;
    const credentials = eventStreamCredentials ?? (await this.credentialProvider());
    validateResolvedCredentials(credentials);
    const key = this.keyFor(credentials, shortDate, region, service);
    const hashedPayload = payloadHashOf({ headers: {}, body: payload } as IHttpRequest);
    return key.sign(
      `${EVENT_ALGORITHM_IDENTIFIER}\n${longDate}\n${key.scope}\n${priorSignature}\n${hashHex(headers)}\n${hashedPayload}`
    );
  }

  private async signString(
    stringToSign: string,
    {
      signingDate = new Date(),
      signingRegion,
      signingService,
      eventStreamCredentials,
    }: SigningArguments & Partial<EventSigningArguments> = {}
  ): Promise<string> {
    const credentials = eventStreamCredentials ?? (await this.credentialProvider());
    validateResolvedCredentials(credentials);
    const region = signingRegion ?? this.region ?? (await this.regionProvider());
    const { shortDate } = formatDate(signingDate);
    return this.keyFor(credentials, shortDate, region, signingService ?? this.service).sign(stringToSign);
  }

  protected async signRequest(
    requestToSign: IHttpRequest,
    {
      signingDate = new Date(),
      signableHeaders,
      unsignableHeaders,
      signingRegion,
      signingService,
    }: RequestSigningArguments = {},
    overrideCredentials?: AwsCredentialIdentity
  ): Promise<IHttpRequest> {
    const credentials = overrideCredentials ?? (await this.credentialProvider());
    validateResolvedCredentials(credentials);
    const region = signingRegion ?? this.region ?? (await this.regionProvider());
    const { longDate, shortDate } = formatDate(signingDate);
    const key = this.keyFor(credentials, shortDate, region, signingService ?? this.service);

    const source = requestToSign.headers;
    const sourceNames = Object.keys(source);
    const headers: HeaderBag = {};
    let names: string[] = [];
    let values: string[] = [];
    let payloadHash: string | undefined;

    for (let i = 0; i < sourceNames.length; i++) {
      const name = sourceNames[i];
      const lower = name.toLowerCase();
      if (lower === AUTH_HEADER || lower === AMZ_DATE_HEADER || lower === DATE_HEADER) {
        continue;
      }
      const value = source[name];
      headers[name] = value;
      if (lower === SHA256_HEADER && payloadHash === undefined) {
        payloadHash = value;
      }
      if (value != undefined && isSignable(lower, unsignableHeaders, signableHeaders)) {
        names.push(lower);
        values.push(normalizeHeaderValue(value));
      }
    }

    headers[AMZ_DATE_HEADER] = longDate;
    if (isSignable(AMZ_DATE_HEADER, unsignableHeaders, signableHeaders)) {
      names.push(AMZ_DATE_HEADER);
      values.push(longDate);
    }
    if (credentials.sessionToken) {
      headers[TOKEN_HEADER] = credentials.sessionToken;
      if (isSignable(TOKEN_HEADER, unsignableHeaders, signableHeaders)) {
        names.push(TOKEN_HEADER);
        values.push(normalizeHeaderValue(credentials.sessionToken));
      }
    }

    if (payloadHash === undefined) {
      payloadHash = payloadHashOf(requestToSign);
      if (this.applyChecksum) {
        headers[SHA256_HEADER] = payloadHash;
        if (isSignable(SHA256_HEADER, unsignableHeaders, signableHeaders)) {
          names.push(SHA256_HEADER);
          values.push(payloadHash);
        }
      }
    }

    if (!sortParallel(names, values)) {
      const canonical = getCanonicalHeaders({ headers } as IHttpRequest, unsignableHeaders, signableHeaders);
      names = Object.keys(canonical).sort();
      values = names.map((name) => canonical[name]);
    }

    let headerBlock = "";
    let signedHeaders = "";
    for (let i = 0; i < names.length; i++) {
      headerBlock += `${names[i]}:${values[i]}\n`;
      signedHeaders += i === 0 ? names[i] : `;${names[i]}`;
    }

    const query = requestToSign.query;
    const canonicalRequest =
      `${requestToSign.method}\n${this.canonicalPath(requestToSign.path)}\n` +
      `${query && hasKeys(query) ? getCanonicalQuery(requestToSign) : ""}\n${headerBlock}\n${signedHeaders}\n${payloadHash}`;
    const signature = key.sign(`${ALGORITHM_IDENTIFIER}\n${longDate}\n${key.scope}\n${hashHex(canonicalRequest)}`);

    headers[AUTH_HEADER] =
      `${ALGORITHM_IDENTIFIER} Credential=${credentials.accessKeyId}/${key.scope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`;

    return new HttpRequest({
      method: requestToSign.method,
      protocol: requestToSign.protocol,
      hostname: requestToSign.hostname,
      port: requestToSign.port,
      path: requestToSign.path,
      query: query && hasKeys(query) ? cloneQuery(query) : {},
      headers,
      body: requestToSign.body,
      username: requestToSign.username,
      password: requestToSign.password,
      fragment: requestToSign.fragment,
    });
  }

  private canonicalPath(path: string): string {
    return this.uriEscapePath ? getCanonicalPath(path) : path;
  }

  private keyFor(credentials: AwsCredentialIdentity, shortDate: string, region: string, service: string): DerivedKey {
    const last = this.lastKey;
    if (
      last !== undefined &&
      last.shortDate === shortDate &&
      last.region === region &&
      last.service === service &&
      last.accessKeyId === credentials.accessKeyId &&
      last.secretAccessKey === credentials.secretAccessKey
    ) {
      return last;
    }
    const cacheKey = `${shortDate}/${region}/${service}/${credentials.accessKeyId}`;
    let key = this.keys.get(cacheKey);
    if (key === undefined || key.secretAccessKey !== credentials.secretAccessKey) {
      if (this.keys.size >= MAX_KEY_CACHE_SIZE) {
        this.keys.clear();
      }
      key = deriveKey(credentials.accessKeyId, credentials.secretAccessKey, shortDate, region, service);
      this.keys.set(cacheKey, key);
    }
    return (this.lastKey = key);
  }
}

const validateResolvedCredentials = (credentials: unknown): void => {
  if (
    typeof credentials !== "object" ||
    credentials === null ||
    typeof (credentials as AwsCredentialIdentity).accessKeyId !== "string" ||
    typeof (credentials as AwsCredentialIdentity).secretAccessKey !== "string"
  ) {
    throw new Error("Resolved credential object is not valid");
  }
};

const isSignable = (lower: string, unsignableHeaders?: Set<string>, signableHeaders?: Set<string>): boolean => {
  if (
    hasOwn(ALWAYS_UNSIGNABLE_HEADERS, lower) ||
    unsignableHeaders?.has(lower) ||
    lower.startsWith("proxy-") ||
    lower.startsWith("sec-")
  ) {
    return !!signableHeaders?.has(lower);
  }
  return true;
};

const HEADER_VALUE_NEEDS_NORMALIZING = /[\r\n\t]|  |^ | $/;

const normalizeHeaderValue = (value: string): string => {
  if (typeof value !== "string" || HEADER_VALUE_NEEDS_NORMALIZING.test(value)) {
    return String(value)
      .replace(/[\r\n]/g, " ")
      .replace(/[ \t]+/g, " ")
      .replace(/^ | $/g, "");
  }
  return value;
};

/**
 * @returns false if two names are equal, which the caller resolves with the reference implementation.
 */
const sortParallel = (names: string[], values: string[]): boolean => {
  let unique = true;
  for (let i = 1; i < names.length; i++) {
    const name = names[i];
    const value = values[i];
    let j = i - 1;
    while (j >= 0 && names[j] > name) {
      names[j + 1] = names[j];
      values[j + 1] = values[j];
      j--;
    }
    names[j + 1] = name;
    values[j + 1] = value;
    if (j >= 0 && names[j] === name) {
      unique = false;
    }
  }
  return unique;
};

const hasKeys = (object: object): boolean => {
  for (const key in object) {
    if (hasOwn(object, key)) {
      return true;
    }
  }
  return false;
};

const cloneQuery = (query: QueryParameterBag): QueryParameterBag => {
  const cloned: QueryParameterBag = {};
  for (const name of Object.keys(query)) {
    const value = query[name];
    cloned[name] = Array.isArray(value) ? [...value] : value;
  }
  return cloned;
};

const payloadHashOf = ({ headers, body }: IHttpRequest): string => {
  for (const name in headers) {
    if (name.toLowerCase() === SHA256_HEADER && hasOwn(headers, name)) {
      return headers[name];
    }
  }
  if (body == undefined) {
    return EMPTY_SHA256;
  }
  if (typeof body === "string") {
    return hashHex(body);
  }
  if (ArrayBuffer.isView(body)) {
    return hashHex(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  if (body instanceof ArrayBuffer || Object.prototype.toString.call(body) === "[object ArrayBuffer]") {
    return hashHex(new Uint8Array(body));
  }
  return UNSIGNED_PAYLOAD;
};
