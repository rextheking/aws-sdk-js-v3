import type { SignatureV4Init } from "@smithy/signature-v4";
import { AwsSignatureV4 } from "@aws-sdk/core/sigv4";
import { signatureV4aContainer } from "@smithy/signature-v4";
import type {
  EventSigningArguments,
  FormattedEvent,
  HttpRequest,
  MessageSigningArguments,
  RequestPresigner,
  RequestPresigningArguments,
  RequestSigner,
  RequestSigningArguments,
  SignableMessage,
  SignedMessage,
  SigningArguments,
} from "@smithy/types";

import type { SignatureV4MultiRegionInit } from "./SignatureV4MultiRegion";
import type { OptionalCrtSignerV4 } from "./signature-v4-crt-container";
import { signatureV4CrtContainer } from "./signature-v4-crt-container";

/**
 * @internal
 */
export class AwsSignatureV4MultiRegion extends AwsSignatureV4 implements RequestPresigner, RequestSigner {
  /**
   * The signer holds no per-request state, so one instance can serve the requests of a client.
   */
  public static readonly reusable = true;

  private sigv4aSigner?:
    | InstanceType<OptionalCrtSignerV4>
    | InstanceType<NonNullable<typeof signatureV4aContainer.SignatureV4a>>;
  private readonly signerOptions: SignatureV4MultiRegionInit;

  public constructor(options: SignatureV4MultiRegionInit) {
    super(options as Omit<SignatureV4Init, "sha256">);
    this.signerOptions = options;
  }

  public async sign(stringToSign: string, options?: SigningArguments): Promise<string>;
  public async sign(event: FormattedEvent, options: EventSigningArguments): Promise<string>;
  public async sign(event: SignableMessage, options: MessageSigningArguments): Promise<SignedMessage>;
  public async sign(requestToSign: HttpRequest, options?: RequestSigningArguments): Promise<HttpRequest>;
  public async sign(toSign: any, options: any = {}): Promise<any> {
    if (typeof toSign === "string" || (toSign.headers && toSign.payload) || toSign.message) {
      return super.sign(toSign, options);
    }
    if (options.signingRegion === "*") {
      return this.getSigv4aSigner().sign(toSign, options);
    }
    return this.signRequest(toSign, options);
  }

  public async presign(originalRequest: HttpRequest, options: RequestPresigningArguments = {}): Promise<HttpRequest> {
    if (options.signingRegion === "*") {
      const signer = this.getSigv4aSigner();
      const CrtSignerV4 = signatureV4CrtContainer.CrtSignerV4;
      if (CrtSignerV4 && signer instanceof CrtSignerV4) {
        return signer.presign(originalRequest, options);
      }
      throw new Error(
        `presign with signingRegion '*' is only supported when using the CRT dependency @aws-sdk/signature-v4-crt. ` +
          `Please check whether you have installed the "@aws-sdk/signature-v4-crt" package explicitly. ` +
          `You must also register the package by calling [require("@aws-sdk/signature-v4-crt");] ` +
          `or an ESM equivalent such as [import "@aws-sdk/signature-v4-crt";]. ` +
          `For more information please go to https://github.com/aws/aws-sdk-js-v3#functionality-requiring-aws-common-runtime-crt`
      );
    }
    return super.presign(originalRequest, options);
  }

  protected getSigv4aSigner() {
    if (!this.sigv4aSigner) {
      const CrtSignerV4 = signatureV4CrtContainer.CrtSignerV4;
      const JsSigV4aSigner = signatureV4aContainer.SignatureV4a;

      if (this.signerOptions.runtime === "node") {
        if (!CrtSignerV4 && !JsSigV4aSigner) {
          throw new Error(
            "Neither CRT nor JS SigV4a implementation is available. " +
              "Please load either @aws-sdk/signature-v4-crt or @aws-sdk/signature-v4a. " +
              "For more information please go to " +
              "https://github.com/aws/aws-sdk-js-v3#functionality-requiring-aws-common-runtime-crt"
          );
        }

        if (CrtSignerV4 && typeof CrtSignerV4 === "function") {
          this.sigv4aSigner = new CrtSignerV4({
            ...this.signerOptions,
            signingAlgorithm: 1,
          });
        } else if (JsSigV4aSigner && typeof JsSigV4aSigner === "function") {
          this.sigv4aSigner = new JsSigV4aSigner({
            ...this.signerOptions,
          });
        } else {
          throw new Error(
            "Available SigV4a implementation is not a valid constructor. " +
              "Please ensure you've properly imported @aws-sdk/signature-v4-crt or @aws-sdk/signature-v4a." +
              "For more information please go to " +
              "https://github.com/aws/aws-sdk-js-v3#functionality-requiring-aws-common-runtime-crt"
          );
        }
      } else {
        if (!JsSigV4aSigner || typeof JsSigV4aSigner !== "function") {
          throw new Error(
            "JS SigV4a implementation is not available or not a valid constructor. " +
              "Please check whether you have installed the @aws-sdk/signature-v4a package explicitly. The CRT implementation is not available for browsers. " +
              "You must also register the package by calling [require('@aws-sdk/signature-v4a');] " +
              "or an ESM equivalent such as [import '@aws-sdk/signature-v4a';]. " +
              "For more information please go to " +
              "https://github.com/aws/aws-sdk-js-v3#using-javascript-non-crt-implementation-of-sigv4a"
          );
        }

        this.sigv4aSigner = new JsSigV4aSigner({
          ...this.signerOptions,
        });
      }
    }
    return this.sigv4aSigner;
  }
}
