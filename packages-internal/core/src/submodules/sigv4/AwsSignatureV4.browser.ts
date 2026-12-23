import { normalizeProvider } from "@smithy/core/client";
import type {
  AwsCredentialIdentity,
  EventSigner,
  EventSigningArguments,
  FormattedEvent,
  HttpRequest,
  MessageSigner,
  MessageSigningArguments,
  RequestPresigner,
  RequestPresigningArguments,
  RequestSigner,
  RequestSigningArguments,
  SignableMessage,
  SignedMessage,
  SigningArguments,
  StringSigner,
} from "@smithy/types";

import type { SignatureV4CryptoInit, SignatureV4Init } from "@smithy/signature-v4";
import { SignatureV4 } from "@smithy/signature-v4";

/**
 * There is no synchronous digest in browsers, so this delegates to {@link SignatureV4} with the injected `sha256`.
 *
 * @internal
 */
export class AwsSignatureV4 implements RequestPresigner, RequestSigner, StringSigner, EventSigner, MessageSigner {
  private readonly signer: SignatureV4;
  private overrideCredentials: AwsCredentialIdentity | undefined;

  public constructor(init: SignatureV4Init & SignatureV4CryptoInit) {
    const provider = normalizeProvider(init.credentials);
    this.signer = new SignatureV4({
      ...init,
      credentials: () => {
        const override = this.overrideCredentials;
        if (override !== undefined) {
          this.overrideCredentials = undefined;
          return Promise.resolve(override);
        }
        return provider();
      },
    });
  }

  public presign(originalRequest: HttpRequest, options: RequestPresigningArguments = {}): Promise<HttpRequest> {
    return this.presignWith(originalRequest, options);
  }

  public async sign(stringToSign: string, options?: SigningArguments): Promise<string>;
  public async sign(event: FormattedEvent, options: EventSigningArguments): Promise<string>;
  public async sign(event: SignableMessage, options: MessageSigningArguments): Promise<SignedMessage>;
  public async sign(requestToSign: HttpRequest, options?: RequestSigningArguments): Promise<HttpRequest>;
  public async sign(toSign: any, options: any): Promise<any> {
    return this.signer.sign(toSign, options);
  }

  public signMessage(signableMessage: SignableMessage, options: MessageSigningArguments): Promise<SignedMessage> {
    return this.signer.signMessage(signableMessage, options);
  }

  protected signRequest(
    requestToSign: HttpRequest,
    options: RequestSigningArguments = {},
    overrideCredentials?: AwsCredentialIdentity
  ): Promise<HttpRequest> {
    this.overrideCredentials = overrideCredentials;
    return this.signer.sign(requestToSign, options);
  }

  protected presignWith(
    originalRequest: HttpRequest,
    options: RequestPresigningArguments,
    overrideCredentials?: AwsCredentialIdentity
  ): Promise<HttpRequest> {
    this.overrideCredentials = overrideCredentials;
    return this.signer.presign(originalRequest, options);
  }
}
