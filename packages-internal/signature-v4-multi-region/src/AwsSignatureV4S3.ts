import type { AwsCredentialIdentity } from "@aws-sdk/types";
import type { HttpRequest, RequestPresigningArguments, RequestSigningArguments } from "@smithy/types";

import { AwsSignatureV4MultiRegion } from "./AwsSignatureV4MultiRegion";
import { signatureV4CrtContainer } from "./signature-v4-crt-container";
import { SESSION_TOKEN_HEADER, SESSION_TOKEN_QUERY_PARAM } from "./SignatureV4SignWithCredentials";

/**
 * Adds the alternate-credentials signing that S3 Express session auth needs.
 *
 * @internal
 */
export class AwsSignatureV4S3 extends AwsSignatureV4MultiRegion {
  public async signWithCredentials(
    requestToSign: HttpRequest,
    credentials: AwsCredentialIdentity,
    options: RequestSigningArguments = {}
  ): Promise<HttpRequest> {
    if (options.signingRegion === "*") {
      const signer = this.getSigv4aSigner();
      const CrtSignerV4 = signatureV4CrtContainer.CrtSignerV4;
      if (CrtSignerV4 && signer instanceof CrtSignerV4) {
        return signer.signWithCredentials(requestToSign, credentials, options);
      }
      throw new Error(
        `signWithCredentials with signingRegion '*' is only supported when using the CRT dependency @aws-sdk/signature-v4-crt. ` +
          `Please check whether you have installed the "@aws-sdk/signature-v4-crt" package explicitly. ` +
          `You must also register the package by calling [require("@aws-sdk/signature-v4-crt");] ` +
          `or an ESM equivalent such as [import "@aws-sdk/signature-v4-crt";]. ` +
          `For more information please go to https://github.com/aws/aws-sdk-js-v3#functionality-requiring-aws-common-runtime-crt`
      );
    }
    requestToSign.headers[SESSION_TOKEN_HEADER] = credentials.sessionToken!;
    return this.signRequest(requestToSign, options, withoutSessionToken(credentials));
  }

  public async presignWithCredentials(
    originalRequest: HttpRequest,
    credentials: AwsCredentialIdentity,
    options: RequestPresigningArguments = {}
  ): Promise<HttpRequest> {
    if (options.signingRegion === "*") {
      throw new Error("Method presignWithCredentials is not supported for [signingRegion=*].");
    }
    delete originalRequest.headers[SESSION_TOKEN_HEADER];
    originalRequest.headers[SESSION_TOKEN_QUERY_PARAM] = credentials.sessionToken!;
    originalRequest.query = originalRequest.query ?? {};
    originalRequest.query[SESSION_TOKEN_QUERY_PARAM] = credentials.sessionToken!;
    return this.presignWith(originalRequest, options, withoutSessionToken(credentials));
  }
}

function withoutSessionToken(credentials: AwsCredentialIdentity): AwsCredentialIdentity {
  return {
    accessKeyId: credentials.accessKeyId,
    secretAccessKey: credentials.secretAccessKey,
    expiration: credentials.expiration,
  };
}
