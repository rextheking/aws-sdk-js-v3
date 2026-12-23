import { escapeUri } from "@smithy/core/protocols";

const SAFE_PATH = /^[A-Za-z0-9\-_.~/]*$/;

/**
 * Services other than S3 require the normalized, double URI-encoded path.
 *
 * @internal
 */
export const getCanonicalPath = (path: string): string => {
  const normalizedPathSegments = [];
  for (const pathSegment of path.split("/")) {
    if (pathSegment?.length === 0) {
      continue;
    }
    if (pathSegment === ".") {
      continue;
    }
    if (pathSegment === "..") {
      normalizedPathSegments.pop();
    } else {
      normalizedPathSegments.push(pathSegment);
    }
  }
  const normalizedPath = `${path?.startsWith("/") ? "/" : ""}${normalizedPathSegments.join("/")}${
    normalizedPathSegments.length > 0 && path?.endsWith("/") ? "/" : ""
  }`;
  if (SAFE_PATH.test(normalizedPath)) {
    return normalizedPath;
  }
  return escapeUri(normalizedPath).replace(/%2F/g, "/");
};
