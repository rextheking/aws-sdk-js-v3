import type { DateInput } from "@smithy/types";

let cachedSecond = -1;
let cachedLongDate = "";
let cachedShortDate = "";

/**
 * @internal
 */
export const formatDate = (input: DateInput): { longDate: string; shortDate: string } => {
  const date = toDate(input);
  const second = Math.floor(date.getTime() / 1000);
  if (second !== cachedSecond) {
    const iso = date.toISOString();
    cachedLongDate =
      iso.slice(0, 4) +
      iso.slice(5, 7) +
      iso.slice(8, 10) +
      "T" +
      iso.slice(11, 13) +
      iso.slice(14, 16) +
      iso.slice(17, 19) +
      "Z";
    cachedShortDate = cachedLongDate.slice(0, 8);
    cachedSecond = second;
  }
  return { longDate: cachedLongDate, shortDate: cachedShortDate };
};

const toDate = (time: DateInput): Date => {
  if (typeof time === "number") {
    return new Date(time * 1000);
  }
  if (typeof time === "string") {
    if (Number(time)) {
      return new Date(Number(time) * 1000);
    }
    return new Date(time);
  }
  return time;
};
