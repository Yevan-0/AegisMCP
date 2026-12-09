/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 *
 * Every hash in AegisMCP (tool pins, HITL argsHash, audit prevHash) goes through
 * this one function. Two parties hashing "the same" JSON must produce the same
 * bytes, so key order, whitespace and number formatting cannot vary.
 *
 * Rules applied:
 * - Object keys sorted by UTF-16 code units (JavaScript's default string sort).
 * - Numbers serialized with ECMAScript Number-to-string (what JSON.stringify uses).
 * - Strings escaped as JSON.stringify does; lone surrogates are rejected.
 * - No whitespace.
 *
 * Anything that is not plain JSON (undefined, functions, BigInt, NaN, Infinity,
 * Date, Map, class instances) throws instead of being silently coerced. A silent
 * coercion is how two components end up hashing different things.
 */

export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

export class CanonicalizationError extends Error {
  override readonly name = "CanonicalizationError";
}

const MAX_DEPTH = 64;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serializeString(value: string, path: string): string {
  if (LONE_SURROGATE.test(value)) {
    throw new CanonicalizationError(`Lone surrogate in string at ${path}`);
  }
  return JSON.stringify(value);
}

function serialize(value: unknown, path: string, depth: number): string {
  if (depth > MAX_DEPTH) {
    throw new CanonicalizationError(`Nesting deeper than ${MAX_DEPTH} at ${path}`);
  }

  if (value === null) return "null";

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new CanonicalizationError(`Non-finite number at ${path}`);
      }
      return JSON.stringify(value);
    case "string":
      return serializeString(value, path);
    case "object":
      break;
    default:
      throw new CanonicalizationError(`Unsupported type "${typeof value}" at ${path}`);
  }

  if (Array.isArray(value)) {
    const items = value.map((item: unknown, index) => serialize(item, `${path}[${index}]`, depth + 1));
    return `[${items.join(",")}]`;
  }

  if (!isPlainObject(value)) {
    throw new CanonicalizationError(`Non-plain object at ${path}`);
  }

  const keys = Object.keys(value).sort();
  const members = keys.map((key) => {
    const member: unknown = value[key];
    if (member === undefined) {
      throw new CanonicalizationError(`Undefined value at ${path}.${key}`);
    }
    return `${serializeString(key, path)}:${serialize(member, `${path}.${key}`, depth + 1)}`;
  });
  return `{${members.join(",")}}`;
}

/** Returns the RFC 8785 canonical JSON text of `value`, or throws CanonicalizationError. */
export function canonicalize(value: unknown): string {
  return serialize(value, "$", 0);
}
