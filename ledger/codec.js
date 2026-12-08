import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

export class TrustError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
export function requireThat(condition, code, message) {
  if (!condition) throw new TrustError(code, message);
}
export function object(value, fields, label = '记录') {
  requireThat(value && Object.getPrototypeOf(value) === Object.prototype,
    'format', label + '必须为 JSON 对象');
  requireThat(Object.keys(value).length === fields.length && fields.every(k => Object.hasOwn(value,k)),
    'format', label + '字段不符合约定');
  return value;
}
export function integer(value, min, max, label) {
  requireThat(Number.isSafeInteger(value) && value >= min && value <= max,
    'format', label + '超出整数范围');
  return value;
}
export function identifier(value, label) {
  requireThat(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),
    'format', label + '必须是小写标识');
  return value;
}
export function digest(value, label = '摘要') {
  requireThat(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value),
    'format', label + '必须是 SHA-256 十六进制');
  return value;
}
export function when(value, label = '时间') {
  return integer(value, 1577836800000, 4102444799999, label);
}
export function choice(value, options, label) {
  requireThat(options.includes(value), 'format', label + '无对应取值');
  return value;
}
export function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' || Number.isSafeInteger(value))
    return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  requireThat(value && Object.getPrototypeOf(value) === Object.prototype, 'format','无效规范 JSON 类型');
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
export function hash(value) {
  return createHash('sha256').update(canonical(value)).digest('hex');
}
export function list(value, min, max, label) {
  requireThat(Array.isArray(value) && value.length >= min && value.length <= max, 'format', label + '数量越界');
  return value;
}
function rejectDuplicateKeys(raw) {
  const stack = [];
  for (const match of raw.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/gsu)) {
    const token = match[0];
    if (token === '{' || token === '[') {
      stack.push(token === '{' ? new Set() : null);
      requireThat(stack.length <= 32, 'format', 'JSON 嵌套过深');
    } else if (token === '}' || token === ']') {
      stack.pop();
    } else if (stack.at(-1)) {
      const following = raw.slice(match.index + token.length);
      if (/^\s*:/.test(following)) {
        const key = JSON.parse(token);
        requireThat(!stack.at(-1).has(key), 'format', '重复 JSON 字段');
        stack.at(-1).add(key);
      }
    }
  }
}
export function readJson(path) {
  const stat = statSync(path);
  requireThat(stat.isFile() && stat.size <= 8*1024*1024, 'format', '文件不是常规 JSON 或超限');
  const data = readFileSync(path);
  requireThat(data.length <= 8*1024*1024,'format','文件超限');
  let raw, decoded;
  try {
    raw = new TextDecoder('utf-8', {fatal:true}).decode(data);
    decoded = JSON.parse(raw);
  } catch {
    throw new TrustError('format','只接收 UTF-8 JSON');
  }
  rejectDuplicateKeys(raw);
  return decoded;
}
