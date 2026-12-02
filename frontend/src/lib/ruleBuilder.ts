/**
 * Rule-builder model: a UI tree with stable ids that converts losslessly to and from the rule condition JSON
 * ({all:[…]}, {any:[…]}, {not:…}, {field, op, value}). Operators and value types come from GET /rules/schema.
 */
import type { Condition, FieldType, LeafCondition, Operator, RuleField } from "./types";

export type GroupNode = { id: string; kind: "group"; mode: "all" | "any"; children: UiNode[] };
export type NotNode = { id: string; kind: "not"; child: UiNode };
export type LeafNode = { id: string; kind: "leaf"; field: string; op: Operator; value: unknown; hasValue: boolean };
export type UiNode = GroupNode | NotNode | LeafNode;

let seq = 0;
const nextId = () => `n${++seq}`;

const LIST_OPS: readonly Operator[] = ["in", "not_in"];
export const isListOp = (op: Operator) => LIST_OPS.includes(op);

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function nodeFrom(c: unknown): UiNode {
  if (isObj(c)) {
    if (Array.isArray(c.all)) return { id: nextId(), kind: "group", mode: "all", children: c.all.map(nodeFrom) };
    if (Array.isArray(c.any)) return { id: nextId(), kind: "group", mode: "any", children: c.any.map(nodeFrom) };
    if ("not" in c) return { id: nextId(), kind: "not", child: nodeFrom(c.not) };
    if (typeof c.field === "string") {
      const hasValue = "value" in c;
      return { id: nextId(), kind: "leaf", field: c.field, op: c.op as Operator, value: hasValue ? c.value : undefined, hasValue };
    }
  }
  return { id: nextId(), kind: "group", mode: "all", children: [] };
}

/** The root is always a group so conditions can be added; `{}` (match all) is an empty `all` group. */
export function fromCondition(c: Condition | null | undefined): GroupNode {
  const node = nodeFrom(c ?? {});
  if (node.kind === "group") return node;
  return { id: nextId(), kind: "group", mode: "all", children: [node] };
}

function toJson(n: UiNode): Condition {
  switch (n.kind) {
    case "group":
      return n.mode === "all" ? { all: n.children.map(toJson) } : { any: n.children.map(toJson) };
    case "not":
      return { not: toJson(n.child) };
    case "leaf": {
      const leaf: LeafCondition = { field: n.field, op: n.op };
      if (n.hasValue) leaf.value = n.value;
      return leaf;
    }
  }
}

export function toCondition(root: UiNode): Condition {
  if (root.kind === "group" && root.children.length === 0) return {};
  return toJson(root);
}

// ---------- construction & typed values ----------
export function newGroup(mode: "all" | "any" = "all"): GroupNode {
  return { id: nextId(), kind: "group", mode, children: [] };
}

export function newNot(child: UiNode): NotNode {
  return { id: nextId(), kind: "not", child };
}

function scalarDefault(f: RuleField): unknown {
  switch (f.type) {
    case "number":
      return 0;
    case "boolean":
      return true;
    case "enum":
      return f.enum?.[0] ?? "";
    default:
      return "";
  }
}

export function defaultValue(f: RuleField, op: Operator): unknown {
  if (op === "exists") return true;
  if (isListOp(op)) return [];
  return scalarDefault(f);
}

export function allowedOps(f: RuleField | undefined, operators: Record<FieldType, Operator[]>): Operator[] {
  return f ? (operators[f.type] ?? []) : [];
}

export function newLeaf(f: RuleField, operators: Record<FieldType, Operator[]>): LeafNode {
  const op = allowedOps(f, operators)[0] ?? "eq";
  return { id: nextId(), kind: "leaf", field: f.name, op, value: defaultValue(f, op), hasValue: true };
}

export function changeOp(leaf: LeafNode, op: Operator, f: RuleField | undefined): LeafNode {
  let value: unknown;
  if (op === "exists") value = true;
  else if (isListOp(op)) {
    value = Array.isArray(leaf.value) ? leaf.value : leaf.value === "" || leaf.value == null || leaf.op === "exists" ? [] : [leaf.value];
  } else if (Array.isArray(leaf.value)) value = leaf.value[0] ?? (f ? scalarDefault(f) : "");
  else if (leaf.op === "exists") value = f ? scalarDefault(f) : "";
  else value = leaf.value;
  return { ...leaf, op, value, hasValue: true };
}

export function changeField(leaf: LeafNode, f: RuleField, operators: Record<FieldType, Operator[]>): LeafNode {
  const ops = allowedOps(f, operators);
  if (ops.includes(leaf.op) && leaf.hasValue) {
    // Keep the value only if it still fits the new field.
    const keep = validateLeaf({ ...leaf, field: f.name }, f, ops) === null;
    if (keep) return { ...leaf, field: f.name };
  }
  const op = ops[0] ?? "eq";
  return { ...leaf, field: f.name, op, value: defaultValue(f, op), hasValue: true };
}

// ---------- immutable tree edits ----------
export function updateNode<T extends UiNode>(root: T, id: string, fn: (n: UiNode) => UiNode): T {
  const walk = (n: UiNode): UiNode => {
    if (n.id === id) return fn(n);
    if (n.kind === "group") return { ...n, children: n.children.map(walk) };
    if (n.kind === "not") return { ...n, child: walk(n.child) };
    return n;
  };
  return walk(root) as T;
}

export function addChild<T extends UiNode>(root: T, groupId: string, child: UiNode): T {
  return updateNode(root, groupId, (n) => (n.kind === "group" ? { ...n, children: [...n.children, child] } : n));
}

export function removeNode<T extends UiNode>(root: T, id: string): T {
  const walk = (n: UiNode): UiNode => {
    if (n.kind === "group") return { ...n, children: n.children.filter((c) => c.id !== id).map(walk) };
    if (n.kind === "not") return n.child.id === id ? n : { ...n, child: walk(n.child) };
    return n;
  };
  return walk(root) as T;
}

// ---------- validation (mirrors alerting/conditions.py) ----------
export interface TreeError {
  id: string;
  message: string;
}

function validateLeaf(n: LeafNode, f: RuleField, ops: Operator[]): string | null {
  if (!ops.includes(n.op)) return `Operator ${n.op} is not allowed for ${f.label}`;
  if (n.op === "exists") return n.hasValue && typeof n.value !== "boolean" ? "exists takes true or false" : null;
  const checkScalar = (v: unknown): string | null => {
    switch (f.type) {
      case "number":
        return typeof v === "number" && Number.isFinite(v) ? null : "Enter a number";
      case "boolean":
        return typeof v === "boolean" ? null : "Choose true or false";
      case "enum":
        return typeof v === "string" && (f.enum ?? []).includes(v) ? null : `${String(v)} is not a valid value for ${f.label}`;
      default:
        if (typeof v !== "string") return "Enter text";
        if (v.length > 200) return "Value is longer than 200 characters";
        return null;
    }
  };
  if (isListOp(n.op)) {
    if (!Array.isArray(n.value) || n.value.length === 0) return "Pick at least one value";
    if (n.value.length > 100) return "At most 100 values";
    for (const v of n.value) {
      const e = checkScalar(v);
      if (e) return e;
    }
    return null;
  }
  if ((n.op === "contains" || n.op === "starts_with" || f.type === "string_list") && (n.value === "" || n.value == null)) {
    return "Value cannot be empty";
  }
  if (f.type === "string_list") return typeof n.value === "string" ? null : "Enter text";
  return checkScalar(n.value);
}

export function validateTree(root: UiNode, fields: RuleField[], operators: Record<FieldType, Operator[]>): TreeError[] {
  const errors: TreeError[] = [];
  const byName = new Map(fields.map((f) => [f.name, f]));
  const walk = (n: UiNode, isRoot: boolean) => {
    if (n.kind === "group") {
      if (!isRoot && n.children.length === 0) errors.push({ id: n.id, message: "Empty group: add a condition or remove it" });
      n.children.forEach((c) => walk(c, false));
    } else if (n.kind === "not") {
      walk(n.child, false);
    } else {
      const f = byName.get(n.field);
      if (!f) {
        errors.push({ id: n.id, message: `Unknown field ${n.field}` });
        return;
      }
      const e = validateLeaf(n, f, allowedOps(f, operators));
      if (e) errors.push({ id: n.id, message: e });
    }
  };
  walk(root, true);
  return errors;
}
