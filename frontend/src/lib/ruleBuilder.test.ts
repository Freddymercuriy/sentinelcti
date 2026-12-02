import { describe, expect, it } from "vitest";
import type { Condition, RuleField, RuleSchema } from "./types";
import {
  addChild,
  changeField,
  changeOp,
  fromCondition,
  newGroup,
  newLeaf,
  removeNode,
  toCondition,
  updateNode,
  validateTree,
  type UiNode,
} from "./ruleBuilder";

const schema: RuleSchema = {
  event_types: [{ id: "vuln.asset_match", label: "Vulnerability affects an organization asset" }],
  fields: {
    "vuln.asset_match": [
      { name: "cve.cvss", type: "number", label: "CVSS base score (0-10)" },
      { name: "cve.kev", type: "boolean", label: "Listed in CISA KEV" },
      { name: "cve.id", type: "string", label: "CVE id" },
      { name: "cve.vendor", type: "string_list", label: "Vendors" },
      { name: "asset.environment", type: "enum", label: "Asset environment", enum: ["prod", "staging", "dev", "corp"] },
    ],
  },
  operators: {
    number: ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists"],
    string: ["eq", "ne", "in", "not_in", "contains", "starts_with", "exists"],
    boolean: ["eq", "ne", "exists"],
    string_list: ["contains", "in", "not_in", "starts_with", "exists"],
    enum: ["eq", "ne", "in", "not_in", "exists"],
  },
};
const fields = schema.fields["vuln.asset_match"] as RuleField[];
const field = (name: string) => fields.find((f) => f.name === name) as RuleField;

const complex: Condition = {
  all: [
    { field: "cve.cvss", op: "gte", value: 9 },
    {
      any: [
        { field: "cve.kev", op: "eq", value: true },
        { not: { field: "asset.environment", op: "in", value: ["dev", "staging"] } },
      ],
    },
    { field: "cve.vendor", op: "contains", value: "fortinet" },
    { field: "cve.id", op: "exists" },
    { field: "cve.id", op: "exists", value: false },
  ],
};

describe("condition JSON ↔ builder tree", () => {
  it("round-trips a nested all/any/not condition exactly", () => {
    expect(toCondition(fromCondition(complex))).toEqual(complex);
  });

  it("round-trips the 'any' root and nested groups", () => {
    const c: Condition = { any: [{ all: [{ field: "cve.cvss", op: "lt", value: 4 }] }, { not: { any: [{ field: "cve.kev", op: "eq", value: false }] } }] };
    expect(toCondition(fromCondition(c))).toEqual(c);
  });

  it("maps {} (match everything) to an empty root group and back", () => {
    const tree = fromCondition({});
    expect(tree).toMatchObject({ kind: "group", mode: "all", children: [] });
    expect(toCondition(tree)).toEqual({});
  });

  it("normalises a bare root leaf into an all-group (same semantics)", () => {
    const leaf: Condition = { field: "cve.cvss", op: "gt", value: 7 };
    expect(toCondition(fromCondition(leaf))).toEqual({ all: [leaf] });
  });

  it("gives every node a unique id", () => {
    const ids: string[] = [];
    const walk = (n: UiNode) => {
      ids.push(n.id);
      if (n.kind === "group") n.children.forEach(walk);
      if (n.kind === "not") walk(n.child);
    };
    walk(fromCondition(complex));
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("builds JSON from editor actions", () => {
    let root = newGroup("all");
    root = addChild(root, root.id, newLeaf(field("cve.cvss"), schema.operators));
    const anyGroup = newGroup("any");
    root = addChild(root, root.id, anyGroup);
    root = addChild(root, anyGroup.id, newLeaf(field("cve.kev"), schema.operators));
    expect(toCondition(root)).toEqual({
      all: [{ field: "cve.cvss", op: "eq", value: 0 }, { any: [{ field: "cve.kev", op: "eq", value: true }] }],
    });
    const leafId = (root as Extract<UiNode, { kind: "group" }>).children[0]?.id as string;
    root = updateNode(root, leafId, (n) => (n.kind === "leaf" ? { ...n, op: "gte", value: 9.8 } : n));
    root = removeNode(root, anyGroup.id);
    expect(toCondition(root)).toEqual({ all: [{ field: "cve.cvss", op: "gte", value: 9.8 }] });
  });
});

describe("typed value handling", () => {
  it("defaults the operator and value per field type", () => {
    expect(newLeaf(field("asset.environment"), schema.operators)).toMatchObject({ op: "eq", value: "prod" });
    expect(newLeaf(field("cve.vendor"), schema.operators)).toMatchObject({ op: "contains", value: "" });
    expect(newLeaf(field("cve.kev"), schema.operators)).toMatchObject({ op: "eq", value: true });
  });

  it("coerces values when the operator changes", () => {
    const leaf = { ...newLeaf(field("asset.environment"), schema.operators), value: "dev" };
    const listy = changeOp(leaf, "in", field("asset.environment"));
    expect(listy.value).toEqual(["dev"]);
    expect(changeOp(listy, "eq", field("asset.environment")).value).toBe("dev");
    expect(changeOp(leaf, "exists", field("asset.environment")).value).toBe(true);
  });

  it("resets operator and value when the field changes type", () => {
    const leaf = { ...newLeaf(field("cve.cvss"), schema.operators), op: "gte" as const, value: 9 };
    const changed = changeField(leaf, field("cve.kev"), schema.operators);
    expect(changed).toMatchObject({ field: "cve.kev", op: "eq", value: true });
    const sameType = changeField(leaf, field("cve.cvss"), schema.operators);
    expect(sameType).toMatchObject({ op: "gte", value: 9 });
  });
});

describe("validateTree", () => {
  it("accepts a valid tree", () => {
    expect(validateTree(fromCondition(complex), fields, schema.operators)).toEqual([]);
  });

  it("reports unknown fields, disallowed operators, bad enum values, empty lists/strings and empty groups", () => {
    const bad = fromCondition({
      all: [
        { field: "nope", op: "eq", value: 1 },
        { field: "cve.kev", op: "gt", value: true },
        { field: "asset.environment", op: "eq", value: "Production" },
        { field: "asset.environment", op: "in", value: [] },
        { field: "cve.vendor", op: "contains", value: "" },
        { field: "cve.cvss", op: "gte", value: Number.NaN },
        { any: [] },
      ],
    });
    const messages = validateTree(bad, fields, schema.operators).map((e) => e.message);
    expect(messages).toEqual([
      "Unknown field nope",
      "Operator gt is not allowed for Listed in CISA KEV",
      "Production is not a valid value for Asset environment",
      "Pick at least one value",
      "Value cannot be empty",
      "Enter a number",
      "Empty group: add a condition or remove it",
    ]);
  });
});
