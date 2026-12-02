"use client";

import { Button } from "@/components/ui/Button";
import { ChipGroup, ListInput } from "@/components/ui/Form";
import { cx } from "@/lib/format";
import {
  addChild,
  allowedOps,
  changeField,
  changeOp,
  isListOp,
  newGroup,
  newLeaf,
  newNot,
  removeNode,
  updateNode,
  type GroupNode,
  type LeafNode,
  type TreeError,
  type UiNode,
} from "@/lib/ruleBuilder";
import type { FieldType, Operator, RuleField } from "@/lib/types";

const OP_LABEL: Record<Operator, string> = {
  eq: "equals",
  ne: "not equals",
  gt: ">",
  gte: "≥",
  lt: "<",
  lte: "≤",
  in: "is one of",
  not_in: "is none of",
  contains: "contains",
  starts_with: "starts with",
  exists: "exists",
};

interface Ctx {
  fields: RuleField[];
  operators: Record<FieldType, Operator[]>;
  errors: Map<string, string>;
  readOnly: boolean;
  root: GroupNode;
  onChange: (root: GroupNode) => void;
}

function ValueEditor({ leaf, field, ctx }: { leaf: LeafNode; field: RuleField | undefined; ctx: Ctx }) {
  const set = (value: unknown) => ctx.onChange(updateNode(ctx.root, leaf.id, (n) => ({ ...(n as LeafNode), value, hasValue: true })));
  const label = `Value for ${field?.label ?? leaf.field}`;
  if (!field) return null;
  if (leaf.op === "exists") {
    return (
      <select aria-label={label} className="input w-28" disabled={ctx.readOnly} value={String(leaf.value ?? true)} onChange={(e) => set(e.target.value === "true")}>
        <option value="true">true</option>
        <option value="false">false</option>
      </select>
    );
  }
  if (isListOp(leaf.op)) {
    const list = Array.isArray(leaf.value) ? leaf.value : [];
    if (field.type === "enum") {
      return <ChipGroup label={label} options={field.enum ?? []} value={list as string[]} onChange={(v) => set(v)} />;
    }
    if (field.type === "boolean") return null;
    return (
      <ListInput
        label={label}
        mono
        disabled={ctx.readOnly}
        value={list.map(String)}
        onChange={(v) => set(field.type === "number" ? v.map(Number) : v)}
        validate={(s) => (field.type === "number" && !Number.isFinite(Number(s)) ? "Numbers only" : s.length > 200 ? "Max 200 characters" : null)}
        placeholder="value, Enter"
      />
    );
  }
  switch (field.type) {
    case "number":
      return (
        <input
          aria-label={label}
          type="number"
          className="input w-32"
          disabled={ctx.readOnly}
          value={typeof leaf.value === "number" && Number.isFinite(leaf.value) ? leaf.value : ""}
          onChange={(e) => set(e.target.value === "" ? Number.NaN : Number(e.target.value))}
        />
      );
    case "boolean":
      return (
        <select aria-label={label} className="input w-28" disabled={ctx.readOnly} value={String(leaf.value)} onChange={(e) => set(e.target.value === "true")}>
          <option value="true">true</option>
          <option value="false">false</option>
        </select>
      );
    case "enum":
      return (
        <select aria-label={label} className="input w-44" disabled={ctx.readOnly} value={String(leaf.value ?? "")} onChange={(e) => set(e.target.value)}>
          {(field.enum ?? []).map((v) => (
            <option key={v} value={v}>{v}</option>
          ))}
        </select>
      );
    default:
      return <input aria-label={label} className="input w-56 font-mono" maxLength={200} disabled={ctx.readOnly} value={String(leaf.value ?? "")} onChange={(e) => set(e.target.value)} />;
  }
}

function LeafRow({ leaf, ctx }: { leaf: LeafNode; ctx: Ctx }) {
  const field = ctx.fields.find((f) => f.name === leaf.field);
  const ops = allowedOps(field, ctx.operators);
  const err = ctx.errors.get(leaf.id);
  return (
    <div className={cx("rounded-md border bg-panel-2 p-2", err ? "border-red-500/60" : "border-line")}>
      <div className="flex flex-wrap items-start gap-2">
        <select
          aria-label="Field"
          title={leaf.field}
          className="input w-64"
          disabled={ctx.readOnly}
          value={leaf.field}
          onChange={(e) => {
            const f = ctx.fields.find((x) => x.name === e.target.value);
            if (f) ctx.onChange(updateNode(ctx.root, leaf.id, (n) => changeField(n as LeafNode, f, ctx.operators)));
          }}
        >
          {!field ? <option value={leaf.field}>{leaf.field} (unknown)</option> : null}
          {ctx.fields.map((f) => (
            <option key={f.name} value={f.name} title={f.name}>{f.label}</option>
          ))}
        </select>
        <select
          aria-label="Operator"
          className="input w-36"
          disabled={ctx.readOnly}
          value={leaf.op}
          onChange={(e) => ctx.onChange(updateNode(ctx.root, leaf.id, (n) => changeOp(n as LeafNode, e.target.value as Operator, field)))}
        >
          {!ops.includes(leaf.op) ? <option value={leaf.op}>{leaf.op}</option> : null}
          {ops.map((o) => (
            <option key={o} value={o}>{OP_LABEL[o]}</option>
          ))}
        </select>
        <div className="min-w-0 flex-1">
          <ValueEditor leaf={leaf} field={field} ctx={ctx} />
        </div>
        {!ctx.readOnly ? (
          <div className="flex gap-1">
            <Button size="sm" variant="ghost" title="Negate (wrap in NOT)" onClick={() => ctx.onChange(updateNode(ctx.root, leaf.id, (n) => newNot(n)))}>NOT</Button>
            <Button size="sm" variant="ghost" aria-label="Remove condition" onClick={() => ctx.onChange(removeNode(ctx.root, leaf.id))}>✕</Button>
          </div>
        ) : null}
      </div>
      {err ? <div className="mt-1 text-xs text-red-300">{err}</div> : null}
    </div>
  );
}

function NodeView({ node, ctx, depth }: { node: UiNode; ctx: Ctx; depth: number }) {
  if (node.kind === "leaf") return <LeafRow leaf={node} ctx={ctx} />;
  if (node.kind === "not") {
    return (
      <div className="rounded-md border border-dashed border-fuchsia-500/50 p-2">
        <div className="mb-1 flex items-center justify-between">
          <span className="text-xs font-bold uppercase tracking-wider text-fuchsia-300">not</span>
          {!ctx.readOnly ? (
            <Button size="sm" variant="ghost" onClick={() => ctx.onChange(updateNode(ctx.root, node.id, (n) => (n.kind === "not" ? n.child : n)))}>Remove NOT</Button>
          ) : null}
        </div>
        <NodeView node={node.child} ctx={ctx} depth={depth + 1} />
      </div>
    );
  }
  return <GroupView group={node} ctx={ctx} depth={depth} />;
}

function GroupView({ group, ctx, depth }: { group: GroupNode; ctx: Ctx; depth: number }) {
  const err = ctx.errors.get(group.id);
  const first = ctx.fields[0];
  const isRoot = group.id === ctx.root.id;
  return (
    <div className={cx("rounded-lg border p-2", depth === 0 ? "border-line-strong bg-black/20" : "border-sky-500/30 bg-sky-500/[0.03]", err && "border-red-500/60")}>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <div role="radiogroup" aria-label="Group match mode" className="inline-flex overflow-hidden rounded-md border border-line-strong">
          {(["all", "any"] as const).map((m) => (
            <button
              key={m}
              type="button"
              role="radio"
              aria-checked={group.mode === m}
              disabled={ctx.readOnly}
              onClick={() => ctx.onChange(updateNode(ctx.root, group.id, (n) => ({ ...(n as GroupNode), mode: m })))}
              className={cx("px-2 py-0.5 text-xs font-semibold uppercase", group.mode === m ? "bg-sky-500 text-slate-950" : "bg-panel-2 text-muted")}
            >
              {m === "all" ? "all of" : "any of"}
            </button>
          ))}
        </div>
        <span className="text-xs text-muted">{isRoot && group.children.length === 0 ? "no conditions: every event of this type matches" : `${group.children.length} item(s)`}</span>
        {!ctx.readOnly ? (
          <div className="ml-auto flex gap-1">
            <Button size="sm" disabled={!first || depth >= 4} onClick={() => first && ctx.onChange(addChild(ctx.root, group.id, newLeaf(first, ctx.operators)))}>+ Condition</Button>
            <Button size="sm" disabled={depth >= 3} onClick={() => ctx.onChange(addChild(ctx.root, group.id, newGroup(group.mode === "all" ? "any" : "all")))}>+ Group</Button>
            {!isRoot ? <Button size="sm" variant="ghost" aria-label="Remove group" onClick={() => ctx.onChange(removeNode(ctx.root, group.id))}>✕</Button> : null}
          </div>
        ) : null}
      </div>
      <div className="space-y-2 pl-2">
        {group.children.map((c) => (
          <NodeView key={c.id} node={c} ctx={ctx} depth={depth + 1} />
        ))}
      </div>
      {err ? <div className="mt-1 text-xs text-red-300">{err}</div> : null}
    </div>
  );
}

export function ConditionBuilder({
  root,
  onChange,
  fields,
  operators,
  errors,
  readOnly = false,
}: {
  root: GroupNode;
  onChange: (root: GroupNode) => void;
  fields: RuleField[];
  operators: Record<FieldType, Operator[]>;
  errors: TreeError[];
  readOnly?: boolean;
}) {
  const ctx: Ctx = { fields, operators, errors: new Map(errors.map((e) => [e.id, e.message])), readOnly, root, onChange };
  return <GroupView group={root} ctx={ctx} depth={0} />;
}
