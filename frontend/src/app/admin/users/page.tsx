"use client";

import { Badge } from "@/components/ui/Badge";
import { Mono, PageHeader, tableCls } from "@/components/ui/Display";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import type { User } from "@/lib/types";

export default function UsersPage() {
  const { can } = useAuth();
  const allowed = can("users:read");
  const { data, error, reload } = useApiQuery<User[]>(allowed ? "/users" : null);
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader title="Users" description="Active users provisioned through the identity provider. Roles come from IdP claims at login." />
      {error ? <ErrorState error={error} onRetry={reload} /> : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead><tr>{["Name", "Email", "Roles", "Last login", "Id"].map((h) => <th key={h} className={tableCls.th}>{h}</th>)}</tr></thead>
            <tbody>
              {!data ? <tr><td colSpan={5}><TableSkeleton rows={4} cols={4} /></td></tr> : data.length === 0 ? <tr><td colSpan={5}><EmptyState title="No users" /></td></tr> : data.map((u) => (
                <tr key={u.id} className={tableCls.tr}>
                  <td className={tableCls.td}>{u.display_name ?? "—"}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{u.email ?? "—"}</td>
                  <td className={tableCls.td}><span className="flex gap-1">{u.roles.map((r) => <Badge key={r} className={r === "admin" ? "border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-300" : undefined}>{r}</Badge>)}</span></td>
                  <td className={cx(tableCls.td, "text-xs")} title={formatDateTime(u.last_login_at)}>{u.last_login_at ? timeAgo(u.last_login_at) : "never"}</td>
                  <td className={tableCls.td}><Mono className="text-xs text-muted">{u.id}</Mono></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
