import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Delta, Sparkline, periodDelta } from "@/components/charts/Sparkline";
import { ApiError } from "@/lib/api";
import { SEVERITIES } from "@/lib/severity";
import { SeverityBadge, StatusBadge, statusTone } from "./Badge";
import { Button, IconButton } from "./Button";
import { CopyButton, Tabs } from "./Display";
import { Field } from "./Form";
import { ConfirmProvider, ToastProvider, useConfirm, useToast } from "./Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "./States";

describe("severity and status badges", () => {
  it("gives every severity its name and its own shape, so the level never rests on colour", () => {
    const { container } = render(
      <>
        {SEVERITIES.map((s) => (
          <SeverityBadge key={s} severity={s} />
        ))}
      </>,
    );
    for (const s of SEVERITIES) expect(screen.getByText(s)).toBeInTheDocument();
    const marks = [...container.querySelectorAll("svg")];
    expect(marks).toHaveLength(SEVERITIES.length);
    expect(new Set(marks.map((m) => m.innerHTML)).size).toBe(SEVERITIES.length);
    for (const m of marks) expect(m).toHaveAttribute("aria-hidden", "true");
  });

  it("gives an unknown severity the look of the lowest level and keeps its word", () => {
    render(<SeverityBadge severity="bogus" />);
    expect(screen.getByText("bogus").parentElement).toHaveClass("text-sev-info");
  });

  it("maps health words to one scale: healthy, degraded, offline", () => {
    expect(["ok", "online", "success", "active"].map(statusTone)).toEqual(["ok", "ok", "ok", "ok"]);
    expect(["degraded", "partial", "missing_key", "needs_review"].map(statusTone)).toEqual(["warn", "warn", "warn", "warn"]);
    expect(["offline", "failing", "failed", "error"].map(statusTone)).toEqual(["danger", "danger", "danger", "danger"]);
    expect([null, "disabled", "something_new"].map(statusTone)).toEqual(["neutral", "neutral", "neutral"]);
  });

  it("pairs each known status with an icon and keeps the readable label", () => {
    const { container } = render(
      <>
        <StatusBadge status="ok" />
        <StatusBadge status="failing" />
        <StatusBadge status="in_progress" />
        <StatusBadge status="accepted_risk" />
        <StatusBadge status="something_new" />
      </>,
    );
    for (const label of ["ok", "failing", "in progress", "accepted risk", "something new"]) expect(screen.getByText(label)).toBeInTheDocument();
    const icons = [...container.querySelectorAll("svg")];
    expect(icons).toHaveLength(4); // the unknown status has no icon and the neutral look
    expect(new Set(icons.map((i) => i.innerHTML)).size).toBe(4);
  });
});

describe("trend helpers", () => {
  it("compares the latest period with the one before it", () => {
    const days = [1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2];
    expect(periodDelta(days)).toEqual({ current: 14, previous: 7, pct: 100 });
    expect(periodDelta([0, 0, 3, 1], 2)).toEqual({ current: 4, previous: 0, pct: null });
    expect(periodDelta([0, 0, 0, 0], 2)).toEqual({ current: 0, previous: 0, pct: 0 });
    expect(periodDelta([1, 2, 3])).toBeNull();
  });

  it("states the direction in words and signs, and tones it by what a rise means", () => {
    const up = [1, 1, 2, 2];
    const { rerender, container } = render(<Delta values={up} period={2} upIs="bad" />);
    expect(container).toHaveTextContent("+100% vs prior 2 days");
    expect(screen.getByText("+100%")).toHaveClass("text-warn");
    rerender(<Delta values={up} period={2} upIs="good" />);
    expect(screen.getByText("+100%")).toHaveClass("text-ok");
    rerender(<Delta values={[4, 4, 2, 2]} period={2} upIs="bad" />);
    expect(screen.getByText("−50%")).toHaveClass("text-ok");
    rerender(<Delta values={[0, 0, 2, 1]} period={2} />);
    expect(screen.getByText("+3")).toHaveClass("text-muted");
    rerender(<Delta values={[2, 2, 2, 2]} period={2} upIs="bad" />);
    expect(screen.getByText("no change")).toHaveClass("text-muted");
    rerender(<Delta values={[1]} period={2} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("draws the sparkline as decoration only", () => {
    const { container, rerender } = render(<Sparkline values={[1, 3, 2, 5, 4, 6, 8, 7, 9]} />);
    const svg = container.querySelector("svg")!;
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg.querySelectorAll("polyline")).toHaveLength(2);
    rerender(<Sparkline values={[4]} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("states", () => {
  afterEach(() => vi.useRealTimers());

  it("announces loading", () => {
    render(<TableSkeleton rows={2} cols={3} />);
    expect(screen.getByRole("status", { name: "Loading" })).toBeInTheDocument();
  });

  it("suggests the next step when there is nothing to show", () => {
    render(
      <EmptyState title="No rules yet" action={<button>New rule</button>}>
        Create a rule to start raising alerts.
      </EmptyState>,
    );
    expect(screen.getByText("No rules yet")).toBeInTheDocument();
    expect(screen.getByText("Create a rule to start raising alerts.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New rule" })).toBeInTheDocument();
  });

  it("shows the message, the request id and a retry for a failed request", async () => {
    const retry = vi.fn();
    render(<ErrorState error={new ApiError({ status: 500, code: "internal_error", message: "Internal server error", requestId: "9f2c1a7e" })} onRetry={retry} />);
    const alert = screen.getByRole("alert");
    expect(within(alert).getByText("Request failed")).toBeInTheDocument();
    expect(within(alert).getByText("Internal server error")).toBeInTheDocument();
    expect(within(alert).getByText("request id 9f2c1a7e")).toBeInTheDocument();
    await userEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it("tells 404, 403 and unknown errors apart", () => {
    const { rerender } = render(<ErrorState error={new ApiError({ status: 404, code: "not_found", message: "No such incident" })} />);
    expect(screen.getByText("Not found")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    rerender(<NotPermitted />);
    expect(screen.getByText("Not permitted")).toBeInTheDocument();
    expect(screen.getByText(/Ask an administrator/)).toBeInTheDocument();
    rerender(<ErrorState error={new TypeError("Failed to fetch")} />);
    expect(screen.getByText("Failed to fetch")).toBeInTheDocument();
    rerender(<ErrorState error="odd" />);
    expect(screen.getByText("Something went wrong.")).toBeInTheDocument();
  });

  it("counts down a rate limit before the retry is offered", () => {
    vi.useFakeTimers();
    const retry = vi.fn();
    render(<ErrorState error={new ApiError({ status: 429, code: "rate_limited", message: "Too many requests", retryAfter: 2 })} onRetry={retry} />);
    expect(screen.getByText("Rate limited")).toBeInTheDocument();
    expect(screen.getByText("Retry available in 2s")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeDisabled();
    act(() => void vi.advanceTimersByTime(1000));
    act(() => void vi.advanceTimersByTime(1000));
    expect(screen.getByText("You can retry now.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeEnabled();
  });
});

function Danger({ onResult }: { onResult: (v: boolean) => void }) {
  const confirm = useConfirm();
  const toast = useToast();
  return (
    <>
      <button onClick={async () => onResult(await confirm({ title: "Delete example.com?", body: "This cannot be undone.", confirmLabel: "Delete", danger: true }))}>ask</button>
      <button onClick={() => toast("success", "Asset deleted")}>ok</button>
      <button onClick={() => toast("error", "Delete failed: conflict")}>fail</button>
    </>
  );
}
const overlay = (onResult = vi.fn()) => {
  render(
    <ToastProvider>
      <ConfirmProvider>
        <Danger onResult={onResult} />
      </ConfirmProvider>
    </ToastProvider>,
  );
  return onResult;
};

describe("confirmation and toasts", () => {
  afterEach(() => vi.useRealTimers());

  it("asks before a destructive action, with the safe button focused first", async () => {
    const onResult = overlay();
    await userEvent.click(screen.getByRole("button", { name: "ask" }));
    const dialog = screen.getByRole("dialog", { name: "Delete example.com?" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(within(dialog).getByText("This cannot be undone.")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(onResult).toHaveBeenLastCalledWith(true);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("treats Escape and Cancel as no, and returns the focus", async () => {
    const onResult = overlay();
    const ask = screen.getByRole("button", { name: "ask" });
    await userEvent.click(ask);
    await userEvent.keyboard("{Escape}");
    expect(onResult).toHaveBeenLastCalledWith(false);
    expect(ask).toHaveFocus();
    await userEvent.click(ask);
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onResult).toHaveBeenCalledTimes(2);
    expect(onResult).toHaveBeenLastCalledWith(false);
  });

  it("keeps the focus inside the dialog", async () => {
    overlay();
    await userEvent.click(screen.getByRole("button", { name: "ask" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.tab();
    expect(within(dialog).getByRole("button", { name: "Delete" })).toHaveFocus();
    await userEvent.tab();
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    await userEvent.tab({ shift: true });
    expect(within(dialog).getByRole("button", { name: "Delete" })).toHaveFocus();
  });

  it("announces a toast with its kind in words and lets it be dismissed", async () => {
    overlay();
    await userEvent.click(screen.getByRole("button", { name: "ok" }));
    await userEvent.click(screen.getByRole("button", { name: "fail" }));
    const region = screen.getByRole("status");
    expect(region).toHaveAttribute("aria-live", "polite");
    expect(region).toHaveTextContent("Done: Asset deleted");
    expect(region).toHaveTextContent("Error: Delete failed: conflict");
    const [first] = within(region).getAllByRole("button", { name: "Dismiss notification" });
    await userEvent.click(first!);
    expect(region).not.toHaveTextContent("Asset deleted");
    expect(region).toHaveTextContent("Delete failed: conflict");
  });

  it("lets a success toast go after 4 s and keeps an error for 8 s", () => {
    vi.useFakeTimers();
    overlay();
    act(() => screen.getByRole("button", { name: "ok" }).click());
    act(() => screen.getByRole("button", { name: "fail" }).click());
    act(() => void vi.advanceTimersByTime(4100));
    expect(screen.getByRole("status")).not.toHaveTextContent("Asset deleted");
    expect(screen.getByRole("status")).toHaveTextContent("Delete failed: conflict");
    act(() => void vi.advanceTimersByTime(4000));
    expect(screen.getByRole("status")).toBeEmptyDOMElement();
  });
});

describe("controls", () => {
  it("links a field's validation message to its input", () => {
    const { rerender } = render(
      <Field label="Reason" hint="At least 3 characters">
        <input />
      </Field>,
    );
    const input = screen.getByLabelText("Reason");
    expect(input).not.toHaveAttribute("aria-invalid");
    expect(input).toHaveAccessibleDescription("At least 3 characters");
    rerender(
      <Field label="Reason" hint="At least 3 characters" error="A reason is required">
        <input />
      </Field>,
    );
    expect(screen.getByLabelText("Reason")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Reason")).toHaveAccessibleDescription("A reason is required");
  });

  it("names icon buttons and marks a busy button", () => {
    render(
      <>
        <IconButton label="Close panel">x</IconButton>
        <Button busy>Save</Button>
        <Button variant="danger" size="sm">
          Delete
        </Button>
      </>,
    );
    expect(screen.getByRole("button", { name: "Close panel" })).toHaveAttribute("title", "Close panel");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save" })).toHaveAttribute("aria-busy", "true");
    // small destructive buttons repeat down table rows: quiet until hovered, never a solid red block
    expect(screen.getByRole("button", { name: "Delete" }).className).not.toMatch(/bg-danger-strong/);
  });

  it("moves between tabs with the arrow keys", async () => {
    function Demo() {
      const [tab, setTab] = useState<"a" | "b" | "c">("a");
      return <Tabs tabs={[{ id: "a", label: "Sources" }, { id: "b", label: "Candidates" }, { id: "c", label: "History" }]} value={tab} onChange={setTab} />;
    }
    render(<Demo />);
    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((t) => t.tabIndex)).toEqual([0, -1, -1]);
    tabs[0]!.focus();
    await userEvent.keyboard("{ArrowRight}");
    expect(tabs[1]).toHaveAttribute("aria-selected", "true");
    expect(tabs[1]).toHaveFocus();
    await userEvent.keyboard("{ArrowLeft}{ArrowLeft}");
    expect(tabs[2]).toHaveAttribute("aria-selected", "true");
    expect(tabs[2]).toHaveFocus();
  });

  it("copies to the clipboard and confirms it", async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    render(<CopyButton text="198.51.100.7" />);
    await user.click(screen.getByRole("button", { name: "Copy to clipboard" }));
    expect(writeText).toHaveBeenCalledWith("198.51.100.7");
    expect(await screen.findByText("Copied")).toBeInTheDocument();
  });
});
