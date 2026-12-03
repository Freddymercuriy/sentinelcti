import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PrefsProvider } from "@/lib/usePrefs";
import { DensityToggle, SortHead, TableFooter, TableToolbar, compareValues, sortRows, useSort, type Column } from "./Table";

interface Row {
  name: string;
  risk: number | null;
  seen: string | null;
}
const ROWS: Row[] = [
  { name: "beta 10", risk: 40, seen: "2026-12-02T10:00:00+00:00" },
  { name: "Alpha", risk: null, seen: null },
  { name: "beta 2", risk: 90, seen: "2026-12-03T10:00:00+00:00" },
  { name: "gamma", risk: 40, seen: "" },
];
const COLUMNS: Column<Row>[] = [
  { label: "Name", sort: (r) => r.name },
  { label: "Risk", sort: (r) => r.risk, align: "right" },
  { label: "Seen", sort: (r) => r.seen },
  { label: "Notes" },
  { label: "", srLabel: "Actions" },
];
const names = (rows: Row[]) => rows.map((r) => r.name);

describe("table sorting", () => {
  it("compares numbers as numbers and text naturally, without case", () => {
    expect(compareValues(9, 10)).toBeLessThan(0);
    expect(compareValues("beta 2", "beta 10")).toBeLessThan(0);
    expect(compareValues("alpha", "Alpha")).toBe(0);
    expect(compareValues(null, "a")).toBeGreaterThan(0);
    expect(compareValues("a", "")).toBeLessThan(0);
    expect(compareValues(undefined, null)).toBe(0);
  });

  it("keeps the server order when nothing is sorted or the column cannot sort", () => {
    expect(sortRows(ROWS, COLUMNS, null)).toBe(ROWS);
    expect(sortRows(ROWS, COLUMNS, { index: 3, dir: "asc" })).toBe(ROWS);
    expect(sortRows(ROWS, COLUMNS, { index: 9, dir: "asc" })).toBe(ROWS);
  });

  it("sorts both ways, keeps ties in the server order and puts empty values last either way", () => {
    expect(names(sortRows(ROWS, COLUMNS, { index: 0, dir: "asc" }))).toEqual(["Alpha", "beta 2", "beta 10", "gamma"]);
    expect(names(sortRows(ROWS, COLUMNS, { index: 0, dir: "desc" }))).toEqual(["gamma", "beta 10", "beta 2", "Alpha"]);
    expect(names(sortRows(ROWS, COLUMNS, { index: 1, dir: "asc" }))).toEqual(["beta 10", "gamma", "beta 2", "Alpha"]);
    expect(names(sortRows(ROWS, COLUMNS, { index: 1, dir: "desc" }))).toEqual(["beta 2", "beta 10", "gamma", "Alpha"]);
    expect(names(sortRows(ROWS, COLUMNS, { index: 2, dir: "desc" }))).toEqual(["beta 2", "beta 10", "Alpha", "gamma"]);
    expect(ROWS[0]!.name).toBe("beta 10"); // the input is not mutated
  });
});

function Demo({ rows = ROWS }: { rows?: Row[] | null }) {
  const { sorted, sort, toggle } = useSort(rows, COLUMNS);
  return (
    <table>
      <SortHead columns={COLUMNS} sort={sort} onSort={toggle} leading={<th>pick</th>} />
      <tbody>
        {sorted.map((r) => (
          <tr key={r.name}>
            <td>{r.name}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
const bodyNames = () => screen.getAllByRole("row").slice(1).map((r) => r.textContent);

describe("SortHead", () => {
  it("cycles ascending, descending and back to the server order, and says so with aria-sort", async () => {
    render(<Demo />);
    const risk = screen.getByRole("columnheader", { name: /Risk/ });
    expect(risk).toHaveAttribute("aria-sort", "none");
    expect(bodyNames()).toEqual(["beta 10", "Alpha", "beta 2", "gamma"]);
    await userEvent.click(within(risk).getByRole("button", { name: /Risk/ }));
    expect(risk).toHaveAttribute("aria-sort", "ascending");
    expect(bodyNames()).toEqual(["beta 10", "gamma", "beta 2", "Alpha"]);
    await userEvent.click(within(risk).getByRole("button"));
    expect(risk).toHaveAttribute("aria-sort", "descending");
    await userEvent.click(within(risk).getByRole("button"));
    expect(risk).toHaveAttribute("aria-sort", "none");
    expect(bodyNames()).toEqual(["beta 10", "Alpha", "beta 2", "gamma"]);
  });

  it("moves the sort to another column and is usable from the keyboard", async () => {
    render(<Demo />);
    const name = screen.getByRole("columnheader", { name: /Name/ });
    const risk = screen.getByRole("columnheader", { name: /Risk/ });
    await userEvent.click(within(risk).getByRole("button"));
    within(name).getByRole("button").focus();
    await userEvent.keyboard("{Enter}");
    expect(name).toHaveAttribute("aria-sort", "ascending");
    expect(risk).toHaveAttribute("aria-sort", "none");
    expect(bodyNames()).toEqual(["Alpha", "beta 2", "beta 10", "gamma"]);
  });

  it("gives plain and unlabelled columns a header without a sort button, after any leading cell", () => {
    render(<Demo />);
    const headers = screen.getAllByRole("columnheader");
    expect(headers.map((h) => h.textContent)).toEqual(["pick", "Name", "Risk", "Seen", "Notes", "Actions"]);
    expect(within(headers[4]!).queryByRole("button")).toBeNull();
    expect(headers[4]).not.toHaveAttribute("aria-sort");
    expect(within(headers[5]!).getByText("Actions")).toHaveClass("sr-only");
  });

  it("accepts rows that have not loaded yet", () => {
    render(<Demo rows={null} />);
    expect(screen.getAllByRole("row")).toHaveLength(1);
  });
});

describe("table chrome", () => {
  afterEach(() => {
    document.documentElement.removeAttribute("data-density");
    document.cookie = "sentinel_density=; Max-Age=0; Path=/";
  });

  it("switches the row density for every table and remembers it", async () => {
    render(
      <PrefsProvider>
        <TableToolbar actions={<button>Bulk</button>}>3 filters applied</TableToolbar>
      </PrefsProvider>,
    );
    expect(screen.getByText("3 filters applied")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Bulk" })).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: "Compact rows" });
    expect(toggle).toHaveAttribute("aria-pressed", "false");
    await userEvent.click(toggle);
    expect(document.documentElement).toHaveAttribute("data-density", "compact");
    expect(document.cookie).toContain("sentinel_density=compact");
    const back = screen.getByRole("button", { name: "Comfortable rows" });
    expect(back).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(back);
    expect(document.documentElement).not.toHaveAttribute("data-density");
  });

  it("renders the density switch alone", () => {
    render(<DensityToggle />);
    expect(screen.getByRole("button", { name: "Compact rows" })).toBeInTheDocument();
  });

  it("counts the loaded rows and offers the next page only while there is one", async () => {
    const more = vi.fn();
    const { rerender } = render(<TableFooter shown={1250} hasMore onLoadMore={more} noun="alerts" />);
    expect(screen.getByText("1,250 alerts loaded")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(more).toHaveBeenCalledTimes(1);
    rerender(<TableFooter shown={1300} hasMore={false} onLoadMore={more} noun="alerts" />);
    expect(screen.getByText("1,300 alerts loaded · end of list")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
    rerender(<TableFooter shown={0} hasMore={false} noun="alerts" />);
    expect(screen.queryByText(/loaded/)).toBeNull();
  });
});
