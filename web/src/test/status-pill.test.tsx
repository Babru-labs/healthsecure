import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { StatusPill } from "@/components/status-pill";
import type { ScanStatus } from "@/lib/api/types";

const CASES: Array<{ status: ScanStatus; expectedClass: string }> = [
  { status: "queued", expectedClass: "bg-slate-100" },
  { status: "running", expectedClass: "bg-blue-50" },
  { status: "completed", expectedClass: "bg-emerald-50" },
  { status: "failed", expectedClass: "bg-red-50" },
  { status: "cancelled", expectedClass: "bg-zinc-100" },
];

describe("StatusPill", () => {
  it.each(CASES)(
    "renders %s with its color class",
    ({ status, expectedClass }) => {
      const { container } = render(<StatusPill status={status} />);
      const el = container.firstChild as HTMLElement;
      expect(el).not.toBeNull();
      expect(el.className).toContain(expectedClass);
      expect(el.textContent).toContain(status);
      expect(el.getAttribute("data-status")).toBe(status);
    },
  );

  it("falls back to queued styling for an unknown status string", () => {
    const { container } = render(<StatusPill status={"weird" as never} />);
    const el = container.firstChild as HTMLElement;
    expect(el.getAttribute("data-status")).toBe("queued");
  });
});
