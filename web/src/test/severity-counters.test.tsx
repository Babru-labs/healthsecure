import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SeverityCounters } from "@/components/severity-counters";

function countOf(container: HTMLElement, severity: string): string | undefined {
  const cell = container.querySelector(`[data-severity="${severity}"]`);
  return cell?.querySelector(".text-3xl")?.textContent ?? undefined;
}

describe("SeverityCounters", () => {
  it("renders one cell per severity with the given counts", () => {
    const summary = { critical: 5, high: 4, medium: 2, low: 4, info: 0 };
    const { container } = render(<SeverityCounters summary={summary} />);

    expect(container.querySelectorAll("[data-severity]")).toHaveLength(5);
    expect(countOf(container, "critical")).toBe("5");
    expect(countOf(container, "high")).toBe("4");
    expect(countOf(container, "medium")).toBe("2");
    expect(countOf(container, "low")).toBe("4");
    expect(countOf(container, "info")).toBe("0");
  });

  it("treats missing severities as zero", () => {
    const { container } = render(<SeverityCounters summary={{}} />);
    const cells = container.querySelectorAll("[data-severity]");
    expect(cells).toHaveLength(5);
    cells.forEach((cell) => {
      expect(cell.querySelector(".text-3xl")?.textContent).toBe("0");
    });
  });
});
