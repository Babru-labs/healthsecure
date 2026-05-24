import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RelativeTime } from "@/components/relative-time";

describe("RelativeTime", () => {
  it("renders 'just now' for a timestamp within the last 45 seconds", () => {
    const now = new Date().toISOString();
    render(<RelativeTime iso={now} />);
    expect(screen.getByText(/just now/i)).toBeInTheDocument();
  });

  it("renders an X-ago string for older timestamps", () => {
    const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    render(<RelativeTime iso={fiveMinAgo} />);
    expect(screen.getByText(/ago/i)).toBeInTheDocument();
  });

  it("renders an em dash for missing values", () => {
    const { container } = render(<RelativeTime iso={null} />);
    expect(container.textContent).toBe("—");
  });

  it("puts the full ISO timestamp in the title attribute", () => {
    const iso = "2026-05-24T00:00:00.000Z";
    render(<RelativeTime iso={iso} />);
    const el = screen.getByTitle(iso);
    expect(el).toBeInTheDocument();
  });
});
