import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SeverityPill } from "@/components/severity-pill";
import { SEVERITY_COLORS, type Severity } from "@/lib/severity";

describe("SeverityPill", () => {
  it.each(Object.keys(SEVERITY_COLORS) as Severity[])(
    "renders %s with the canonical color class",
    (severity) => {
      const { container } = render(<SeverityPill severity={severity} />);
      const badge = container.firstChild as HTMLElement;
      expect(badge).not.toBeNull();
      const expectedHex = SEVERITY_COLORS[severity];
      // We render the color via an arbitrary Tailwind class like
      // "bg-[#B00020]" — assert that exact token is on the element.
      expect(badge.className).toContain(`bg-[${expectedHex}]`);
      expect(badge.textContent?.toLowerCase()).toBe(severity);
    },
  );
});
